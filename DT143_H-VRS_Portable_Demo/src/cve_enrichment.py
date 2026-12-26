"""CVE-CPE enrichment engine with defensive missing-data and anti-leakage policies."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.sbom_loader import PackageRecord, VendorSBOM
from src.version_matcher import CPEMatchRule, matches_cpe_rule, parse_cpe23

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SQLITE_PATH = PROJECT_ROOT / "data" / "processed" / "vuln_store.sqlite"


@dataclass
class EnrichedCVE:
    """Unique CVE matched against a vendor with CVSS, EPSS, and affected packages."""

    cve_id: str
    published: str
    effective_cvss: float | None
    cvss_source: str
    cvss_missing: bool
    epss_raw: float | None
    epss_eff: float | None
    epss_missing: bool
    affected_packages: tuple[str, ...]
    affected_package_count: int
    matched_cpes: tuple[str, ...]


@dataclass
class VendorCVEProfile:
    """Enriched vulnerability profile for a single vendor."""

    vendor_id: str
    vendor_group: str
    raw_packages: int
    dedup_packages: int
    cpe_coverage_pct: float
    packages_without_cpe: int
    total_unique_cves: int
    scored_cves: list[EnrichedCVE]
    unscored_cves: list[EnrichedCVE]
    unscored_cve_count: int
    unscored_cve_ratio: float
    epss_missing_count: int
    future_leakage_filtered_count: int
    affected_scored_package_count: int
    warnings: list[str] = field(default_factory=list)


def parse_iso_utc(ts: str) -> datetime | None:
    """Parse ISO-8601 timestamp string into timezone-aware UTC datetime."""
    if not ts or not isinstance(ts, str):
        return None
    s = ts.strip()
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _select_epss_prior(cvss: float, priors: dict[str, float]) -> float:
    if cvss >= 9.0:
        return float(priors["Critical"])
    if cvss >= 7.0:
        return float(priors["High"])
    if cvss >= 4.0:
        return float(priors["Medium"])
    return float(priors["Low"])


def _load_candidate_rules(
    conn: sqlite3.Connection,
    vp_pairs: set[tuple[str, str]],
) -> dict[tuple[str, str], list[tuple[CPEMatchRule, str, float | None, str, float | None]]]:
    """Query indexed SQLite cve_cpe_matches + cves + epss for candidate (vendor, product) pairs."""
    candidates: dict[tuple[str, str], list[tuple[CPEMatchRule, str, float | None, str, float | None]]] = defaultdict(list)
    sql = """
        SELECT m.cve_id, m.cpe_vendor, m.cpe_product, m.cpe_version,
               m.version_start_including, m.version_start_excluding,
               m.version_end_including, m.version_end_excluding,
               c.published, c.effective_cvss, c.cvss_source, e.epss_score
        FROM cve_cpe_matches m
        JOIN cves c ON m.cve_id = c.cve_id
        LEFT JOIN epss e ON c.cve_id = e.cve_id
        WHERE m.cpe_vendor = ? AND m.cpe_product = ?
          AND UPPER(COALESCE(c.vuln_status, '')) != 'REJECTED'
    """
    cur = conn.cursor()
    for cpe_vendor, cpe_product in sorted(vp_pairs):
        for row in cur.execute(sql, (cpe_vendor, cpe_product)):
            rule = CPEMatchRule(
                cve_id=row[0],
                cpe_vendor=row[1],
                cpe_product=row[2],
                cpe_version=row[3] or "",
                version_start_including=row[4],
                version_start_excluding=row[5],
                version_end_including=row[6],
                version_end_excluding=row[7],
            )
            candidates[(cpe_vendor, cpe_product)].append(
                (rule, row[8] or "", row[9], row[10] or "missing", row[11])
            )
    return candidates


def enrich_vendors_from_sqlite(
    sboms: dict[str, VendorSBOM],
    config: dict[str, Any],
    sqlite_path: Path | None = None,
) -> dict[str, VendorCVEProfile]:
    """Match all vendor SBOM packages against NVD + EPSS SQLite store."""
    db_path = sqlite_path or DEFAULT_SQLITE_PATH
    if not db_path.is_file():
        raise FileNotFoundError(f"Vulnerability SQLite store not found: {db_path}")

    t_assessment = parse_iso_utc(config["t_assessment_utc"])
    if t_assessment is None:
        raise ValueError(f"Invalid t_assessment_utc in config: {config['t_assessment_utc']}")
    priors = config["defensive_policies"]["epss_priors_by_cvss_band"]

    # Collect all unique (vendor, product) keys across all vendor SBOMs
    vp_pairs: set[tuple[str, str]] = set()
    pkg_cpe_cache: dict[tuple[str, str, str], list[tuple[str, str, str, str]]] = {}
    for sbom in sboms.values():
        for pkg in sbom.packages:
            parsed_cpes: list[tuple[str, str, str, str]] = []
            for cpe in pkg.cpes:
                part, cv, cp, cver = parse_cpe23(cpe)
                if cv and cp:
                    vp_pairs.add((cv, cp))
                    parsed_cpes.append((cpe, cv, cp, cver))
            pkg_cpe_cache[(pkg.vendor_id, pkg.package_name, pkg.package_version)] = parsed_cpes

    conn = sqlite3.connect(db_path)
    try:
        candidates = _load_candidate_rules(conn, vp_pairs)
    finally:
        conn.close()

    profiles: dict[str, VendorCVEProfile] = {}
    for vid, sbom in sboms.items():
        # Map unique cve_id -> accumulated metadata for this vendor
        cve_acc: dict[str, dict[str, Any]] = {}
        future_filtered = 0
        warnings = list(sbom.warnings)
        scored_affected_pkgs: set[str] = set()

        for pkg in sbom.packages:
            pkg_label = f"{pkg.package_name}@{pkg.package_version}"
            parsed_cpes = pkg_cpe_cache.get((pkg.vendor_id, pkg.package_name, pkg.package_version), [])
            for raw_cpe, cv, cp, cver in parsed_cpes:
                cand_list = candidates.get((cv, cp))
                if not cand_list:
                    continue
                ver_to_match = pkg.package_version or cver
                for rule, published, eff_cvss, cvss_src, epss_raw in cand_list:
                    if not matches_cpe_rule(ver_to_match, rule):
                        continue
                    pub_dt = parse_iso_utc(published)
                    if pub_dt is not None and pub_dt > t_assessment:
                        future_filtered += 1
                        continue

                    cid = rule.cve_id
                    if cid not in cve_acc:
                        cve_acc[cid] = {
                            "cve_id": cid,
                            "published": published,
                            "effective_cvss": eff_cvss,
                            "cvss_source": cvss_src,
                            "epss_raw": epss_raw,
                            "packages": set(),
                            "cpes": set(),
                        }
                    cve_acc[cid]["packages"].add(pkg_label)
                    cve_acc[cid]["cpes"].add(raw_cpe)

        if future_filtered > 0:
            warnings.append(
                f"{vid}: Filtered {future_filtered} CVE match(es) with published > T_assessment (temporal leakage guard)."
            )

        scored_cves: list[EnrichedCVE] = []
        unscored_cves: list[EnrichedCVE] = []
        epss_missing_cnt = 0

        for cid in sorted(cve_acc.keys()):
            rec = cve_acc[cid]
            eff_cvss = rec["effective_cvss"]
            epss_raw = rec["epss_raw"]
            pkgs_sorted = tuple(sorted(rec["packages"]))
            cpes_sorted = tuple(sorted(rec["cpes"]))

            if eff_cvss is None:
                unscored_cves.append(
                    EnrichedCVE(
                        cve_id=cid,
                        published=rec["published"],
                        effective_cvss=None,
                        cvss_source=rec["cvss_source"],
                        cvss_missing=True,
                        epss_raw=float(epss_raw) if epss_raw is not None else None,
                        epss_eff=None,
                        epss_missing=epss_raw is None,
                        affected_packages=pkgs_sorted,
                        affected_package_count=len(pkgs_sorted),
                        matched_cpes=cpes_sorted,
                    )
                )
                continue

            cvss_val = float(eff_cvss)
            if epss_raw is None:
                epss_missing = True
                epss_eff = _select_epss_prior(cvss_val, priors)
                epss_missing_cnt += 1
            else:
                epss_missing = False
                epss_eff = float(epss_raw)

            scored_affected_pkgs.update(pkgs_sorted)
            scored_cves.append(
                EnrichedCVE(
                    cve_id=cid,
                    published=rec["published"],
                    effective_cvss=cvss_val,
                    cvss_source=rec["cvss_source"],
                    cvss_missing=False,
                    epss_raw=float(epss_raw) if epss_raw is not None else None,
                    epss_eff=epss_eff,
                    epss_missing=epss_missing,
                    affected_packages=pkgs_sorted,
                    affected_package_count=len(pkgs_sorted),
                    matched_cpes=cpes_sorted,
                )
            )

        if epss_missing_cnt > 0:
            warnings.append(
                f"{vid}: {epss_missing_cnt} scored CVE(s) lacked EPSS and used conservative CVSS-band median priors."
            )

        total_unique = len(scored_cves) + len(unscored_cves)
        unscored_cnt = len(unscored_cves)
        unscored_ratio = round(unscored_cnt / total_unique, 6) if total_unique > 0 else 0.0

        profiles[vid] = VendorCVEProfile(
            vendor_id=vid,
            vendor_group=sbom.vendor_group,
            raw_packages=sbom.raw_packages,
            dedup_packages=sbom.dedup_packages,
            cpe_coverage_pct=sbom.cpe_coverage_pct,
            packages_without_cpe=sbom.packages_without_cpe,
            total_unique_cves=total_unique,
            scored_cves=scored_cves,
            unscored_cves=unscored_cves,
            unscored_cve_count=unscored_cnt,
            unscored_cve_ratio=unscored_ratio,
            epss_missing_count=epss_missing_cnt,
            future_leakage_filtered_count=future_filtered,
            affected_scored_package_count=len(scored_affected_pkgs),
            warnings=warnings,
        )
    return profiles
