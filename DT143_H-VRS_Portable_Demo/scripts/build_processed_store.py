"""Build normalized SQLite store, Parquet SBOM table, data manifest, and quality reports for DT143."""

from __future__ import annotations

import csv
import gzip
import hashlib
import json
import re
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
FETCH_META_PATH = PROJECT_ROOT / "data" / "raw" / "fetch_metadata.json"
SBOM_LOG_PATH = PROJECT_ROOT / "data" / "sboms" / "sbom_collection_log.json"
VENDORS_LOCK_PATH = PROJECT_ROOT / "configs" / "vendors_lock.json"
SCHEMAS_DIR = PROJECT_ROOT / "configs" / "schemas"

SQLITE_PATH = PROJECT_ROOT / "data" / "processed" / "vuln_store.sqlite"
PARQUET_PATH = PROJECT_ROOT / "data" / "processed" / "sbom_packages.parquet"
MANIFEST_PATH = PROJECT_ROOT / "data" / "manifest.json"
QUALITY_JSON_PATH = PROJECT_ROOT / "artifacts" / "data_quality_report.json"
QUALITY_MD_PATH = PROJECT_ROOT / "docs" / "data_quality_summary.md"


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _pick_metric(metrics_list: list[dict[str, Any]] | None) -> dict[str, Any] | None:
    if not metrics_list:
        return None
    for m in metrics_list:
        if m.get("type") == "Primary":
            return m
    return metrics_list[0]


def _split_cpe23(criteria: str) -> tuple[str, str, str, str]:
    # CPE 2.3 format: cpe:2.3:<part>:<vendor>:<product>:<version>:...
    parts = re.split(r"(?<!\\):", criteria)
    if len(parts) >= 6 and parts[0] == "cpe" and parts[1] == "2.3":
        return parts[2], parts[3], parts[4], parts[5]
    return "", "", "", ""


def _parse_nvd_feeds(nvd_feeds: list[dict[str, Any]]) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    raw_cve_records = 0
    duplicate_cves_resolved = 0
    dedup_cves: dict[str, dict[str, Any]] = {}

    for feed in sorted(nvd_feeds, key=lambda x: x["year"]):
        gz_path = PROJECT_ROOT / feed["file_path"]
        print(f"[NVD] Parsing {feed['file_path']}...")
        with gzip.open(gz_path, "rt", encoding="utf-8") as f:
            doc = json.load(f)

        vulns = doc.get("vulnerabilities", [])
        raw_cve_records += len(vulns)
        for item in vulns:
            cve = item.get("cve", {})
            cid = cve.get("id")
            if not cid:
                continue
            last_mod = cve.get("lastModified") or ""
            prev = dedup_cves.get(cid)
            if prev is not None:
                duplicate_cves_resolved += 1
                if last_mod >= prev.get("lastModified", ""):
                    dedup_cves[cid] = cve
            else:
                dedup_cves[cid] = cve

    rejected_count = 0
    active_cves: dict[str, dict[str, Any]] = {}
    for cid, cve in dedup_cves.items():
        status = (cve.get("vulnStatus") or "").strip()
        if status.upper() == "REJECTED":
            rejected_count += 1
            continue
        active_cves[cid] = cve

    stats = {
        "feeds_processed": len(nvd_feeds),
        "raw_cve_records": raw_cve_records,
        "unique_cves_before_filter": len(dedup_cves),
        "duplicate_cves_resolved": duplicate_cves_resolved,
        "rejected_cve_count": rejected_count,
        "active_unique_cves": len(active_cves),
    }
    return active_cves, stats


def _extract_cve_and_cpe_rows(
    active_cves: dict[str, dict[str, Any]],
) -> tuple[list[tuple[Any, ...]], list[tuple[Any, ...]], dict[str, Any]]:
    cve_rows: list[tuple[Any, ...]] = []
    cpe_rows: list[tuple[Any, ...]] = []

    v31_cnt = 0
    v30_cnt = 0
    v2_cnt = 0
    missing_cvss_cnt = 0
    published_dates: list[str] = []

    for cid, cve in active_cves.items():
        published = cve.get("published") or ""
        last_mod = cve.get("lastModified") or ""
        status = cve.get("vulnStatus") or ""
        if published:
            published_dates.append(published)

        metrics = cve.get("metrics") or {}
        m31 = _pick_metric(metrics.get("cvssMetricV31"))
        m30 = _pick_metric(metrics.get("cvssMetricV30"))
        m2 = _pick_metric(metrics.get("cvssMetricV2"))

        s31 = m31.get("cvssData", {}).get("baseScore") if m31 else None
        v31_vec = m31.get("cvssData", {}).get("vectorString") if m31 else None
        s30 = m30.get("cvssData", {}).get("baseScore") if m30 else None
        s2 = m2.get("cvssData", {}).get("baseScore") if m2 else None

        if s31 is not None:
            eff_cvss = float(s31)
            cvss_source = "cvss_v31"
            v31_cnt += 1
        elif s30 is not None:
            eff_cvss = float(s30)
            cvss_source = "cvss_v30"
            v30_cnt += 1
        elif s2 is not None:
            eff_cvss = float(s2)
            cvss_source = "cvss_v2"
            v2_cnt += 1
        else:
            eff_cvss = None
            cvss_source = "missing"
            missing_cvss_cnt += 1

        cwes: list[str] = []
        seen_cwe: set[str] = set()
        for w in cve.get("weaknesses") or []:
            for desc in w.get("description") or []:
                val = (desc.get("value") or "").strip()
                if val and val not in seen_cwe:
                    seen_cwe.add(val)
                    cwes.append(val)

        cve_rows.append(
            (
                cid,
                published,
                last_mod,
                status,
                float(s31) if s31 is not None else None,
                v31_vec,
                float(s30) if s30 is not None else None,
                float(s2) if s2 is not None else None,
                eff_cvss,
                cvss_source,
                json.dumps(cwes),
            )
        )

        for cfg in cve.get("configurations") or []:
            for node in cfg.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if match.get("vulnerable") is not True:
                        continue
                    criteria = match.get("criteria") or ""
                    part, vendor, product, version = _split_cpe23(criteria)
                    cpe_rows.append(
                        (
                            cid,
                            criteria,
                            part,
                            vendor,
                            product,
                            version,
                            match.get("versionStartIncluding"),
                            match.get("versionStartExcluding"),
                            match.get("versionEndIncluding"),
                            match.get("versionEndExcluding"),
                        )
                    )

    total_active = len(cve_rows)
    metric_stats = {
        "cvss_v31_count": v31_cnt,
        "cvss_v30_count": v30_cnt,
        "cvss_v2_count": v2_cnt,
        "missing_cvss_count": missing_cvss_cnt,
        "missing_cvss_pct": round(100.0 * missing_cvss_cnt / max(total_active, 1), 3),
        "cpe_match_rows": len(cpe_rows),
        "published_min": min(published_dates) if published_dates else "",
        "published_max": max(published_dates) if published_dates else "",
    }
    return cve_rows, cpe_rows, metric_stats


def _parse_epss(epss_feed: dict[str, Any], active_cve_ids: set[str]) -> tuple[list[tuple[str, float, float]], dict[str, Any]]:
    gz_path = PROJECT_ROOT / epss_feed["file_path"]
    raw_rows = 0
    epss_map: dict[str, tuple[float, float]] = {}

    with gzip.open(gz_path, "rt", encoding="utf-8", newline="") as f:
        lines = (ln for ln in f if not ln.startswith("#"))
        reader = csv.DictReader(lines)
        for row in reader:
            raw_rows += 1
            cid = (row.get("cve") or "").strip()
            if not cid:
                continue
            epss_map[cid] = (float(row["epss"]), float(row["percentile"]))

    rows = [(cid, vals[0], vals[1]) for cid, vals in epss_map.items()]
    epss_cids = set(epss_map.keys())
    with_epss = len(active_cve_ids & epss_cids)
    missing_epss = len(active_cve_ids) - with_epss

    stats = {
        "model_version": epss_feed["model_version"],
        "score_date": epss_feed["score_date"],
        "raw_rows": raw_rows,
        "unique_cves": len(epss_map),
        "cves_with_epss_count": with_epss,
        "cves_missing_epss_count": missing_epss,
        "cves_missing_epss_pct": round(100.0 * missing_epss / max(len(active_cve_ids), 1), 3),
    }
    return rows, stats


def _extract_cpes_from_artifact(artifact: dict[str, Any]) -> list[str]:
    out: list[str] = []
    for entry in artifact.get("cpes") or []:
        if isinstance(entry, dict):
            c = entry.get("cpe") or ""
        else:
            c = str(entry)
        if c and c not in out:
            out.append(c)
    return sorted(out)


def _parse_sboms(vendors_data: dict[str, Any]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    raw_total = 0
    dedup_rows: list[dict[str, Any]] = []
    ecosystem_counts: Counter[str] = Counter()
    per_vendor: list[dict[str, Any]] = []

    for v in vendors_data["vendors"]:
        vid = v["vendor_id"]
        group = v["group"]
        image_ref = f"{v['image_repo']}:{v['pinned_tag']}"
        sbom_path = PROJECT_ROOT / "data" / "sboms" / f"{vid}.syft.json"
        sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
        artifacts = sbom.get("artifacts") or []
        raw_total += len(artifacts)

        seen_keys: set[tuple[str, str, str, str, str]] = set()
        vendor_dedup = 0
        vendor_with_cpe = 0
        vendor_types: Counter[str] = Counter()

        for art in artifacts:
            pkg_name = str(art.get("name") or "").strip()
            pkg_ver = str(art.get("version") or "").strip()
            pkg_type = str(art.get("type") or "unknown").strip()
            purl = str(art.get("purl") or "").strip()
            cpes_list = _extract_cpes_from_artifact(art)
            cpes_json = json.dumps(cpes_list)

            key = (pkg_name, pkg_ver, pkg_type, purl, cpes_json)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            vendor_dedup += 1
            vendor_types[pkg_type] += 1
            ecosystem_counts[pkg_type] += 1
            if cpes_list:
                vendor_with_cpe += 1

            dedup_rows.append(
                {
                    "vendor_id": vid,
                    "vendor_group": group,
                    "package_name": pkg_name,
                    "package_version": pkg_ver,
                    "package_type": pkg_type,
                    "purl": purl,
                    "cpes_json": cpes_json,
                    "cpe_count": len(cpes_list),
                }
            )

        per_vendor.append(
            {
                "vendor_id": vid,
                "group": group,
                "image_ref": image_ref,
                "raw_packages": len(artifacts),
                "dedup_packages": vendor_dedup,
                "duplicates_removed": len(artifacts) - vendor_dedup,
                "packages_with_cpe": vendor_with_cpe,
                "cpe_coverage_pct": round(100.0 * vendor_with_cpe / max(vendor_dedup, 1), 2),
                "package_types": dict(sorted(vendor_types.items())),
            }
        )

    dedup_total = len(dedup_rows)
    with_cpe_total = sum(1 for r in dedup_rows if r["cpe_count"] > 0)
    sbom_stats = {
        "total_vendors": len(per_vendor),
        "raw_packages_total": raw_total,
        "dedup_packages_total": dedup_total,
        "duplicates_removed": raw_total - dedup_total,
        "packages_with_cpe_total": with_cpe_total,
        "cpe_coverage_pct": round(100.0 * with_cpe_total / max(dedup_total, 1), 2),
        "ecosystem_counts": dict(sorted(ecosystem_counts.items())),
        "per_vendor": per_vendor,
    }
    return dedup_rows, sbom_stats


def _write_sqlite(
    cve_rows: list[tuple[Any, ...]],
    cpe_rows: list[tuple[Any, ...]],
    epss_rows: list[tuple[str, float, float]],
    sbom_rows: list[dict[str, Any]],
) -> None:
    SQLITE_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = SQLITE_PATH.with_suffix(".sqlite.tmp")
    tmp_db.unlink(missing_ok=True)

    conn = sqlite3.connect(tmp_db)
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode = WAL;")
        cur.execute("PRAGMA synchronous = NORMAL;")

        cur.execute(
            """
            CREATE TABLE cves (
                cve_id TEXT PRIMARY KEY,
                published TEXT,
                last_modified TEXT,
                vuln_status TEXT,
                cvss_v31_score REAL,
                cvss_v31_vector TEXT,
                cvss_v30_score REAL,
                cvss_v2_score REAL,
                effective_cvss REAL,
                cvss_source TEXT,
                cwe_ids TEXT
            );
            """
        )
        cur.execute(
            """
            CREATE TABLE cve_cpe_matches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cve_id TEXT NOT NULL,
                criteria TEXT NOT NULL,
                cpe_part TEXT,
                cpe_vendor TEXT,
                cpe_product TEXT,
                cpe_version TEXT,
                version_start_including TEXT,
                version_start_excluding TEXT,
                version_end_including TEXT,
                version_end_excluding TEXT
            );
            """
        )
        cur.execute(
            """
            CREATE TABLE epss (
                cve_id TEXT PRIMARY KEY,
                epss_score REAL NOT NULL,
                percentile REAL NOT NULL
            );
            """
        )
        cur.execute(
            """
            CREATE TABLE sbom_packages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                vendor_id TEXT NOT NULL,
                vendor_group TEXT NOT NULL,
                package_name TEXT NOT NULL,
                package_version TEXT NOT NULL,
                package_type TEXT NOT NULL,
                purl TEXT,
                cpes_json TEXT NOT NULL,
                cpe_count INTEGER NOT NULL
            );
            """
        )

        cur.executemany(
            "INSERT INTO cves VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            cve_rows,
        )
        cur.executemany(
            """
            INSERT INTO cve_cpe_matches (
                cve_id, criteria, cpe_part, cpe_vendor, cpe_product, cpe_version,
                version_start_including, version_start_excluding,
                version_end_including, version_end_excluding
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            cpe_rows,
        )
        cur.executemany("INSERT INTO epss VALUES (?, ?, ?)", epss_rows)
        cur.executemany(
            """
            INSERT INTO sbom_packages (
                vendor_id, vendor_group, package_name, package_version,
                package_type, purl, cpes_json, cpe_count
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    r["vendor_id"],
                    r["vendor_group"],
                    r["package_name"],
                    r["package_version"],
                    r["package_type"],
                    r["purl"],
                    r["cpes_json"],
                    r["cpe_count"],
                )
                for r in sbom_rows
            ],
        )

        cur.execute("CREATE INDEX idx_cves_published ON cves(published);")
        cur.execute("CREATE INDEX idx_cpe_vendor_product ON cve_cpe_matches(cpe_vendor, cpe_product);")
        cur.execute("CREATE INDEX idx_cpe_product ON cve_cpe_matches(cpe_product);")
        cur.execute("CREATE INDEX idx_cpe_cve_id ON cve_cpe_matches(cve_id);")
        cur.execute("CREATE INDEX idx_sbom_vendor_id ON sbom_packages(vendor_id);")
        cur.execute("CREATE INDEX idx_sbom_pkg_name ON sbom_packages(package_name);")

        conn.commit()
    finally:
        conn.close()

    tmp_db.replace(SQLITE_PATH)


def _validate_schema(instance: dict[str, Any], schema_filename: str) -> None:
    schema = json.loads((SCHEMAS_DIR / schema_filename).read_text(encoding="utf-8"))
    jsonschema.validate(instance=instance, schema=schema)


def _write_quality_markdown(report: dict[str, Any]) -> None:
    nvd = report["nvd_stats"]
    epss = report["epss_stats"]
    sbom = report["sbom_stats"]

    lines = [
        "# Báo cáo Chất lượng Dữ liệu Phase 1 — Đồ án DT143 (H-VRS)",
        "",
        f"- **Mốc thời gian chống rò rỉ dữ liệu (`T_assessment`):** `{report['t_assessment_utc']}`",
        f"- **Thời điểm tổng hợp báo cáo (UTC):** `{report['generated_at_utc']}`",
        "",
        "## 1. Thống kê Dữ liệu NIST NVD JSON 2.0 (2015–2026)",
        "",
        "| Chỉ số | Giá trị |",
        "|---|---|",
        f"| Số feed theo năm đã xử lý | {nvd['feeds_processed']} (2015–2026) |",
        f"| Tổng bản ghi CVE thô | {nvd['raw_cve_records']:,} |",
        f"| Trùng lặp giữa các feed đã hợp nhất | {nvd['duplicate_cves_resolved']:,} |",
        f"| CVE trạng thái `REJECTED` đã loại bỏ | {nvd['rejected_cve_count']:,} |",
        f"| **CVE hợp lệ sau làm sạch (`active_unique_cves`)** | **{nvd['active_unique_cves']:,}** |",
        f"| Phân bổ CVSS nguồn (v3.1 / v3.0 / v2.0) | {nvd['cvss_v31_count']:,} / {nvd['cvss_v30_count']:,} / {nvd['cvss_v2_count']:,} |",
        f"| CVE thiếu CVSS (được gắn nhãn `missing`) | {nvd['missing_cvss_count']:,} ({nvd['missing_cvss_pct']}%) |",
        f"| Tổng dòng ánh xạ CPE (`vulnerable = true`) | {nvd['cpe_match_rows']:,} |",
        f"| Dải thời gian `published` | `{nvd['published_min']}` → `{nvd['published_max']}` |",
        "",
        "## 2. Thống kê Dữ liệu FIRST EPSS",
        "",
        "| Chỉ số | Giá trị |",
        "|---|---|",
        f"| Phiên bản mô hình (`model_version`) | `{epss['model_version']}` |",
        f"| Ngày chốt điểm (`score_date`) | `{epss['score_date']}` |",
        f"| Tổng số CVE có điểm EPSS | {epss['unique_cves']:,} (thô: {epss['raw_rows']:,}) |",
        f"| CVE NVD hợp lệ có đối chiếu EPSS | {epss['cves_with_epss_count']:,} |",
        f"| CVE NVD hợp lệ thiếu điểm EPSS | {epss['cves_missing_epss_count']:,} ({epss['cves_missing_epss_pct']}%) |",
        "",
        "## 3. Thống kê Kiểm kê SBOM trên 20 Docker Images",
        "",
        f"- **Tổng số gói thô:** {sbom['raw_packages_total']:,} → **Sau loại trùng:** {sbom['dedup_packages_total']:,} (loại {sbom['duplicates_removed']:,} bản ghi trùng).",
        f"- **Tỷ lệ gói có CPE:** {sbom['packages_with_cpe_total']:,}/{sbom['dedup_packages_total']:,} (**{sbom['cpe_coverage_pct']}%**).",
        f"- **Phân bổ hệ sinh thái gói:** `{json.dumps(sbom['ecosystem_counts'])}`",
        "",
        "| Vendor ID | Nhóm | Image | Gói thô | Sau loại trùng | Có CPE | Phủ CPE (%) | Hệ sinh thái chính |",
        "|---|---|---|---:|---:|---:|---:|---|",
    ]
    for pv in sbom["per_vendor"]:
        eco_str = ", ".join(f"{k}:{val}" for k, val in pv["package_types"].items())
        lines.append(
            f"| `{pv['vendor_id']}` | `{pv['group']}` | `{pv['image_ref']}` | "
            f"{pv['raw_packages']} | {pv['dedup_packages']} | {pv['packages_with_cpe']} | "
            f"{pv['cpe_coverage_pct']}% | {eco_str} |"
        )
    lines.append("")
    QUALITY_MD_PATH.write_text("\n".join(lines), encoding="utf-8")


def main() -> int:
    fetch_meta = json.loads(FETCH_META_PATH.read_text(encoding="utf-8"))
    sbom_log = json.loads(SBOM_LOG_PATH.read_text(encoding="utf-8"))
    vendors_data = json.loads(VENDORS_LOCK_PATH.read_text(encoding="utf-8"))

    _validate_schema(vendors_data, "vendors_lock_schema.json")

    active_cves, nvd_base_stats = _parse_nvd_feeds(fetch_meta["nvd_feeds"])
    cve_rows, cpe_rows, nvd_metric_stats = _extract_cve_and_cpe_rows(active_cves)
    epss_rows, epss_stats = _parse_epss(fetch_meta["epss_feed"], set(active_cves.keys()))
    sbom_rows, sbom_stats = _parse_sboms(vendors_data)

    print(f"[SQLite] Writing {SQLITE_PATH.relative_to(PROJECT_ROOT)}...")
    _write_sqlite(cve_rows, cpe_rows, epss_rows, sbom_rows)

    print(f"[Parquet] Writing {PARQUET_PATH.relative_to(PROJECT_ROOT)}...")
    df_sbom = pd.DataFrame(sbom_rows)
    df_sbom.to_parquet(PARQUET_PATH, index=False, engine="pyarrow")

    now_utc = datetime.now(timezone.utc).isoformat()
    t_assessment = fetch_meta["t_assessment_utc"]

    # Build data/manifest.json
    manifest_sources: list[dict[str, Any]] = []
    for feed in fetch_meta["nvd_feeds"]:
        manifest_sources.append(
            {
                "source_id": feed["source_id"],
                "category": "nvd_feed",
                "source_url": feed["source_url"],
                "downloaded_at_utc": feed["downloaded_at_utc"],
                "version_or_model": feed["version_or_model"],
                "license_and_terms": feed["license_and_terms"],
                "file_path": feed["file_path"],
                "size_bytes": feed["size_bytes"],
                "sha256": feed["sha256"],
            }
        )
    ep = fetch_meta["epss_feed"]
    manifest_sources.append(
        {
            "source_id": ep["source_id"],
            "category": "epss_scores",
            "source_url": ep["source_url"],
            "downloaded_at_utc": ep["downloaded_at_utc"],
            "version_or_model": ep["version_or_model"],
            "license_and_terms": ep["license_and_terms"],
            "file_path": ep["file_path"],
            "size_bytes": ep["size_bytes"],
            "sha256": ep["sha256"],
        }
    )
    for rec in sbom_log["records"]:
        manifest_sources.append(
            {
                "source_id": f"sbom_{rec['vendor_id']}",
                "category": "docker_sbom",
                "source_url": rec["source_url"],
                "downloaded_at_utc": rec["downloaded_at_utc"],
                "version_or_model": f"{rec['repo_digest']} | syft={rec['syft_version']} ({rec['scan_method']})",
                "license_and_terms": rec["license_and_terms"],
                "file_path": rec["sbom_file_path"],
                "size_bytes": rec["sbom_size_bytes"],
                "sha256": rec["sbom_sha256"],
            }
        )
    for store_id, path, desc in [
        ("sqlite_vuln_store", SQLITE_PATH, "Normalized NVD 2.0 + EPSS + SBOM SQLite Store"),
        ("parquet_sbom_packages", PARQUET_PATH, "Normalized Deduplicated SBOM Packages Parquet"),
    ]:
        manifest_sources.append(
            {
                "source_id": store_id,
                "category": "processed_store",
                "source_url": "local-pipeline://scripts/build_processed_store.py",
                "downloaded_at_utc": now_utc,
                "version_or_model": desc,
                "license_and_terms": "Derived locally from public NVD, FIRST EPSS, and OSS Docker SBOM datasets",
                "file_path": path.relative_to(PROJECT_ROOT).as_posix(),
                "size_bytes": path.stat().st_size,
                "sha256": _sha256_file(path),
            }
        )

    manifest = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "t_assessment_utc": t_assessment,
        "generated_at_utc": now_utc,
        "total_entries": len(manifest_sources),
        "sources": manifest_sources,
    }
    _validate_schema(manifest, "manifest_schema.json")
    MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    quality_report = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "t_assessment_utc": t_assessment,
        "generated_at_utc": now_utc,
        "nvd_stats": {**nvd_base_stats, **nvd_metric_stats},
        "epss_stats": epss_stats,
        "sbom_stats": sbom_stats,
    }
    _validate_schema(quality_report, "data_quality_schema.json")
    QUALITY_JSON_PATH.write_text(
        json.dumps(quality_report, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    _write_quality_markdown(quality_report)

    print("Processed store, manifest, and quality reports built and schema-validated successfully!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
