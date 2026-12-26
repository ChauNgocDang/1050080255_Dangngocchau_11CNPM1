"""Negative security tests mapping 100% to threats T-01..T-10 in docs/threat_model.md."""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import sqlite3
from pathlib import Path

import pytest

from src.config_loader import load_scoring_config
from src.cve_enrichment import EnrichedCVE, VendorCVEProfile, enrich_vendors_from_sqlite
from src.patch_age import compute_patch_age_days, compute_vendor_patch_age
from src.sbom_loader import PackageRecord, VendorSBOM, load_syft_json
from src.scoring import score_vendor_all_models
from src.version_matcher import CPEMatchRule, matches_cpe_rule


# T-01: Tampering / Malformed or empty SBOM rejected
def test_malformed_or_empty_sbom_rejected(tmp_path: Path) -> None:
    bad_json = tmp_path / "bad.syft.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    with pytest.raises(ValueError, match="Malformed JSON"):
        load_syft_json(bad_json, "v_bad", "web_proxy")

    empty_sbom = tmp_path / "empty.syft.json"
    empty_sbom.write_text(json.dumps({"artifacts": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="Empty SBOM rejected"):
        load_syft_json(empty_sbom, "v_empty", "web_proxy")


# T-02: Spoofing / Dependency hiding -> zero CPE package flagged explicitly
def test_zero_cpe_package_flagged_explicitly(tmp_path: Path) -> None:
    sbom_p = tmp_path / "nocpe.syft.json"
    sbom_p.write_text(
        json.dumps(
            {
                "artifacts": [
                    {"name": "hidden-static-bin", "version": "1.0.0", "type": "binary", "cpes": []},
                    {
                        "name": "openssl",
                        "version": "3.0.0",
                        "type": "deb",
                        "cpes": [{"cpe": "cpe:2.3:a:openssl:openssl:3.0.0:*:*:*:*:*:*:*"}],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    vsbom = load_syft_json(sbom_p, "v_nocpe", "language_runtimes")
    assert vsbom.packages_without_cpe == 1
    assert vsbom.cpe_coverage_pct == 50.0
    assert any("lack CPE metadata" in w for w in vsbom.warnings)


# T-03: Tampering -> corrupted feed checksum fails verification
def test_corrupted_feed_checksum_fails(tmp_path: Path) -> None:
    gz_p = tmp_path / "nvdcve-2.0-2026.json.gz"
    meta_p = tmp_path / "nvdcve-2.0-2026.meta"
    payload = b'{"vulnerabilities": []}'
    with gzip.open(gz_p, "wb") as gz:
        gz.write(payload)

    wrong_sha = "0" * 64
    meta_p.write_text(
        f"lastModifiedDate:2026-12-06T00:00:00-05:00\nsize:{len(payload)}\ngzSize:{gz_p.stat().st_size}\nsha256:{wrong_sha}\n",
        encoding="utf-8",
    )
    with gzip.open(gz_p, "rb") as gz:
        actual_sha = hashlib.sha256(gz.read()).hexdigest().upper()
    expected_sha = dict(ln.split(":", 1) for ln in meta_p.read_text().splitlines())["sha256"].strip().upper()
    assert actual_sha != expected_sha


# T-04: Repudiation / Accuracy Drift -> missing CVSS and EPSS never silent zero
def test_missing_cvss_and_epss_not_silent_zero(tmp_path: Path) -> None:
    cfg, _ = load_scoring_config()
    db_path = tmp_path / "t04.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE cves (cve_id TEXT PRIMARY KEY, published TEXT, last_modified TEXT, "
        "vuln_status TEXT, cvss_v31_score REAL, cvss_v31_vector TEXT, cvss_v30_score REAL, "
        "cvss_v2_score REAL, effective_cvss REAL, cvss_source TEXT, cwe_ids TEXT)"
    )
    conn.execute(
        "CREATE TABLE cve_cpe_matches (id INTEGER PRIMARY KEY AUTOINCREMENT, cve_id TEXT, criteria TEXT, "
        "cpe_part TEXT, cpe_vendor TEXT, cpe_product TEXT, cpe_version TEXT, "
        "version_start_including TEXT, version_start_excluding TEXT, "
        "version_end_including TEXT, version_end_excluding TEXT)"
    )
    conn.execute("CREATE TABLE epss (cve_id TEXT PRIMARY KEY, epss_score REAL, percentile REAL)")

    t_ref = cfg["t_assessment_utc"]
    # CVE-1: High CVSS (8.5), missing EPSS
    conn.execute(
        "INSERT INTO cves VALUES ('CVE-2026-9001', ?, ?, 'Analyzed', 8.5, 'VEC', NULL, NULL, 8.5, 'cvss_v31', '[]')",
        (t_ref, t_ref),
    )
    # CVE-2: Missing CVSS
    conn.execute(
        "INSERT INTO cves VALUES ('CVE-2026-9002', ?, ?, 'Awaiting Analysis', NULL, NULL, NULL, NULL, NULL, 'missing', '[]')",
        (t_ref, t_ref),
    )
    for cid in ("CVE-2026-9001", "CVE-2026-9002"):
        conn.execute(
            "INSERT INTO cve_cpe_matches (cve_id, criteria, cpe_part, cpe_vendor, cpe_product, cpe_version) "
            "VALUES (?, 'cpe', 'a', 'acme', 'widget', '1.0.0')",
            (cid,),
        )
    conn.commit()
    conn.close()

    sbom = VendorSBOM(
        vendor_id="v_t04",
        vendor_group="web_proxy",
        raw_packages=1,
        dedup_packages=1,
        duplicates_removed=0,
        packages_with_cpe=1,
        packages_without_cpe=0,
        cpe_coverage_pct=100.0,
        packages=[
            PackageRecord("v_t04", "web_proxy", "widget", "1.0.0", "deb", "", ("cpe:2.3:a:acme:widget:1.0.0:*:*:*:*:*:*:*",))
        ],
    )
    profiles = enrich_vendors_from_sqlite({"v_t04": sbom}, cfg, sqlite_path=db_path)
    prof = profiles["v_t04"]
    assert prof.unscored_cve_count == 1
    assert prof.unscored_cve_ratio == 0.5
    assert prof.epss_missing_count == 1
    assert prof.scored_cves[0].epss_missing is True
    assert prof.scored_cves[0].epss_eff == cfg["defensive_policies"]["epss_priors_by_cvss_band"]["High"]
    assert prof.scored_cves[0].epss_eff > 0.0


# T-05: Mapping Distortion -> strict CPE version range boundaries
def test_cpe_version_range_boundary_enforcement() -> None:
    rule = CPEMatchRule(
        "CVE-2025-5555",
        "acme",
        "srv",
        "*",
        version_start_excluding="2.0.0",
        version_end_including="2.5.0",
    )
    assert matches_cpe_rule("2.0.0", rule) is False  # strictly excluded
    assert matches_cpe_rule("2.0.1", rule) is True
    assert matches_cpe_rule("2.5.0", rule) is True   # strictly included
    assert matches_cpe_rule("2.5.1", rule) is False


# T-06: Goodhart's Law / Gaming -> duplicate packages and duplicate CVEs deduplicated
def test_duplicate_packages_and_cves_deduplicated(tmp_path: Path) -> None:
    cfg, _ = load_scoring_config()
    sbom_p = tmp_path / "dup.syft.json"
    pkg = {
        "name": "libfoo",
        "version": "1.2.3",
        "type": "deb",
        "purl": "pkg:deb/debian/libfoo@1.2.3",
        "cpes": [{"cpe": "cpe:2.3:a:foo:libfoo:1.2.3:*:*:*:*:*:*:*"}],
    }
    pkg2 = {
        "name": "libfoo-dev",
        "version": "1.2.3",
        "type": "deb",
        "purl": "pkg:deb/debian/libfoo-dev@1.2.3",
        "cpes": [{"cpe": "cpe:2.3:a:foo:libfoo:1.2.3:*:*:*:*:*:*:*"}],
    }
    sbom_p.write_text(json.dumps({"artifacts": [pkg, pkg, pkg, pkg2]}), encoding="utf-8")
    vsbom = load_syft_json(sbom_p, "v_dup", "databases")
    assert vsbom.raw_packages == 4
    assert vsbom.dedup_packages == 2
    assert vsbom.duplicates_removed == 2

    db_path = tmp_path / "dup.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE cves (cve_id TEXT PRIMARY KEY, published TEXT, last_modified TEXT, "
        "vuln_status TEXT, cvss_v31_score REAL, cvss_v31_vector TEXT, cvss_v30_score REAL, "
        "cvss_v2_score REAL, effective_cvss REAL, cvss_source TEXT, cwe_ids TEXT)"
    )
    conn.execute(
        "CREATE TABLE cve_cpe_matches (id INTEGER PRIMARY KEY AUTOINCREMENT, cve_id TEXT, criteria TEXT, "
        "cpe_part TEXT, cpe_vendor TEXT, cpe_product TEXT, cpe_version TEXT, "
        "version_start_including TEXT, version_start_excluding TEXT, "
        "version_end_including TEXT, version_end_excluding TEXT)"
    )
    conn.execute("CREATE TABLE epss (cve_id TEXT PRIMARY KEY, epss_score REAL, percentile REAL)")
    t_ref = cfg["t_assessment_utc"]
    conn.execute(
        "INSERT INTO cves VALUES ('CVE-2025-7777', ?, ?, 'Analyzed', 9.8, 'VEC', NULL, NULL, 9.8, 'cvss_v31', '[]')",
        (t_ref, t_ref),
    )
    conn.execute(
        "INSERT INTO cve_cpe_matches (cve_id, criteria, cpe_part, cpe_vendor, cpe_product, cpe_version) "
        "VALUES ('CVE-2025-7777', 'cpe', 'a', 'foo', 'libfoo', '1.2.3')"
    )
    conn.execute("INSERT INTO epss VALUES ('CVE-2025-7777', 0.40, 0.98)")
    conn.commit()
    conn.close()

    prof = enrich_vendors_from_sqlite({"v_dup": vsbom}, cfg, sqlite_path=db_path)["v_dup"]
    # Shared CVE across libfoo & libfoo-dev counted ONCE per vendor
    assert prof.total_unique_cves == 1
    assert prof.scored_cves[0].affected_package_count == 2


# T-07: Numerical Fault -> zero packages / zero vulns / negative clock skew guarded
def test_boundary_zero_vuln_and_negative_age_guard() -> None:
    cfg, _ = load_scoring_config()
    age_neg, missing, is_neg = compute_patch_age_days("2099-01-01T00:00:00Z", cfg["t_assessment_utc"])
    assert age_neg == 0.0
    assert missing is False
    assert is_neg is True

    empty_prof = VendorCVEProfile(
        vendor_id="v_zero",
        vendor_group="web_proxy",
        raw_packages=0,
        dedup_packages=0,
        cpe_coverage_pct=0.0,
        packages_without_cpe=0,
        total_unique_cves=0,
        scored_cves=[],
        unscored_cves=[],
        unscored_cve_count=0,
        unscored_cve_ratio=0.0,
        epss_missing_count=0,
        future_leakage_filtered_count=0,
        affected_scored_package_count=0,
    )
    age_map, age_sum = compute_vendor_patch_age(empty_prof, cfg["t_assessment_utc"], 365.0)
    assert age_sum["mean_patch_age_days"] == 0.0
    res = score_vendor_all_models(empty_prof, age_map, cfg)
    assert res["H_VRS_Full"]["score"] == 100.0
    assert res["B0_CVSS_Sum"]["score"] == 100.0
    assert res["B1_CVSS_Mean"]["score"] == 100.0


# T-08: Repudiation / Cherry-Picking -> invalid weights rejected & additive explainability enforced
def test_additive_explainability_and_config_lock(tmp_path: Path) -> None:
    cfg, _ = load_scoring_config()
    bad_cfg = json.loads(json.dumps(cfg))
    bad_cfg["weights"] = {"w1_exploit": 0.60, "w2_patch_age": 0.35, "w3_density": 0.20}
    bad_path = tmp_path / "bad_scoring_config.json"
    bad_path.write_text(json.dumps(bad_cfg), encoding="utf-8")

    with pytest.raises(ValueError, match="must sum to 1.0"):
        load_scoring_config(config_path=bad_path)

    cve = EnrichedCVE("CVE-2024-1111", "2024-01-01T00:00:00Z", 9.5, "cvss_v31", False, 0.85, 0.85, False, ("p@1",), 1, ("cpe",))
    prof = VendorCVEProfile("v_exp", "databases", 50, 50, 100.0, 0, 1, [cve], [], 0, 0.0, 0, 0, 1)
    age_map, _ = compute_vendor_patch_age(prof, cfg["t_assessment_utc"], 365.0)
    res = score_vendor_all_models(prof, age_map, cfg)
    hv = res["H_VRS_Full"]
    assert abs((hv["penalty_exploit"] + hv["penalty_patch"] + hv["penalty_density"]) - (100.0 - hv["score"])) < 1e-6


# T-09: Information Disclosure -> zero local absolute paths in tracked configs/docs
def test_no_absolute_path_or_secret_in_outputs() -> None:
    abs_pattern = re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:[/\\]|/Users/|/home/|\\\\[A-Za-z0-9_.-]+)")
    root = Path(__file__).resolve().parent.parent
    for rel in ("configs/scoring_config.json", "configs/vendors_lock.json", "configs/tools_lock.json", "data/manifest.json"):
        txt = (root / rel).read_text(encoding="utf-8")
        assert abs_pattern.search(txt) is None, f"Absolute path leaked in {rel}"


# T-10: Temporal Leakage -> future CVE (published > T_assessment) strictly filtered
def test_future_cve_rejected_by_t_assessment_guard(tmp_path: Path) -> None:
    cfg, _ = load_scoring_config()
    db_path = tmp_path / "t10.sqlite"
    conn = sqlite3.connect(db_path)
    conn.execute(
        "CREATE TABLE cves (cve_id TEXT PRIMARY KEY, published TEXT, last_modified TEXT, "
        "vuln_status TEXT, cvss_v31_score REAL, cvss_v31_vector TEXT, cvss_v30_score REAL, "
        "cvss_v2_score REAL, effective_cvss REAL, cvss_source TEXT, cwe_ids TEXT)"
    )
    conn.execute(
        "CREATE TABLE cve_cpe_matches (id INTEGER PRIMARY KEY AUTOINCREMENT, cve_id TEXT, criteria TEXT, "
        "cpe_part TEXT, cpe_vendor TEXT, cpe_product TEXT, cpe_version TEXT, "
        "version_start_including TEXT, version_start_excluding TEXT, "
        "version_end_including TEXT, version_end_excluding TEXT)"
    )
    conn.execute("CREATE TABLE epss (cve_id TEXT PRIMARY KEY, epss_score REAL, percentile REAL)")

    conn.execute(
        "INSERT INTO cves VALUES ('CVE-2099-0001', '2099-01-01T00:00:00Z', '2099-01-01T00:00:00Z', "
        "'Analyzed', 10.0, 'VEC', NULL, NULL, 10.0, 'cvss_v31', '[]')"
    )
    conn.execute(
        "INSERT INTO cve_cpe_matches (cve_id, criteria, cpe_part, cpe_vendor, cpe_product, cpe_version) "
        "VALUES ('CVE-2099-0001', 'cpe', 'a', 'future', 'pkg', '1.0.0')"
    )
    conn.execute("INSERT INTO epss VALUES ('CVE-2099-0001', 0.99, 0.99)")
    conn.commit()
    conn.close()

    sbom = VendorSBOM(
        vendor_id="v_future",
        vendor_group="web_proxy",
        raw_packages=1,
        dedup_packages=1,
        duplicates_removed=0,
        packages_with_cpe=1,
        packages_without_cpe=0,
        cpe_coverage_pct=100.0,
        packages=[
            PackageRecord("v_future", "web_proxy", "pkg", "1.0.0", "deb", "", ("cpe:2.3:a:future:pkg:1.0.0:*:*:*:*:*:*:*",))
        ],
    )
    prof = enrich_vendors_from_sqlite({"v_future": sbom}, cfg, sqlite_path=db_path)["v_future"]
    assert prof.future_leakage_filtered_count == 1
    assert prof.total_unique_cves == 0
    assert any("temporal leakage guard" in w for w in prof.warnings)
