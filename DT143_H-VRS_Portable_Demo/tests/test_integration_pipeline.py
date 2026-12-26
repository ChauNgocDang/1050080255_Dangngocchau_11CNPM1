"""Integration tests: golden end-to-end fixture and real 3-vendor smoke test."""

from __future__ import annotations

import json
import math
import sqlite3
import time
import tracemalloc
from pathlib import Path

import pandas as pd

from src.config_loader import load_scoring_config, load_vendors_lock
from src.cve_enrichment import enrich_vendors_from_sqlite
from src.patch_age import compute_vendor_patch_age
from src.sbom_loader import load_syft_json, load_vendor_sboms_from_parquet
from src.scoring import score_vendor_all_models


def test_golden_end_to_end_fixture(tmp_path: Path) -> None:
    cfg, _ = load_scoring_config()
    sbom_file = tmp_path / "v01_demo.syft.json"
    sbom_payload = {
        "artifacts": [
            {
                "name": "openssl",
                "version": "3.0.11-1+deb12u1",
                "type": "deb",
                "purl": "pkg:deb/debian/openssl@3.0.11",
                "cpes": [{"cpe": "cpe:2.3:a:openssl:openssl:3.0.11:*:*:*:*:*:*:*"}],
            },
            {
                "name": "busybox",
                "version": "1.36.1",
                "type": "apk",
                "purl": "pkg:apk/alpine/busybox@1.36.1",
                "cpes": [{"cpe": "cpe:2.3:a:busybox:busybox:1.36.1:*:*:*:*:*:*:*"}],
            },
        ]
    }
    sbom_file.write_text(json.dumps(sbom_payload), encoding="utf-8")
    vsbom = load_syft_json(sbom_file, "v01_demo", "web_proxy")
    assert vsbom.dedup_packages == 2
    assert vsbom.cpe_coverage_pct == 100.0

    db_path = tmp_path / "mini.sqlite"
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

    # 1 matched scored CVE (age=0 days at T_assessment), 1 matched missing-CVSS CVE, 1 non-matching version
    t_ref = cfg["t_assessment_utc"]
    conn.execute(
        "INSERT INTO cves VALUES ('CVE-2026-0001', ?, ?, 'Analyzed', 9.0, 'VEC', NULL, NULL, 9.0, 'cvss_v31', '[]')",
        (t_ref, t_ref),
    )
    conn.execute(
        "INSERT INTO cves VALUES ('CVE-2026-0002', ?, ?, 'Awaiting Analysis', NULL, NULL, NULL, NULL, NULL, 'missing', '[]')",
        (t_ref, t_ref),
    )
    conn.execute(
        "INSERT INTO cves VALUES ('CVE-2026-0003', ?, ?, 'Analyzed', 7.5, 'VEC', NULL, NULL, 7.5, 'cvss_v31', '[]')",
        (t_ref, t_ref),
    )
    conn.execute(
        "INSERT INTO cve_cpe_matches (cve_id, criteria, cpe_part, cpe_vendor, cpe_product, cpe_version, "
        "version_start_including, version_start_excluding, version_end_including, version_end_excluding) "
        "VALUES ('CVE-2026-0001', 'cpe', 'a', 'openssl', 'openssl', '*', '3.0.0', NULL, NULL, '3.0.12')"
    )
    conn.execute(
        "INSERT INTO cve_cpe_matches (cve_id, criteria, cpe_part, cpe_vendor, cpe_product, cpe_version, "
        "version_start_including, version_start_excluding, version_end_including, version_end_excluding) "
        "VALUES ('CVE-2026-0002', 'cpe', 'a', 'busybox', 'busybox', '1.36.1', NULL, NULL, NULL, NULL)"
    )
    conn.execute(
        "INSERT INTO cve_cpe_matches (cve_id, criteria, cpe_part, cpe_vendor, cpe_product, cpe_version, "
        "version_start_including, version_start_excluding, version_end_including, version_end_excluding) "
        "VALUES ('CVE-2026-0003', 'cpe', 'a', 'openssl', 'openssl', '*', NULL, NULL, NULL, '3.0.10')"
    )
    conn.execute("INSERT INTO epss VALUES ('CVE-2026-0001', 0.20, 0.95)")
    conn.commit()
    conn.close()

    profiles = enrich_vendors_from_sqlite({"v01_demo": vsbom}, cfg, sqlite_path=db_path)
    prof = profiles["v01_demo"]
    assert prof.total_unique_cves == 2
    assert len(prof.scored_cves) == 1
    assert prof.unscored_cve_count == 1
    assert math.isclose(prof.unscored_cve_ratio, 0.5, abs_tol=1e-6)
    assert prof.affected_scored_package_count == 1

    age_map, _ = compute_vendor_patch_age(prof, t_ref, cfg["hvrs_parameters"]["patch_age_tau_days"])
    scores = score_vendor_all_models(prof, age_map, cfg)
    # Since age=0, D_patch must be 0 -> penalty_patch == 0.0
    hv = scores["H_VRS_Full"]
    assert hv["penalty_patch"] == 0.0
    assert hv["explainability_abs_err"] < 1e-6


def test_real_3_vendor_smoke_integration() -> None:
    t0 = time.perf_counter()
    tracemalloc.start()

    cfg, _ = load_scoring_config()
    vlock = load_vendors_lock()
    subset_lock = {**vlock, "vendors": [v for v in vlock["vendors"] if v["vendor_id"] in {"v12_nats", "v14_grafana", "v18_golang_alpine"}]}
    sboms = load_vendor_sboms_from_parquet(subset_lock)
    profiles = enrich_vendors_from_sqlite(sboms, cfg)

    for vid in ("v12_nats", "v14_grafana", "v18_golang_alpine"):
        prof = profiles[vid]
        age_map, _ = compute_vendor_patch_age(prof, cfg["t_assessment_utc"], cfg["hvrs_parameters"]["patch_age_tau_days"])
        res = score_vendor_all_models(prof, age_map, cfg)
        assert 0.0 <= res["H_VRS_Full"]["score"] <= 100.0
        assert res["H_VRS_Full"]["explainability_abs_err"] < 1e-6
        assert prof.future_leakage_filtered_count == 0

    elapsed = time.perf_counter() - t0
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    assert elapsed < 60.0
    assert (peak_bytes / (1024 * 1024)) < 1024.0
