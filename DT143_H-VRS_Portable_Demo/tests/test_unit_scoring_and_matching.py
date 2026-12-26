"""Unit tests for version matching, patch-age calculation, and H-VRS scoring math."""

from __future__ import annotations

import math

import pytest

from src.config_loader import load_scoring_config
from src.cve_enrichment import EnrichedCVE, VendorCVEProfile
from src.patch_age import compute_patch_age_days, compute_vendor_patch_age
from src.scoring import rank_vendors, score_vendor_all_models
from src.version_matcher import CPEMatchRule, compare_versions, matches_cpe_rule, normalize_version, parse_cpe23


def test_parse_cpe23_handles_escaped_colons() -> None:
    part, vendor, product, ver = parse_cpe23("cpe:2.3:a:vendor\\:name:prod:1.2.3:*:*:*:*:*:*:*")
    assert (part, vendor, product, ver) == ("a", "vendor:name", "prod", "1.2.3")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("v1.22.5", "1.22.5"),
        ("1:3.0.11-1~deb12u2", "3.0.11"),
        ("3.1.4-r2", "3.1.4"),
        ("2.4.58-1.el9", "2.4.58"),
        ("1.2.3+dfsg1", "1.2.3"),
        ("1.1.1w", "1.1.1w"),
        ("*", ""),
        ("-", ""),
    ],
)
def test_normalize_version_ecosystems(raw: str, expected: str) -> None:
    assert normalize_version(raw) == expected


def test_compare_versions_ordering() -> None:
    assert compare_versions("v1.22.5", "1.22.5") == 0
    assert compare_versions("1.22.4", "1.22.5") == -1
    assert compare_versions("1.22.10", "1.22.2") == 1
    assert compare_versions("1.0.0-rc1", "1.0.0") == -1
    assert compare_versions("1.1.1k", "1.1.1w") == -1
    assert compare_versions("weird???string", "1.0") is not None or compare_versions("???", "1.0") is None


def test_matches_cpe_rule_exact_and_ranges() -> None:
    exact_rule = CPEMatchRule("CVE-2024-0001", "nginx", "nginx", "1.24.0")
    assert matches_cpe_rule("1.24.0-2+deb12u1", exact_rule) is True
    assert matches_cpe_rule("1.25.0", exact_rule) is False

    wildcard_no_bounds = CPEMatchRule("CVE-2024-0002", "nginx", "nginx", "*")
    assert matches_cpe_rule("1.24.0", wildcard_no_bounds) is False

    dash_no_bounds = CPEMatchRule("CVE-2024-0003", "nginx", "nginx", "-")
    assert matches_cpe_rule("1.24.0", dash_no_bounds) is False

    range_rule = CPEMatchRule(
        "CVE-2024-0004",
        "golang",
        "go",
        "*",
        version_start_including="1.22.0",
        version_end_excluding="1.22.5",
    )
    assert matches_cpe_rule("v1.22.0", range_rule) is True
    assert matches_cpe_rule("v1.22.4", range_rule) is True
    assert matches_cpe_rule("v1.22.5", range_rule) is False
    assert matches_cpe_rule("v1.21.9", range_rule) is False


def test_patch_age_and_scoring_closed_form_math() -> None:
    cfg, _ = load_scoring_config()
    t_ref = cfg["t_assessment_utc"]

    age_365, miss, neg = compute_patch_age_days("2025-12-06T20:01:32.427176+00:00", t_ref)
    assert miss is False
    assert neg is False
    assert math.isclose(age_365, 365.0, abs_tol=1e-4)

    cve1 = EnrichedCVE(
        cve_id="CVE-2025-1000",
        published="2025-12-06T20:01:32.427176+00:00",
        effective_cvss=8.0,
        cvss_source="cvss_v31",
        cvss_missing=False,
        epss_raw=0.50,
        epss_eff=0.50,
        epss_missing=False,
        affected_packages=("openssl@3.0.11",),
        affected_package_count=1,
        matched_cpes=("cpe:2.3:a:openssl:openssl:3.0.11:*:*:*:*:*:*:*",),
    )
    profile = VendorCVEProfile(
        vendor_id="v_test",
        vendor_group="web_proxy",
        raw_packages=10,
        dedup_packages=9,
        cpe_coverage_pct=100.0,
        packages_without_cpe=0,
        total_unique_cves=1,
        scored_cves=[cve1],
        unscored_cves=[],
        unscored_cve_count=0,
        unscored_cve_ratio=0.0,
        epss_missing_count=0,
        future_leakage_filtered_count=0,
        affected_scored_package_count=1,
    )

    age_map, age_sum = compute_vendor_patch_age(profile, t_ref, 365.0)
    assert math.isclose(age_sum["mean_patch_age_days"], 365.0, abs_tol=0.01)

    res = score_vendor_all_models(profile, age_map, cfg)
    # Hand calculation for B0 and B1
    expected_b0 = 100.0 * math.exp(-0.8 / 10.0)
    expected_b1 = 100.0 * (1.0 - 0.8)
    assert math.isclose(res["B0_CVSS_Sum"]["score"], expected_b0, abs_tol=1e-4)
    assert math.isclose(res["B1_CVSS_Mean"]["score"], expected_b1, abs_tol=1e-4)

    # Hand calculation for H_VRS_Full
    s_norm = math.log(1.0 + 9)
    e_raw = (0.8 * 0.5) / s_norm
    p_raw = (0.8 * (0.25 + 0.75 * 0.5) * (1.0 - math.exp(-1.0))) / s_norm
    rho = 1.0 / 9.0
    d_exp = 1.0 - math.exp(-e_raw / 0.50)
    d_pat = 1.0 - math.exp(-p_raw / 1.50)
    d_den = 1.0 - math.exp(-rho / 0.25)
    expected_hvrs = 100.0 * (1.0 - (0.45 * d_exp + 0.35 * d_pat + 0.20 * d_den))

    hv = res["H_VRS_Full"]
    assert math.isclose(hv["score"], expected_hvrs, abs_tol=1e-4)
    assert hv["explainability_abs_err"] < 1e-6
    assert 0.0 <= hv["score"] <= 100.0
    assert len(hv["top5_cves"]) == 1
    assert hv["top5_cves"][0]["cve_id"] == "CVE-2025-1000"

    # Verify all 3 ablations present and bounded
    for ab in ("A1_No_EPSS", "A2_No_PatchAge", "A3_No_Density"):
        assert 0.0 <= res[ab]["score"] <= 100.0
        assert res[ab]["explainability_abs_err"] < 1e-6

    # Deterministic tie-breaking in rank_vendors
    r_list = [
        {"vendor_id": "v_b", "models": {"H_VRS_Full": {"score": 90.0}}},
        {"vendor_id": "v_a", "models": {"H_VRS_Full": {"score": 90.0}}},
    ]
    ranks = rank_vendors(r_list, "H_VRS_Full")
    assert ranks == {"v_a": 1, "v_b": 2}
