"""Patch-Age / Exposure-Age calculator and vendor summary statistics for DT143."""

from __future__ import annotations

import math
from typing import Any

import numpy as np

from src.cve_enrichment import VendorCVEProfile, parse_iso_utc


def compute_patch_age_days(published_str: str, t_assessment_utc: str) -> tuple[float, bool, bool]:
    """Compute exposure/patch age in days relative to T_assessment.

    Returns:
        (age_days >= 0.0, missing_date_flag, negative_skew_flag)
    """
    t_ref = parse_iso_utc(t_assessment_utc)
    if t_ref is None:
        raise ValueError(f"Invalid t_assessment_utc: {t_assessment_utc}")

    pub_dt = parse_iso_utc(published_str)
    if pub_dt is None:
        return 0.0, True, False

    delta_days = (t_ref - pub_dt).total_seconds() / 86400.0
    if delta_days < 0.0:
        return 0.0, False, True
    return delta_days, False, False


def _severity_band(cvss: float) -> str:
    if cvss >= 9.0:
        return "Critical"
    if cvss >= 7.0:
        return "High"
    if cvss >= 4.0:
        return "Medium"
    return "Low"


def compute_vendor_patch_age(
    profile: VendorCVEProfile,
    t_assessment_utc: str,
    tau_days: float,
) -> tuple[dict[str, float], dict[str, Any]]:
    """Calculate per-CVE patch_age_days and aggregate summary stats for a vendor."""
    if tau_days <= 0.0:
        raise ValueError(f"tau_days must be > 0, got {tau_days}")

    age_by_cve: dict[str, float] = {}
    ages: list[float] = []
    decays: list[float] = []
    missing_date_cnt = 0
    negative_skew_cnt = 0
    band_ages: dict[str, list[float]] = {"Critical": [], "High": [], "Medium": [], "Low": []}

    for cve in profile.scored_cves:
        age_days, is_missing, is_neg = compute_patch_age_days(cve.published, t_assessment_utc)
        if is_missing:
            missing_date_cnt += 1
        if is_neg:
            negative_skew_cnt += 1
        age_by_cve[cve.cve_id] = age_days
        ages.append(age_days)
        decays.append(1.0 - math.exp(-age_days / tau_days))
        if cve.effective_cvss is not None:
            band_ages[_severity_band(cve.effective_cvss)].append(age_days)

    if not ages:
        summary = {
            "scored_cve_count": 0,
            "mean_patch_age_days": 0.0,
            "median_patch_age_days": 0.0,
            "p90_patch_age_days": 0.0,
            "max_patch_age_days": 0.0,
            "mean_time_decay": 0.0,
            "missing_date_count": 0,
            "negative_skew_count": 0,
            "severity_breakdown": {
                b: {"count": 0, "mean_age_days": 0.0} for b in ("Critical", "High", "Medium", "Low")
            },
        }
        return age_by_cve, summary

    arr = np.asarray(ages, dtype=float)
    summary = {
        "scored_cve_count": len(ages),
        "mean_patch_age_days": round(float(arr.mean()), 2),
        "median_patch_age_days": round(float(np.median(arr)), 2),
        "p90_patch_age_days": round(float(np.percentile(arr, 90)), 2),
        "max_patch_age_days": round(float(arr.max()), 2),
        "mean_time_decay": round(float(np.mean(decays)), 6),
        "missing_date_count": missing_date_cnt,
        "negative_skew_count": negative_skew_cnt,
        "severity_breakdown": {
            b: {
                "count": len(vals),
                "mean_age_days": round(float(np.mean(vals)), 2) if vals else 0.0,
            }
            for b, vals in band_ages.items()
        },
    }
    return age_by_cve, summary
