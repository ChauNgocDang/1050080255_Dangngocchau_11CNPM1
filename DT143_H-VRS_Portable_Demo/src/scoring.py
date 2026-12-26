"""Baseline and H-VRS hierarchical scoring engine with exact additive explainability."""

from __future__ import annotations

import math
from typing import Any

from src.cve_enrichment import EnrichedCVE, VendorCVEProfile


def _clamp(val: float, low: float, high: float) -> float:
    return max(low, min(high, val))


def _compute_hvrs_variant(
    scored_cves: list[EnrichedCVE],
    age_by_cve: dict[str, float],
    dedup_packages: int,
    affected_scored_package_count: int,
    params: dict[str, Any],
    weights: dict[str, float],
    use_epss: bool = True,
    use_patch_age: bool = True,
    use_density_norm: bool = True,
) -> dict[str, Any]:
    """Compute an H-VRS or Ablation variant score with exact additive penalty decomposition."""
    n_pkg = max(int(dedup_packages), 1)
    size_norm = math.log(1.0 + n_pkg) if use_density_norm else 1.0

    tau = float(params["patch_age_tau_days"])
    floor = float(params["patch_age_base_floor"])
    slope = float(params["patch_age_epss_slope"])
    k_exp = float(params["exploit_saturation_k"])
    k_patch = float(params["patch_saturation_k"])
    k_den = float(params["density_saturation_k"])
    scale_max = float(params["score_scale_max"])

    w1 = float(weights["w1_exploit"])
    w2 = float(weights["w2_patch_age"])
    w3 = float(weights["w3_density"])
    if abs((w1 + w2 + w3) - 1.0) > 1e-9:
        raise ValueError(f"Weights must sum to 1.0, got {w1 + w2 + w3}")

    e_sum = 0.0
    p_sum = 0.0
    per_cve_contribs: list[dict[str, Any]] = []

    for cve in scored_cves:
        if cve.effective_cvss is None:
            continue
        s_cvss = _clamp(cve.effective_cvss / 10.0, 0.0, 1.0)
        epss_eff = _clamp(float(cve.epss_eff or 0.0), 0.0, 1.0) if use_epss else 1.0
        age_days = max(0.0, float(age_by_cve.get(cve.cve_id, 0.0)))
        decay = (1.0 - math.exp(-age_days / tau)) if use_patch_age else 0.0

        e_term = s_cvss * epss_eff
        p_term = s_cvss * (floor + slope * epss_eff) * decay if use_patch_age else 0.0
        e_sum += e_term
        p_sum += p_term

        per_cve_contribs.append(
            {
                "cve_id": cve.cve_id,
                "cvss": cve.effective_cvss,
                "epss": round(epss_eff, 6),
                "epss_missing": cve.epss_missing,
                "patch_age_days": round(age_days, 2),
                "affected_packages": list(cve.affected_packages),
                "affected_package_count": cve.affected_package_count,
                "_e_term": e_term,
                "_p_term": p_term,
            }
        )

    e_raw = e_sum / size_norm
    p_raw = p_sum / size_norm
    rho_pkg = _clamp(affected_scored_package_count / n_pkg, 0.0, 1.0)

    d_exploit = _clamp(1.0 - math.exp(-e_raw / k_exp), 0.0, 1.0)
    d_patch = _clamp(1.0 - math.exp(-p_raw / k_patch), 0.0, 1.0) if use_patch_age else 0.0
    d_density = _clamp(1.0 - math.exp(-rho_pkg / k_den), 0.0, 1.0) if use_density_norm else 0.0

    pen_exploit = scale_max * w1 * d_exploit
    pen_patch = scale_max * w2 * d_patch
    pen_density = scale_max * w3 * d_density
    total_penalty = _clamp(pen_exploit + pen_patch + pen_density, 0.0, scale_max)
    score = _clamp(scale_max - total_penalty, 0.0, scale_max)
    explainability_abs_err = abs((pen_exploit + pen_patch + pen_density) - (scale_max - score))

    # Rank Top-5 CVEs by combined normalized weighted raw burden share
    for item in per_cve_contribs:
        e_share = (item["_e_term"] / e_sum) if e_sum > 0 else 0.0
        p_share = (item["_p_term"] / p_sum) if p_sum > 0 else 0.0
        # Weighted attribution to vendor penalty
        est_penalty_share = (pen_exploit * e_share) + (pen_patch * p_share)
        item["exploit_share_pct"] = round(100.0 * e_share, 2)
        item["patch_share_pct"] = round(100.0 * p_share, 2)
        item["estimated_penalty_points"] = round(est_penalty_share, 4)

    per_cve_contribs.sort(key=lambda x: (-x["estimated_penalty_points"], -x["cvss"], x["cve_id"]))
    top5 = [
        {k: v for k, v in item.items() if not k.startswith("_")}
        for item in per_cve_contribs[:5]
    ]

    return {
        "score": round(score, 6),
        "total_penalty": round(total_penalty, 6),
        "penalty_exploit": round(pen_exploit, 6),
        "penalty_patch": round(pen_patch, 6),
        "penalty_density": round(pen_density, 6),
        "explainability_abs_err": float(explainability_abs_err),
        "dimensions": {
            "D_exploit": round(d_exploit, 6),
            "D_patch": round(d_patch, 6),
            "D_density": round(d_density, 6),
            "E_raw": round(e_raw, 6),
            "P_raw": round(p_raw, 6),
            "rho_pkg": round(rho_pkg, 6),
            "size_norm": round(size_norm, 6),
        },
        "top5_cves": top5,
    }


def score_vendor_all_models(
    profile: VendorCVEProfile,
    age_by_cve: dict[str, float],
    config: dict[str, Any],
    custom_weights: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Compute B0_CVSS_Sum, B1_CVSS_Mean, H_VRS_Full, and A1-A3 ablations for one vendor."""
    params = config["hvrs_parameters"]
    scale_max = float(params["score_scale_max"])
    k_base = float(params["baseline_sum_saturation_k"])

    scored = profile.scored_cves
    cvss_vals = [float(c.effective_cvss) for c in scored if c.effective_cvss is not None]
    raw_cvss_sum = sum(cvss_vals)
    norm_cvss_sum = sum(v / 10.0 for v in cvss_vals)

    b0_score = _clamp(scale_max * math.exp(-norm_cvss_sum / k_base), 0.0, scale_max)
    if cvss_vals:
        mean_cvss = raw_cvss_sum / len(cvss_vals)
        b1_score = _clamp(scale_max * (1.0 - (mean_cvss / 10.0)), 0.0, scale_max)
    else:
        mean_cvss = 0.0
        b1_score = scale_max

    weights_full = custom_weights or config["weights"]
    hvrs_full = _compute_hvrs_variant(
        scored_cves=scored,
        age_by_cve=age_by_cve,
        dedup_packages=profile.dedup_packages,
        affected_scored_package_count=profile.affected_scored_package_count,
        params=params,
        weights=weights_full,
        use_epss=True,
        use_patch_age=True,
        use_density_norm=True,
    )
    max_err = float(config["pre_registered_success_criteria"]["explainability_max_abs_err"])
    if hvrs_full["explainability_abs_err"] >= max_err:
        raise RuntimeError(
            f"Explainability error exceeded threshold for {profile.vendor_id}: "
            f"{hvrs_full['explainability_abs_err']} >= {max_err}"
        )

    ablations: dict[str, Any] = {}
    for ab_name, ab_cfg in config["ablation_variants"].items():
        ablations[ab_name] = _compute_hvrs_variant(
            scored_cves=scored,
            age_by_cve=age_by_cve,
            dedup_packages=profile.dedup_packages,
            affected_scored_package_count=profile.affected_scored_package_count,
            params=params,
            weights=ab_cfg,
            use_epss=bool(ab_cfg["use_epss"]),
            use_patch_age=bool(ab_cfg["use_patch_age"]),
            use_density_norm=bool(ab_cfg["use_density_norm"]),
        )

    return {
        "B0_CVSS_Sum": {
            "score": round(b0_score, 6),
            "raw_cvss_sum": round(raw_cvss_sum, 4),
            "norm_cvss_sum": round(norm_cvss_sum, 6),
        },
        "B1_CVSS_Mean": {
            "score": round(b1_score, 6),
            "mean_cvss": round(mean_cvss, 4),
        },
        "H_VRS_Full": hvrs_full,
        **ablations,
    }


def rank_vendors(vendor_rows: list[dict[str, Any]], model_name: str) -> dict[str, int]:
    """Return deterministic 1-based ranking (1 = safest / highest score) for a model."""
    ordered = sorted(
        vendor_rows,
        key=lambda r: (-float(r["models"][model_name]["score"]), r["vendor_id"]),
    )
    return {row["vendor_id"]: idx for idx, row in enumerate(ordered, start=1)}
