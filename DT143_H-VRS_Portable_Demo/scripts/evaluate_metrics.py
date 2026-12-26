"""Compute Phase 5 evaluation metrics (M1-M5), statistical tests, and ablation summaries."""

from __future__ import annotations

import hashlib
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
from scipy import stats

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

EXPECTED_CONFIG_SHA256 = "57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7"
RAW_DIR = PROJECT_ROOT / "results" / "raw"
METRICS_DIR = PROJECT_ROOT / "results" / "metrics"
SUMMARY_PATH = METRICS_DIR / "phase5_evaluation_summary.json"


def _bootstrap_ci(values: np.ndarray, n_boot: int = 2000, seed: int = 42) -> tuple[float, float]:
    if len(values) == 0:
        return 0.0, 0.0
    if float(np.std(values)) == 0.0:
        v = float(values[0])
        return v, v
    rng = np.random.default_rng(seed)
    idx = rng.integers(0, len(values), size=(n_boot, len(values)))
    means = values[idx].mean(axis=1)
    lo, hi = np.percentile(means, [2.5, 97.5])
    return float(lo), float(hi)


def _cliffs_delta(x: np.ndarray, y: np.ndarray) -> float:
    """Compute Cliff's delta in [-1, 1] comparing x vs y."""
    nx, ny = len(x), len(y)
    if nx == 0 or ny == 0:
        return 0.0
    diff = x[:, None] - y[None, :]
    gt = float((diff > 0).sum())
    lt = float((diff < 0).sum())
    return (gt - lt) / (nx * ny)


def _holm_bonferroni(p_values: list[float]) -> list[float]:
    m = len(p_values)
    indexed = sorted(enumerate(p_values), key=lambda t: t[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank_idx, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, (m - rank_idx) * p)
        running_max = max(running_max, val)
        adjusted[orig_idx] = running_max
    return adjusted


def _safe_float(val: float, digits: int = 6) -> float:
    if math.isnan(val) or math.isinf(val):
        raise ValueError(f"Invalid non-finite float encountered: {val}")
    return round(float(val), digits)


def compute_m1_stability(df_e2: pd.DataFrame, cfg: dict[str, Any]) -> dict[str, Any]:
    rho_min = float(cfg["pre_registered_success_criteria"]["spearman_rho_min"])
    tau_min = float(cfg["pre_registered_success_criteria"]["kendall_tau_min"])

    run_rows: list[dict[str, Any]] = []
    for (exp_id, mname, seed, rep), grp in df_e2.groupby(["experiment_id", "model_name", "seed", "repeat_idx"]):
        base_r = grp["baseline_rank"].to_numpy()
        pert_r = grp["perturbed_rank"].to_numpy()
        rho = float(stats.spearmanr(base_r, pert_r).statistic)
        tau = float(stats.kendalltau(base_r, pert_r).statistic)

        top5_base = set(grp[grp["baseline_rank"] <= 5]["vendor_id"])
        top5_pert = set(grp[grp["perturbed_rank"] <= 5]["vendor_id"])
        top10_base = set(grp[grp["baseline_rank"] <= 10]["vendor_id"])
        top10_pert = set(grp[grp["perturbed_rank"] <= 10]["vendor_id"])

        abs_shift = np.abs(grp["rank_diff"].to_numpy())
        run_rows.append(
            {
                "experiment_id": exp_id,
                "model_name": mname,
                "seed": int(seed),
                "repeat_idx": int(rep),
                "spearman_rho": rho,
                "kendall_tau": tau,
                "top5_overlap": len(top5_base & top5_pert) / 5.0,
                "top10_overlap": len(top10_base & top10_pert) / 10.0,
                "mean_abs_rank_shift": float(abs_shift.mean()),
                "max_abs_rank_shift": int(abs_shift.max()),
            }
        )

    df_runs = pd.DataFrame(run_rows)
    summary: dict[str, Any] = {}
    for (exp_id, mname), grp in df_runs.groupby(["experiment_id", "model_name"]):
        key = f"{exp_id}__{mname}"
        rhos = grp["spearman_rho"].to_numpy()
        taus = grp["kendall_tau"].to_numpy()
        t5 = grp["top5_overlap"].to_numpy()
        t10 = grp["top10_overlap"].to_numpy()
        shifts = grp["mean_abs_rank_shift"].to_numpy()

        rho_ci = _bootstrap_ci(rhos)
        tau_ci = _bootstrap_ci(taus)
        per_seed = {
            str(int(s)): {
                "spearman_rho_mean": _safe_float(float(sg["spearman_rho"].mean())),
                "kendall_tau_mean": _safe_float(float(sg["kendall_tau"].mean())),
                "top10_overlap_mean": _safe_float(float(sg["top10_overlap"].mean())),
            }
            for s, sg in grp.groupby("seed")
        }

        rho_mean = float(rhos.mean())
        tau_mean = float(taus.mean())
        summary[key] = {
            "experiment_id": exp_id,
            "model_name": mname,
            "num_runs": int(len(grp)),
            "spearman_rho_mean": _safe_float(rho_mean),
            "spearman_rho_sd": _safe_float(float(rhos.std(ddof=1))),
            "spearman_rho_min": _safe_float(float(rhos.min())),
            "spearman_rho_ci95": [_safe_float(rho_ci[0]), _safe_float(rho_ci[1])],
            "kendall_tau_mean": _safe_float(tau_mean),
            "kendall_tau_sd": _safe_float(float(taus.std(ddof=1))),
            "kendall_tau_min": _safe_float(float(taus.min())),
            "kendall_tau_ci95": [_safe_float(tau_ci[0]), _safe_float(tau_ci[1])],
            "top5_overlap_mean": _safe_float(float(t5.mean())),
            "top10_overlap_mean": _safe_float(float(t10.mean())),
            "mean_abs_rank_shift": _safe_float(float(shifts.mean())),
            "max_abs_rank_shift_observed": int(grp["max_abs_rank_shift"].max()),
            "passes_spearman_threshold": bool(rho_mean >= rho_min),
            "passes_kendall_threshold": bool(tau_mean >= tau_min),
            "per_seed": per_seed,
        }

    return {
        "thresholds": {"spearman_rho_min": rho_min, "kendall_tau_min": tau_min},
        "groups": summary,
    }


def _paired_wilcoxon(x: np.ndarray, y: np.ndarray) -> dict[str, Any]:
    diff = x - y
    nonzero = diff[diff != 0.0]
    n_tot = int(len(diff))
    n_nz = int(len(nonzero))
    if n_nz == 0:
        return {
            "n_total": n_tot,
            "n_nonzero": 0,
            "w_stat": 0.0,
            "p_raw": 1.0,
            "rank_biserial_r": 0.0,
            "cliffs_delta": 0.0,
            "diff_mean": 0.0,
            "diff_ci95": [0.0, 0.0],
        }
    res = stats.wilcoxon(x, y, zero_method="wilcox", alternative="two-sided")
    w_stat = float(res.statistic)
    p_raw = float(res.pvalue)
    # Signed rank-biserial correlation from W+ and W-
    ranks = stats.rankdata(np.abs(nonzero))
    w_pos = float(ranks[nonzero > 0].sum())
    w_neg = float(ranks[nonzero < 0].sum())
    denom = n_nz * (n_nz + 1) / 2.0
    r_rb = (w_pos - w_neg) / denom
    ci = _bootstrap_ci(diff)
    return {
        "n_total": n_tot,
        "n_nonzero": n_nz,
        "w_stat": _safe_float(w_stat, 4),
        "p_raw": float(p_raw),
        "rank_biserial_r": _safe_float(r_rb, 6),
        "cliffs_delta": _safe_float(_cliffs_delta(x, y), 6),
        "diff_mean": _safe_float(float(diff.mean()), 6),
        "diff_ci95": [_safe_float(ci[0], 6), _safe_float(ci[1], 6)],
    }


def compute_m2_discrimination(df_e3: pd.DataFrame) -> dict[str, Any]:
    models = [("B0_CVSS_Sum", "b0"), ("B1_CVSS_Mean", "b1"), ("H_VRS_Full", "hvrs")]
    scenarios = ["E3a_FP_HighCVSS_LowEPSS", "E3b_FP_FreshCVE_LowAge", "E3c_TP_HighRisk_Control"]

    summary_by_scen: dict[str, Any] = {}
    paired_tests: list[dict[str, Any]] = []

    for scen in scenarios:
        sub_s = df_e3[df_e3["scenario"] == scen]
        scen_entry: dict[str, Any] = {"pooled": {}, "by_k": {}}

        for mname, prefix in models:
            sd_arr = sub_s[f"{prefix}_score_drop"].to_numpy()
            rd_arr = sub_s[f"{prefix}_rank_drop"].to_numpy()
            sd_ci = _bootstrap_ci(sd_arr)
            rd_ci = _bootstrap_ci(rd_arr)
            scen_entry["pooled"][mname] = {
                "n": int(len(sd_arr)),
                "score_drop_mean": _safe_float(float(sd_arr.mean()), 4),
                "score_drop_median": _safe_float(float(np.median(sd_arr)), 4),
                "score_drop_sd": _safe_float(float(sd_arr.std(ddof=1)), 4),
                "score_drop_ci95": [_safe_float(sd_ci[0], 4), _safe_float(sd_ci[1], 4)],
                "rank_drop_mean": _safe_float(float(rd_arr.mean()), 4),
                "rank_drop_median": _safe_float(float(np.median(rd_arr)), 4),
                "rank_drop_sd": _safe_float(float(rd_arr.std(ddof=1)), 4),
                "rank_drop_ci95": [_safe_float(rd_ci[0], 4), _safe_float(rd_ci[1], 4)],
            }

        for k_val, sub_k in sub_s.groupby("k"):
            k_dict: dict[str, Any] = {}
            for mname, prefix in models:
                sd_arr = sub_k[f"{prefix}_score_drop"].to_numpy()
                rd_arr = sub_k[f"{prefix}_rank_drop"].to_numpy()
                sd_ci = _bootstrap_ci(sd_arr)
                rd_ci = _bootstrap_ci(rd_arr)
                k_dict[mname] = {
                    "n": int(len(sd_arr)),
                    "score_drop_mean": _safe_float(float(sd_arr.mean()), 4),
                    "score_drop_median": _safe_float(float(np.median(sd_arr)), 4),
                    "score_drop_sd": _safe_float(float(sd_arr.std(ddof=1)), 4),
                    "score_drop_ci95": [_safe_float(sd_ci[0], 4), _safe_float(sd_ci[1], 4)],
                    "rank_drop_mean": _safe_float(float(rd_arr.mean()), 4),
                    "rank_drop_median": _safe_float(float(np.median(rd_arr)), 4),
                    "rank_drop_ci95": [_safe_float(rd_ci[0], 4), _safe_float(rd_ci[1], 4)],
                }
            scen_entry["by_k"][str(int(k_val))] = k_dict
        summary_by_scen[scen] = scen_entry

        # Paired Wilcoxon tests (pooled n=300 and per-k n=100) comparing H_VRS_Full vs B0 and vs B1
        for metric_col in ("score_drop", "rank_drop"):
            for baseline_name, b_pref in (("B0_CVSS_Sum", "b0"), ("B1_CVSS_Mean", "b1")):
                x = sub_s[f"hvrs_{metric_col}"].to_numpy(dtype=float)
                y = sub_s[f"{b_pref}_{metric_col}"].to_numpy(dtype=float)
                wt = _paired_wilcoxon(x, y)
                wt["scenario"] = scen
                wt["k_scope"] = "pooled_1_3_5"
                wt["metric"] = metric_col
                wt["comparison"] = f"H_VRS_Full_minus_{baseline_name}"
                paired_tests.append(wt)

    # Apply Holm-Bonferroni correction across the 12 pooled paired tests
    p_holm_list = _holm_bonferroni([t["p_raw"] for t in paired_tests])
    for t, ph in zip(paired_tests, p_holm_list):
        t["p_holm"] = float(ph)
        t["significant_holm_0_05"] = bool(ph < 0.05)

    # Discrimination ratios (DR_a = E3c/E3a, DR_b = E3c/E3b) with bootstrap CI
    dr_summary: dict[str, Any] = {}
    rng = np.random.default_rng(42)
    for mname, prefix in models:
        e3a_s = df_e3[df_e3["scenario"] == "E3a_FP_HighCVSS_LowEPSS"][f"{prefix}_score_drop"].to_numpy()
        e3b_s = df_e3[df_e3["scenario"] == "E3b_FP_FreshCVE_LowAge"][f"{prefix}_score_drop"].to_numpy()
        e3c_s = df_e3[df_e3["scenario"] == "E3c_TP_HighRisk_Control"][f"{prefix}_score_drop"].to_numpy()

        ma, mb, mc = float(e3a_s.mean()), float(e3b_s.mean()), float(e3c_s.mean())
        dra = mc / ma if ma > 0 else 0.0
        drb = mc / mb if mb > 0 else 0.0

        # Bootstrap CI for DR_a and DR_b
        dra_boots, drb_boots = [], []
        for _ in range(2000):
            ca = float(e3a_s[rng.integers(0, len(e3a_s), len(e3a_s))].mean())
            cb = float(e3b_s[rng.integers(0, len(e3b_s), len(e3b_s))].mean())
            cc = float(e3c_s[rng.integers(0, len(e3c_s), len(e3c_s))].mean())
            if ca > 0:
                dra_boots.append(cc / ca)
            if cb > 0:
                drb_boots.append(cc / cb)

        dra_ci = np.percentile(dra_boots, [2.5, 97.5]).tolist() if dra_boots else [0.0, 0.0]
        drb_ci = np.percentile(drb_boots, [2.5, 97.5]).tolist() if drb_boots else [0.0, 0.0]
        dr_summary[mname] = {
            "DR_a_E3c_over_E3a": _safe_float(dra, 4),
            "DR_a_ci95": [_safe_float(dra_ci[0], 4), _safe_float(dra_ci[1], 4)],
            "DR_b_E3c_over_E3b": _safe_float(drb, 4),
            "DR_b_ci95": [_safe_float(drb_ci[0], 4), _safe_float(drb_ci[1], 4)],
        }

    return {
        "scenarios": summary_by_scen,
        "wilcoxon_paired_tests": paired_tests,
        "discrimination_ratios": dr_summary,
    }


def compute_m3_explainability(e1: dict[str, Any]) -> dict[str, Any]:
    vendors = e1["vendors"]
    max_err = max(float(v["models"]["H_VRS_Full"]["explainability_abs_err"]) for v in vendors)
    vuln_vendors = [v for v in vendors if v["scored_cve_count"] > 0]

    exp_pens = [float(v["models"]["H_VRS_Full"]["penalty_exploit"]) for v in vuln_vendors]
    pat_pens = [float(v["models"]["H_VRS_Full"]["penalty_patch"]) for v in vuln_vendors]
    den_pens = [float(v["models"]["H_VRS_Full"]["penalty_density"]) for v in vuln_vendors]
    tot_pens = [float(v["models"]["H_VRS_Full"]["total_penalty"]) for v in vuln_vendors]

    sum_tot = sum(tot_pens)
    by_group: dict[str, Any] = {}
    for gname in sorted({v["group"] for v in vendors}):
        g_rows = [v for v in vendors if v["group"] == gname]
        g_hv = [float(v["models"]["H_VRS_Full"]["score"]) for v in g_rows]
        g_b0 = [float(v["models"]["B0_CVSS_Sum"]["score"]) for v in g_rows]
        g_exp = [float(v["models"]["H_VRS_Full"]["penalty_exploit"]) for v in g_rows]
        g_pat = [float(v["models"]["H_VRS_Full"]["penalty_patch"]) for v in g_rows]
        g_den = [float(v["models"]["H_VRS_Full"]["penalty_density"]) for v in g_rows]
        by_group[gname] = {
            "vendor_count": len(g_rows),
            "hvrs_mean": _safe_float(float(np.mean(g_hv)), 4),
            "b0_mean": _safe_float(float(np.mean(g_b0)), 4),
            "mean_penalty_exploit": _safe_float(float(np.mean(g_exp)), 4),
            "mean_penalty_patch": _safe_float(float(np.mean(g_pat)), 4),
            "mean_penalty_density": _safe_float(float(np.mean(g_den)), 4),
        }

    case_studies = {}
    for vid in ("v19_temurin_jre", "v07_mysql", "v12_nats", "v18_golang_alpine", "v14_grafana", "v17_node_slim", "v09_mongo"):
        v = next(r for r in vendors if r["vendor_id"] == vid)
        hv = v["models"]["H_VRS_Full"]
        case_studies[vid] = {
            "group": v["group"],
            "dedup_packages": v["dedup_packages"],
            "cpe_coverage_pct": v["cpe_coverage_pct"],
            "unique_cves": v["total_unique_cves"],
            "b0_score": v["models"]["B0_CVSS_Sum"]["score"],
            "b0_rank": v["ranks"]["B0_CVSS_Sum"],
            "hvrs_score": hv["score"],
            "hvrs_rank": v["ranks"]["H_VRS_Full"],
            "rank_shift_b0_to_hvrs": v["ranks"]["B0_CVSS_Sum"] - v["ranks"]["H_VRS_Full"],
            "penalty_exploit": hv["penalty_exploit"],
            "penalty_patch": hv["penalty_patch"],
            "penalty_density": hv["penalty_density"],
            "top5_cves": hv["top5_cves"],
        }

    return {
        "max_additive_error": float(max_err),
        "all_vendors_under_1e6": bool(max_err < 1e-6),
        "vulnerable_vendor_count": len(vuln_vendors),
        "mean_penalties_vulnerable_vendors": {
            "exploit": _safe_float(float(np.mean(exp_pens)), 4),
            "patch_age": _safe_float(float(np.mean(pat_pens)), 4),
            "density": _safe_float(float(np.mean(den_pens)), 4),
            "total_penalty": _safe_float(float(np.mean(tot_pens)), 4),
            "share_pct_exploit": _safe_float(100.0 * sum(exp_pens) / sum_tot, 2),
            "share_pct_patch_age": _safe_float(100.0 * sum(pat_pens) / sum_tot, 2),
            "share_pct_density": _safe_float(100.0 * sum(den_pens) / sum_tot, 2),
        },
        "by_group": by_group,
        "case_studies": case_studies,
    }


def compute_m4_ablation(e1: dict[str, Any]) -> dict[str, Any]:
    vendors = e1["vendors"]
    models = ["H_VRS_Full", "A1_No_EPSS", "A2_No_PatchAge", "A3_No_Density", "B0_CVSS_Sum", "B1_CVSS_Mean"]
    ranks_mat = {m: np.array([v["ranks"][m] for v in vendors], dtype=float) for m in models}
    scores_mat = {m: np.array([v["models"][m]["score"] for v in vendors], dtype=float) for m in models}

    spearman_matrix: dict[str, dict[str, float]] = {m: {} for m in models}
    kendall_matrix: dict[str, dict[str, float]] = {m: {} for m in models}
    for m1 in models:
        for m2 in models:
            spearman_matrix[m1][m2] = _safe_float(float(stats.spearmanr(ranks_mat[m1], ranks_mat[m2]).statistic), 6)
            kendall_matrix[m1][m2] = _safe_float(float(stats.kendalltau(ranks_mat[m1], ranks_mat[m2]).statistic), 6)

    vs_hvrs: dict[str, Any] = {}
    top5_hvrs = {v["vendor_id"] for v in vendors if v["ranks"]["H_VRS_Full"] <= 5}
    top10_hvrs = {v["vendor_id"] for v in vendors if v["ranks"]["H_VRS_Full"] <= 10}

    for m in models:
        if m == "H_VRS_Full":
            continue
        top5_m = {v["vendor_id"] for v in vendors if v["ranks"][m] <= 5}
        top10_m = {v["vendor_id"] for v in vendors if v["ranks"][m] <= 10}
        diffs = [
            {
                "vendor_id": v["vendor_id"],
                "hvrs_rank": v["ranks"]["H_VRS_Full"],
                "other_rank": v["ranks"][m],
                "abs_rank_diff": abs(v["ranks"]["H_VRS_Full"] - v["ranks"][m]),
                "signed_shift_from_other": v["ranks"][m] - v["ranks"]["H_VRS_Full"],
                "hvrs_score": v["models"]["H_VRS_Full"]["score"],
                "other_score": v["models"][m]["score"],
            }
            for v in vendors
        ]
        diffs.sort(key=lambda d: (-d["abs_rank_diff"], d["vendor_id"]))
        abs_shifts = np.array([d["abs_rank_diff"] for d in diffs], dtype=float)
        vs_hvrs[m] = {
            "spearman_rho": spearman_matrix["H_VRS_Full"][m],
            "kendall_tau": kendall_matrix["H_VRS_Full"][m],
            "top5_jaccard": _safe_float(len(top5_hvrs & top5_m) / len(top5_hvrs | top5_m), 4),
            "top10_jaccard": _safe_float(len(top10_hvrs & top10_m) / len(top10_hvrs | top10_m), 4),
            "mean_abs_rank_diff": _safe_float(float(abs_shifts.mean()), 4),
            "max_abs_rank_diff": int(abs_shifts.max()),
            "mean_score_diff_hvrs_minus_other": _safe_float(float((scores_mat["H_VRS_Full"] - scores_mat[m]).mean()), 4),
            "top3_shifted_vendors": diffs[:3],
        }

    return {
        "models": models,
        "spearman_matrix": spearman_matrix,
        "kendall_matrix": kendall_matrix,
        "comparison_vs_hvrs_full": vs_hvrs,
    }


def compute_m5_scalability(e4: dict[str, Any], cfg: dict[str, Any]) -> dict[str, Any]:
    runs = pd.DataFrame(e4["runs"])
    reg_v = stats.linregress(runs["batch_size"], runs["wall_clock_seconds"])
    reg_p = stats.linregress(runs["total_packages_processed"], runs["wall_clock_seconds"])

    batch_stats = []
    for row in e4["summary_by_batch"]:
        cv_pct = 100.0 * row["wall_std_s"] / row["wall_mean_s"] if row["wall_mean_s"] > 0 else 0.0
        batch_stats.append({**row, "wall_cv_pct": _safe_float(cv_pct, 2)})

    max_wall_20 = float(runs[runs["batch_size"] == 20]["wall_clock_seconds"].max())
    max_rss = float(runs["process_rss_mb"].max())
    max_tm = float(runs["tracemalloc_peak_mb"].max())

    proj_100 = float(reg_v.slope * 100 + reg_v.intercept)
    proj_500 = float(reg_v.slope * 500 + reg_v.intercept)

    crit = cfg["pre_registered_success_criteria"]
    return {
        "regression_by_vendor_count": {
            "slope_sec_per_vendor": _safe_float(float(reg_v.slope), 6),
            "ms_per_vendor": _safe_float(float(reg_v.slope) * 1000.0, 2),
            "intercept_sec": _safe_float(float(reg_v.intercept), 6),
            "r_squared": _safe_float(float(reg_v.rvalue ** 2), 6),
        },
        "regression_by_package_count": {
            "slope_sec_per_pkg": _safe_float(float(reg_p.slope), 6),
            "ms_per_100_packages": _safe_float(float(reg_p.slope) * 100.0 * 1000.0, 2),
            "r_squared": _safe_float(float(reg_p.rvalue ** 2), 6),
        },
        "batch_summary": batch_stats,
        "max_wall_20_vendors_s": _safe_float(max_wall_20, 4),
        "max_tracemalloc_peak_mb": _safe_float(max_tm, 2),
        "max_process_rss_mb": _safe_float(max_rss, 2),
        "passes_runtime_criterion": bool(max_wall_20 < float(crit["max_runtime_seconds"])),
        "passes_ram_criterion": bool(max_rss < float(crit["max_peak_ram_mb"])),
        "projected_cicd_runtime_sec": {
            "100_images": _safe_float(proj_100, 2),
            "500_images": _safe_float(proj_500, 2),
        },
    }


def main() -> int:
    cfg_path = PROJECT_ROOT / "configs" / "scoring_config.json"
    cfg_sha = hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    if cfg_sha != EXPECTED_CONFIG_SHA256:
        raise RuntimeError(f"scoring_config.json SHA-256 modified! {cfg_sha} != {EXPECTED_CONFIG_SHA256}")
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))

    e1 = json.loads((RAW_DIR / "e1_core_models.json").read_text(encoding="utf-8"))
    df_e2 = pd.read_parquet(RAW_DIR / "e2_stability_runs.parquet")
    df_e3 = pd.read_parquet(RAW_DIR / "e3_stress_tests.parquet")
    e4 = json.loads((RAW_DIR / "e4_resource_profile.json").read_text(encoding="utf-8"))

    m1 = compute_m1_stability(df_e2, cfg)
    m2 = compute_m2_discrimination(df_e3)
    m3 = compute_m3_explainability(e1)
    m4 = compute_m4_ablation(e1)
    m5 = compute_m5_scalability(e4, cfg)

    # Evaluate pre-registered Phase 2 success criteria status
    e2a_ok = m1["groups"]["E2a_weight_perturbation__H_VRS_Full"]["passes_spearman_threshold"] and m1["groups"]["E2a_weight_perturbation__H_VRS_Full"]["passes_kendall_threshold"]
    e2b_ok = m1["groups"]["E2b_cve_bootstrap_subsample__H_VRS_Full"]["passes_spearman_threshold"] and m1["groups"]["E2b_cve_bootstrap_subsample__H_VRS_Full"]["passes_kendall_threshold"]
    e2c_ok = m1["groups"]["E2c_epss_daily_jitter__H_VRS_Full"]["passes_spearman_threshold"] and m1["groups"]["E2c_epss_daily_jitter__H_VRS_Full"]["passes_kendall_threshold"]

    e3a_p = next(t for t in m2["wilcoxon_paired_tests"] if t["scenario"] == "E3a_FP_HighCVSS_LowEPSS" and t["metric"] == "score_drop" and t["comparison"] == "H_VRS_Full_minus_B0_CVSS_Sum")
    e3b_p = next(t for t in m2["wilcoxon_paired_tests"] if t["scenario"] == "E3b_FP_FreshCVE_LowAge" and t["metric"] == "score_drop" and t["comparison"] == "H_VRS_Full_minus_B0_CVSS_Sum")

    criteria_eval = {
        "criterion_1_ranking_stability": {
            "passed": bool(e2a_ok and e2b_ok and e2c_ok),
            "E2a_rho_tau": [m1["groups"]["E2a_weight_perturbation__H_VRS_Full"]["spearman_rho_mean"], m1["groups"]["E2a_weight_perturbation__H_VRS_Full"]["kendall_tau_mean"]],
            "E2b_rho_tau": [m1["groups"]["E2b_cve_bootstrap_subsample__H_VRS_Full"]["spearman_rho_mean"], m1["groups"]["E2b_cve_bootstrap_subsample__H_VRS_Full"]["kendall_tau_mean"]],
            "E2c_rho_tau": [m1["groups"]["E2c_epss_daily_jitter__H_VRS_Full"]["spearman_rho_mean"], m1["groups"]["E2c_epss_daily_jitter__H_VRS_Full"]["kendall_tau_mean"]],
        },
        "criterion_2_false_penalization_reduction": {
            "passed": bool(e3a_p["significant_holm_0_05"] and e3a_p["diff_mean"] < 0 and e3b_p["significant_holm_0_05"] and e3b_p["diff_mean"] < 0),
            "E3a_p_holm": e3a_p["p_holm"],
            "E3a_diff_mean": e3a_p["diff_mean"],
            "E3b_p_holm": e3b_p["p_holm"],
            "E3b_diff_mean": e3b_p["diff_mean"],
            "DR_a_HVRS_vs_B0": [m2["discrimination_ratios"]["H_VRS_Full"]["DR_a_E3c_over_E3a"], m2["discrimination_ratios"]["B0_CVSS_Sum"]["DR_a_E3c_over_E3a"]],
            "DR_b_HVRS_vs_B0": [m2["discrimination_ratios"]["H_VRS_Full"]["DR_b_E3c_over_E3b"], m2["discrimination_ratios"]["B0_CVSS_Sum"]["DR_b_E3c_over_E3b"]],
        },
        "criterion_3_explainability_fidelity": {
            "passed": m3["all_vendors_under_1e6"],
            "max_additive_error": m3["max_additive_error"],
        },
        "criterion_4_runtime_and_memory": {
            "passed": bool(m5["passes_runtime_criterion"] and m5["passes_ram_criterion"]),
            "max_wall_20_vendors_s": m5["max_wall_20_vendors_s"],
            "max_process_rss_mb": m5["max_process_rss_mb"],
        },
    }

    payload = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scoring_config_sha256": cfg_sha,
        "pre_registered_criteria_evaluation": criteria_eval,
        "M1_ranking_stability": m1,
        "M2_false_penalization_and_true_risk": m2,
        "M3_explainability_fidelity": m3,
        "M4_ablation_study": m4,
        "M5_scalability_and_cost": m5,
    }

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    SUMMARY_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n", encoding="utf-8")
    print(f"Saved Phase 5 evaluation summary to {SUMMARY_PATH.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
