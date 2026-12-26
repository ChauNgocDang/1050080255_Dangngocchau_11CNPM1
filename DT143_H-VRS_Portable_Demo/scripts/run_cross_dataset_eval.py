"""Phase 7 Zero-Tuning Cross-Dataset Generalization Evaluation (Orig_20 + DS01-DS10).

Strictly preserves locked `configs/scoring_config.json` (zero parameter tuning)
and leaves all Phase 4-5 raw/metrics outputs untouched.
Saves results to `results/cross_dataset/cross_dataset_summary.json` and
`data/derived/cross_dataset_comparison.csv`.
"""

from __future__ import annotations

import csv
import gzip
import json
import math
import random
import re
import sqlite3
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import psutil
import yaml
from scipy import stats

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config_loader import load_scoring_config, load_vendors_lock
from src.cve_enrichment import (
    DEFAULT_SQLITE_PATH,
    EnrichedCVE,
    VendorCVEProfile,
    _select_epss_prior,
    enrich_vendors_from_sqlite,
    parse_iso_utc,
)
from src.patch_age import compute_vendor_patch_age
from src.sbom_loader import VendorSBOM, load_syft_json, load_vendor_sboms_from_parquet
from src.scoring import rank_vendors, score_vendor_all_models

CROSS_CFG_PATH = PROJECT_ROOT / "configs" / "cross_datasets.yaml"
CROSS_SBOMS_DIR = PROJECT_ROOT / "data" / "cross_dataset" / "sboms"
EXTERNAL_DIR = PROJECT_ROOT / "data" / "cross_dataset" / "external"
OUT_JSON_PATH = PROJECT_ROOT / "results" / "cross_dataset" / "cross_dataset_summary.json"
OUT_CSV_PATH = PROJECT_ROOT / "data" / "derived" / "cross_dataset_comparison.csv"
MODELS_ALL = [
    "B0_CVSS_Sum",
    "B1_CVSS_Mean",
    "H_VRS_Full",
    "A1_No_EPSS",
    "A2_No_PatchAge",
    "A3_No_Density",
]
CVE_RE = re.compile(r"(CVE-\d{4}-\d+)")


def _safe_float(val: float, digits: int = 6) -> float:
    if math.isnan(val) or math.isinf(val):
        return 0.0
    return round(float(val), digits)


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
    nx, ny = len(x), len(y)
    if nx == 0 or ny == 0:
        return 0.0
    diff = x[:, None] - y[None, :]
    return float(((diff > 0).sum() - (diff < 0).sum()) / (nx * ny))


def _holm_bonferroni(p_values: list[float]) -> list[float]:
    m = len(p_values)
    if m == 0:
        return []
    indexed = sorted(enumerate(p_values), key=lambda t: t[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank_idx, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, (m - rank_idx) * p)
        running_max = max(running_max, val)
        adjusted[orig_idx] = running_max
    return adjusted


def _clone_profile_with_cves(
    prof: VendorCVEProfile,
    new_scored_cves: list[EnrichedCVE],
    new_affected_pkg_count: int,
) -> VendorCVEProfile:
    total_unique = len(new_scored_cves) + len(prof.unscored_cves)
    unscored_ratio = round(prof.unscored_cve_count / total_unique, 6) if total_unique > 0 else 0.0
    return VendorCVEProfile(
        vendor_id=prof.vendor_id,
        vendor_group=prof.vendor_group,
        raw_packages=prof.raw_packages,
        dedup_packages=prof.dedup_packages,
        cpe_coverage_pct=prof.cpe_coverage_pct,
        packages_without_cpe=prof.packages_without_cpe,
        total_unique_cves=total_unique,
        scored_cves=new_scored_cves,
        unscored_cves=prof.unscored_cves,
        unscored_cve_count=prof.unscored_cve_count,
        unscored_cve_ratio=unscored_ratio,
        epss_missing_count=sum(1 for c in new_scored_cves if c.epss_missing),
        future_leakage_filtered_count=prof.future_leakage_filtered_count,
        affected_scored_package_count=new_affected_pkg_count,
        warnings=prof.warnings,
    )


def _score_vendor_subset(
    profiles: dict[str, VendorCVEProfile],
    sample_meta: list[dict[str, str]],
    config: dict[str, Any],
    custom_weights: dict[str, float] | None = None,
) -> list[dict[str, Any]]:
    tau_days = float(config["hvrs_parameters"]["patch_age_tau_days"])
    t_assessment = config["t_assessment_utc"]
    rows: list[dict[str, Any]] = []
    for meta in sample_meta:
        vid = meta["id"]
        prof = profiles[vid]
        age_map, age_summary = compute_vendor_patch_age(prof, t_assessment, tau_days)
        models = score_vendor_all_models(prof, age_map, config, custom_weights=custom_weights)
        rows.append(
            {
                "vendor_id": vid,
                "dataset_id": meta["dataset_id"],
                "group": prof.vendor_group,
                "image_ref": meta["image_ref"],
                "dedup_packages": prof.dedup_packages,
                "cpe_coverage_pct": prof.cpe_coverage_pct,
                "total_unique_cves": prof.total_unique_cves,
                "scored_cve_count": len(prof.scored_cves),
                "unscored_cve_count": prof.unscored_cve_count,
                "affected_scored_package_count": prof.affected_scored_package_count,
                "patch_age_summary": age_summary,
                "models": models,
            }
        )
    ranks_map = {m: rank_vendors(rows, m) for m in MODELS_ALL}
    for r in rows:
        r["ranks"] = {m: ranks_map[m][r["vendor_id"]] for m in MODELS_ALL}
    return rows


def _load_real_e3_pools(config: dict[str, Any]) -> dict[str, list[EnrichedCVE]]:
    t_ref = parse_iso_utc(config["t_assessment_utc"])
    assert t_ref is not None
    conn = sqlite3.connect(DEFAULT_SQLITE_PATH)
    sql = """
        SELECT c.cve_id, c.published, c.effective_cvss, c.cvss_source, e.epss_score
        FROM cves c
        JOIN epss e ON c.cve_id = e.cve_id
        WHERE c.effective_cvss IS NOT NULL
          AND UPPER(COALESCE(c.vuln_status, '')) != 'REJECTED'
        ORDER BY c.cve_id ASC
    """
    pools: dict[str, list[EnrichedCVE]] = {
        "E3a_FP_HighCVSS_LowEPSS": [],
        "E3b_FP_FreshCVE_LowAge": [],
        "E3c_TP_HighRisk_Control": [],
    }
    try:
        for cid, pub, cvss, src, epss in conn.execute(sql):
            pub_dt = parse_iso_utc(pub)
            if pub_dt is None or pub_dt > t_ref:
                continue
            age = (t_ref - pub_dt).total_seconds() / 86400.0
            cvss_f = float(cvss)
            epss_f = float(epss)
            if cvss_f >= 8.0 and epss_f < 0.01:
                pools["E3a_FP_HighCVSS_LowEPSS"].append(
                    EnrichedCVE(cid, pub, cvss_f, src, False, epss_f, epss_f, False, (), 0, ())
                )
            if cvss_f >= 7.0 and age <= 7.0 and epss_f < 0.05:
                pools["E3b_FP_FreshCVE_LowAge"].append(
                    EnrichedCVE(cid, pub, cvss_f, src, False, epss_f, epss_f, False, (), 0, ())
                )
            if cvss_f >= 8.0 and epss_f >= 0.50 and age >= 365.0:
                pools["E3c_TP_HighRisk_Control"].append(
                    EnrichedCVE(cid, pub, cvss_f, src, False, epss_f, epss_f, False, (), 0, ())
                )
    finally:
        conn.close()
    return pools


def _eval_dataset_stability(
    ds_id: str,
    profiles: dict[str, VendorCVEProfile],
    sample_meta: list[dict[str, str]],
    base_rows: list[dict[str, Any]],
    config: dict[str, Any],
    seeds: list[int],
    repeats: int = 30,
) -> dict[str, Any]:
    base_by_vid = {r["vendor_id"]: r for r in base_rows}
    base_w = config["weights"]
    delta = 0.05
    drop_prob = 0.10
    jitter_rel = 0.10

    run_records: list[dict[str, Any]] = []

    def _record_run(exp_id: str, seed: int, rep: int, mname: str, rows: list[dict[str, Any]]) -> None:
        base_r = np.array([int(base_by_vid[r["vendor_id"]]["ranks"][mname]) for r in rows], dtype=float)
        pert_r = np.array([int(r["ranks"][mname]) for r in rows], dtype=float)
        if np.all(base_r == pert_r):
            rho, tau = 1.0, 1.0
        else:
            rho_val = float(stats.spearmanr(base_r, pert_r).statistic)
            tau_val = float(stats.kendalltau(base_r, pert_r).statistic)
            rho = 1.0 if math.isnan(rho_val) else rho_val
            tau = 1.0 if math.isnan(tau_val) else tau_val
        run_records.append(
            {
                "experiment_id": exp_id,
                "model_name": mname,
                "seed": seed,
                "repeat": rep,
                "spearman_rho": rho,
                "kendall_tau": tau,
                "mean_abs_rank_shift": float(np.mean(np.abs(pert_r - base_r))),
            }
        )

    # E2a: Weight perturbation (H_VRS_Full)
    for seed in seeds:
        for rep in range(repeats):
            run_seed = seed * 1000 + rep
            random.seed(run_seed)
            np.random.seed(run_seed)
            rw1 = max(0.01, float(base_w["w1_exploit"]) + float(np.random.uniform(-delta, delta)))
            rw2 = max(0.01, float(base_w["w2_patch_age"]) + float(np.random.uniform(-delta, delta)))
            rw3 = max(0.01, float(base_w["w3_density"]) + float(np.random.uniform(-delta, delta)))
            tot = rw1 + rw2 + rw3
            pw = {"w1_exploit": rw1 / tot, "w2_patch_age": rw2 / tot, "w3_density": rw3 / tot}
            rows = _score_vendor_subset(profiles, sample_meta, config, custom_weights=pw)
            _record_run("E2a_weight_perturbation", seed, rep, "H_VRS_Full", rows)

    # E2b: 10% CVE Bernoulli drop
    for seed in seeds:
        for rep in range(repeats):
            run_seed = seed * 1000 + 200 + rep
            random.seed(run_seed)
            np.random.seed(run_seed)
            sub_profs: dict[str, VendorCVEProfile] = {}
            for m in sample_meta:
                vid = m["id"]
                orig = profiles[vid]
                kept: list[EnrichedCVE] = []
                k_pkgs: set[str] = set()
                for cve in orig.scored_cves:
                    if float(np.random.random()) >= drop_prob:
                        kept.append(cve)
                        k_pkgs.update(cve.affected_packages)
                sub_profs[vid] = _clone_profile_with_cves(orig, kept, len(k_pkgs))
            rows = _score_vendor_subset(sub_profs, sample_meta, config)
            for mn in ("B0_CVSS_Sum", "B1_CVSS_Mean", "H_VRS_Full"):
                _record_run("E2b_cve_bootstrap_subsample", seed, rep, mn, rows)

    # E2c: EPSS +/- 10% jitter
    for seed in seeds:
        for rep in range(repeats):
            run_seed = seed * 1000 + 400 + rep
            random.seed(run_seed)
            np.random.seed(run_seed)
            jit_profs: dict[str, VendorCVEProfile] = {}
            for m in sample_meta:
                vid = m["id"]
                orig = profiles[vid]
                jit_cves = [
                    EnrichedCVE(
                        cve_id=c.cve_id,
                        published=c.published,
                        effective_cvss=c.effective_cvss,
                        cvss_source=c.cvss_source,
                        cvss_missing=c.cvss_missing,
                        epss_raw=c.epss_raw,
                        epss_eff=max(0.0, min(1.0, float(c.epss_eff or 0.0) * float(np.random.uniform(1.0 - jitter_rel, 1.0 + jitter_rel)))),
                        epss_missing=c.epss_missing,
                        affected_packages=c.affected_packages,
                        affected_package_count=c.affected_package_count,
                        matched_cpes=c.matched_cpes,
                    )
                    for c in orig.scored_cves
                ]
                jit_profs[vid] = _clone_profile_with_cves(orig, jit_cves, orig.affected_scored_package_count)
            rows = _score_vendor_subset(jit_profs, sample_meta, config)
            _record_run("E2c_epss_daily_jitter", seed, rep, "H_VRS_Full", rows)

    df = pd.DataFrame(run_records)
    out: dict[str, Any] = {}
    for (exp_id, mn), grp in df.groupby(["experiment_id", "model_name"]):
        rhos = grp["spearman_rho"].to_numpy()
        taus = grp["kendall_tau"].to_numpy()
        r_ci = _bootstrap_ci(rhos)
        t_ci = _bootstrap_ci(taus)
        out[f"{exp_id}__{mn}"] = {
            "num_runs": int(len(grp)),
            "spearman_rho_mean": _safe_float(float(rhos.mean())),
            "spearman_rho_min": _safe_float(float(rhos.min())),
            "spearman_rho_ci95": [_safe_float(r_ci[0]), _safe_float(r_ci[1])],
            "kendall_tau_mean": _safe_float(float(taus.mean())),
            "kendall_tau_min": _safe_float(float(taus.min())),
            "kendall_tau_ci95": [_safe_float(t_ci[0]), _safe_float(t_ci[1])],
            "mean_abs_rank_shift": _safe_float(float(grp["mean_abs_rank_shift"].mean())),
        }
    return out


def _eval_dataset_stress_e3(
    ds_id: str,
    sboms: dict[str, VendorSBOM],
    profiles: dict[str, VendorCVEProfile],
    sample_meta: list[dict[str, str]],
    base_rows: list[dict[str, Any]],
    config: dict[str, Any],
    pools: dict[str, list[EnrichedCVE]],
    seeds: list[int],
) -> dict[str, Any]:
    k_levels = [1, 3, 5]
    scenarios = ["E3a_FP_HighCVSS_LowEPSS", "E3b_FP_FreshCVE_LowAge", "E3c_TP_HighRisk_Control"]
    base_by_vid = {r["vendor_id"]: r for r in base_rows}
    tau_days = float(config["hvrs_parameters"]["patch_age_tau_days"])
    t_assessment = config["t_assessment_utc"]

    recs: list[dict[str, Any]] = []
    for s_idx, scen in enumerate(scenarios):
        pool = pools[scen]
        for seed in seeds:
            for k in k_levels:
                run_seed = seed * 10000 + s_idx * 100 + k
                random.seed(run_seed)
                np.random.seed(run_seed)
                for meta in sample_meta:
                    vid = meta["id"]
                    orig_prof = profiles[vid]
                    existing = {c.cve_id for c in orig_prof.scored_cves} | {c.cve_id for c in orig_prof.unscored_cves}
                    eligible = [c for c in pool if c.cve_id not in existing]
                    sampled = random.sample(eligible, k)
                    pkg_list = sboms[vid].packages
                    inj_cves: list[EnrichedCVE] = []
                    new_pkgs = set()
                    for c in orig_prof.scored_cves:
                        new_pkgs.update(c.affected_packages)
                    for j, sc in enumerate(sampled):
                        tp = pkg_list[j % len(pkg_list)]
                        plabel = f"{tp.package_name}@{tp.package_version}"
                        new_pkgs.add(plabel)
                        inj_cves.append(
                            EnrichedCVE(
                                cve_id=sc.cve_id,
                                published=sc.published,
                                effective_cvss=sc.effective_cvss,
                                cvss_source=sc.cvss_source,
                                cvss_missing=False,
                                epss_raw=sc.epss_raw,
                                epss_eff=sc.epss_eff,
                                epss_missing=False,
                                affected_packages=(plabel,),
                                affected_package_count=1,
                                matched_cpes=tp.cpes[:1],
                            )
                        )
                    mod_prof = _clone_profile_with_cves(
                        orig_prof,
                        orig_prof.scored_cves + inj_cves,
                        len(new_pkgs),
                    )
                    age_map, _ = compute_vendor_patch_age(mod_prof, t_assessment, tau_days)
                    mod_models = score_vendor_all_models(mod_prof, age_map, config)

                    b0_b = float(base_by_vid[vid]["models"]["B0_CVSS_Sum"]["score"])
                    b1_b = float(base_by_vid[vid]["models"]["B1_CVSS_Mean"]["score"])
                    hv_b = float(base_by_vid[vid]["models"]["H_VRS_Full"]["score"])

                    recs.append(
                        {
                            "scenario": scen,
                            "seed": seed,
                            "k": k,
                            "vendor_id": vid,
                            "b0_score_drop": b0_b - float(mod_models["B0_CVSS_Sum"]["score"]),
                            "b1_score_drop": b1_b - float(mod_models["B1_CVSS_Mean"]["score"]),
                            "hvrs_score_drop": hv_b - float(mod_models["H_VRS_Full"]["score"]),
                        }
                    )

    df = pd.DataFrame(recs)
    scen_out: dict[str, Any] = {}
    p_raw_list: list[float] = []
    wilcoxon_keys: list[str] = []

    for scen in scenarios:
        sub = df[df["scenario"] == scen]
        hv = sub["hvrs_score_drop"].to_numpy(dtype=float)
        b0 = sub["b0_score_drop"].to_numpy(dtype=float)
        b1 = sub["b1_score_drop"].to_numpy(dtype=float)
        hv_ci = _bootstrap_ci(hv)
        b0_ci = _bootstrap_ci(b0)

        diff = hv - b0
        nz = diff[diff != 0.0]
        if len(nz) > 0:
            w_res = stats.wilcoxon(hv, b0, zero_method="wilcox", alternative="two-sided")
            p_raw = float(w_res.pvalue)
        else:
            p_raw = 1.0
        p_raw_list.append(p_raw)
        wilcoxon_keys.append(scen)

        scen_out[scen] = {
            "n": int(len(sub)),
            "hvrs_drop_mean": _safe_float(float(hv.mean()), 4),
            "hvrs_drop_ci95": [_safe_float(hv_ci[0], 4), _safe_float(hv_ci[1], 4)],
            "b0_drop_mean": _safe_float(float(b0.mean()), 4),
            "b0_drop_ci95": [_safe_float(b0_ci[0], 4), _safe_float(b0_ci[1], 4)],
            "b1_drop_mean": _safe_float(float(b1.mean()), 4),
            "wilcoxon_hvrs_vs_b0_p_raw": p_raw,
        }

    p_holms = _holm_bonferroni(p_raw_list)
    for sk, ph in zip(wilcoxon_keys, p_holms):
        scen_out[sk]["wilcoxon_hvrs_vs_b0_p_holm"] = float(ph)
        scen_out[sk]["significant_holm_0_05"] = bool(ph < 0.05)

    hv_a = scen_out["E3a_FP_HighCVSS_LowEPSS"]["hvrs_drop_mean"]
    hv_b = scen_out["E3b_FP_FreshCVE_LowAge"]["hvrs_drop_mean"]
    hv_c = scen_out["E3c_TP_HighRisk_Control"]["hvrs_drop_mean"]
    b0_a = scen_out["E3a_FP_HighCVSS_LowEPSS"]["b0_drop_mean"]
    b0_b = scen_out["E3b_FP_FreshCVE_LowAge"]["b0_drop_mean"]
    b0_c = scen_out["E3c_TP_HighRisk_Control"]["b0_drop_mean"]

    return {
        "scenarios": scen_out,
        "discrimination_ratios": {
            "H_VRS_Full": {
                "DR_a": _safe_float(hv_c / hv_a, 4) if hv_a > 0 else 0.0,
                "DR_b": _safe_float(hv_c / hv_b, 4) if hv_b > 0 else 0.0,
            },
            "B0_CVSS_Sum": {
                "DR_a": _safe_float(b0_c / b0_a, 4) if b0_a > 0 else 0.0,
                "DR_b": _safe_float(b0_c / b0_b, 4) if b0_b > 0 else 0.0,
            },
        },
    }


def _compute_size_bias(rows: list[dict[str, Any]]) -> dict[str, Any]:
    if len(rows) < 3:
        return {"n": len(rows)}
    log_pkgs = np.array([math.log10(max(int(r["dedup_packages"]), 1)) for r in rows], dtype=float)
    res: dict[str, Any] = {"n": len(rows)}
    for m in ("H_VRS_Full", "B0_CVSS_Sum", "B1_CVSS_Mean"):
        scores = np.array([float(r["models"][m]["score"]) for r in rows], dtype=float)
        if float(np.std(scores)) < 1e-12 or float(np.std(log_pkgs)) < 1e-12:
            res[m] = {"pearson_r": 0.0, "abs_pearson_r": 0.0, "p_value": 1.0, "spearman_rho": 0.0}
        else:
            pr = stats.pearsonr(log_pkgs, scores)
            sr = stats.spearmanr(log_pkgs, scores)
            res[m] = {
                "pearson_r": _safe_float(float(pr.statistic), 4),
                "abs_pearson_r": _safe_float(abs(float(pr.statistic)), 4),
                "p_value": float(pr.pvalue),
                "spearman_rho": _safe_float(float(sr.statistic), 4),
            }
    return res


def _evaluate_ds08_kev(
    all_rows: list[dict[str, Any]],
    all_profiles: dict[str, VendorCVEProfile],
) -> dict[str, Any]:
    kev_path = EXTERNAL_DIR / "known_exploited_vulnerabilities.json"
    kev_data = json.loads(kev_path.read_text(encoding="utf-8"))
    kev_ids = {str(v.get("cveID", "")).strip() for v in kev_data.get("vulnerabilities", []) if v.get("cveID")}

    vendor_kev_rows: list[dict[str, Any]] = []
    for r in all_rows:
        vid = r["vendor_id"]
        prof = all_profiles[vid]
        matched_kev = sorted({c.cve_id for c in prof.scored_cves if c.cve_id in kev_ids})
        vendor_kev_rows.append(
            {
                "vendor_id": vid,
                "dataset_id": r["dataset_id"],
                "image_ref": r["image_ref"],
                "scored_cve_count": r["scored_cve_count"],
                "kev_count": len(matched_kev),
                "has_kev": len(matched_kev) > 0,
                "kev_cves": matched_kev[:10],
                "H_VRS_Full": float(r["models"]["H_VRS_Full"]["score"]),
                "B0_CVSS_Sum": float(r["models"]["B0_CVSS_Sum"]["score"]),
                "B1_CVSS_Mean": float(r["models"]["B1_CVSS_Mean"]["score"]),
            }
        )

    def _group_stats(subset: list[dict[str, Any]]) -> dict[str, Any]:
        with_k = [x for x in subset if x["has_kev"]]
        no_k = [x for x in subset if not x["has_kev"]]
        model_cmp: dict[str, Any] = {}
        for m in ("H_VRS_Full", "B0_CVSS_Sum", "B1_CVSS_Mean"):
            a = np.array([x[m] for x in with_k], dtype=float)
            b = np.array([x[m] for x in no_k], dtype=float)
            if len(a) > 0 and len(b) > 0:
                mw = stats.mannwhitneyu(a, b, alternative="less")
                p_val = float(mw.pvalue)
                cd = _cliffs_delta(a, b)
                gap_med = float(np.median(b) - np.median(a))
                gap_mean = float(np.mean(b) - np.mean(a))
            else:
                p_val, cd, gap_med, gap_mean = 1.0, 0.0, 0.0, 0.0
            model_cmp[m] = {
                "with_kev_mean": _safe_float(float(np.mean(a)), 2) if len(a) else 0.0,
                "with_kev_median": _safe_float(float(np.median(a)), 2) if len(a) else 0.0,
                "no_kev_mean": _safe_float(float(np.mean(b)), 2) if len(b) else 0.0,
                "no_kev_median": _safe_float(float(np.median(b)), 2) if len(b) else 0.0,
                "median_separation_no_kev_minus_kev": _safe_float(gap_med, 2),
                "mean_separation_no_kev_minus_kev": _safe_float(gap_mean, 2),
                "mann_whitney_u_less_p": p_val,
                "cliffs_delta": _safe_float(cd, 4),
            }
        return {
            "total_samples": len(subset),
            "with_kev_count": len(with_k),
            "no_kev_count": len(no_k),
            "models": model_cmp,
        }

    vuln_only = [x for x in vendor_kev_rows if x["scored_cve_count"] > 0]
    return {
        "catalog_version": kev_data.get("catalogVersion", ""),
        "kev_catalog_size": len(kev_ids),
        "all_samples_57": _group_stats(vendor_kev_rows),
        "vulnerable_samples_only": _group_stats(vuln_only),
        "kev_positive_vendors": [
            {
                "vendor_id": x["vendor_id"],
                "dataset_id": x["dataset_id"],
                "kev_count": x["kev_count"],
                "H_VRS_Full": round(x["H_VRS_Full"], 2),
                "B0_CVSS_Sum": round(x["B0_CVSS_Sum"], 2),
                "kev_cves": x["kev_cves"],
            }
            for x in sorted(vendor_kev_rows, key=lambda r: (-r["kev_count"], r["H_VRS_Full"]))
            if x["has_kev"]
        ],
    }


def _evaluate_ds09_osv(
    orig_sboms: dict[str, VendorSBOM],
    orig_rows: list[dict[str, Any]],
    vendors_lock: dict[str, Any],
    config: dict[str, Any],
) -> dict[str, Any]:
    osv_cache = json.loads((EXTERNAL_DIR / "osv_cache.json").read_text(encoding="utf-8"))
    vendor_purls = osv_cache["vendor_purls"]
    purl_to_vids = osv_cache["purl_to_vuln_ids"]
    vuln_details = osv_cache["vuln_details"]

    t_assessment = config["t_assessment_utc"]
    t_ref = parse_iso_utc(t_assessment)
    tau_days = float(config["hvrs_parameters"]["patch_age_tau_days"])
    priors = config["defensive_policies"]["epss_priors_by_cvss_band"]

    # Collect all referenced CVE IDs across OSV records to query SQLite once
    osv_to_cves: dict[str, list[str]] = {}
    all_cves: set[str] = set()
    for osv_id, detail in vuln_details.items():
        cves = set(CVE_RE.findall(osv_id))
        for al in detail.get("aliases", []):
            cves.update(CVE_RE.findall(str(al)))
        sorted_cves = sorted(cves)
        osv_to_cves[osv_id] = sorted_cves
        all_cves.update(sorted_cves)

    sqlite_cve_meta: dict[str, tuple[str, float | None, str, float | None]] = {}
    conn = sqlite3.connect(DEFAULT_SQLITE_PATH)
    try:
        cur = conn.cursor()
        cve_list = sorted(all_cves)
        for i in range(0, len(cve_list), 500):
            chunk = cve_list[i : i + 500]
            placeholders = ",".join("?" for _ in chunk)
            sql = f"""
                SELECT c.cve_id, c.published, c.effective_cvss, c.cvss_source, e.epss_score
                FROM cves c
                LEFT JOIN epss e ON c.cve_id = e.cve_id
                WHERE c.cve_id IN ({placeholders})
                  AND UPPER(COALESCE(c.vuln_status, '')) != 'REJECTED'
            """
            for cid, pub, cvss, src, epss in cur.execute(sql, chunk):
                sqlite_cve_meta[cid] = (pub or "", cvss, src or "missing", epss)
    finally:
        conn.close()

    orig_by_vid = {r["vendor_id"]: r for r in orig_rows}
    osv_profiles: dict[str, VendorCVEProfile] = {}
    sample_meta = [
        {"id": v["vendor_id"], "dataset_id": "DS09_osv_purl", "image_ref": f"{v['image_repo']}:{v['pinned_tag']}"}
        for v in vendors_lock["vendors"]
    ]

    for v in vendors_lock["vendors"]:
        vid = v["vendor_id"]
        sbom = orig_sboms[vid]
        pkg_items = vendor_purls.get(vid, [])

        cve_acc: dict[str, dict[str, Any]] = {}
        osv_raw_vuln_ids: set[str] = set()
        for item in pkg_items:
            purl = item["purl"]
            pkg_label = f"{item['name']}@{item['version']}"
            for osv_id in purl_to_vids.get(purl, []):
                osv_raw_vuln_ids.add(osv_id)
                mapped_cves = osv_to_cves.get(osv_id, [])
                target_id = mapped_cves[0] if mapped_cves else osv_id
                detail = vuln_details.get(osv_id, {})
                meta = sqlite_cve_meta.get(target_id)
                pub = meta[0] if meta and meta[0] else str(detail.get("published") or "")
                pub_dt = parse_iso_utc(pub)
                if pub_dt is not None and t_ref is not None and pub_dt > t_ref:
                    continue
                eff_cvss = meta[1] if meta else None
                cvss_src = meta[2] if meta else "osv_unscored"
                epss_raw = meta[3] if meta else None
                if target_id not in cve_acc:
                    cve_acc[target_id] = {
                        "cve_id": target_id,
                        "published": pub,
                        "effective_cvss": eff_cvss,
                        "cvss_source": cvss_src,
                        "epss_raw": epss_raw,
                        "packages": set(),
                    }
                cve_acc[target_id]["packages"].add(pkg_label)

        scored_cves: list[EnrichedCVE] = []
        unscored_cves: list[EnrichedCVE] = []
        scored_pkgs: set[str] = set()
        for cid in sorted(cve_acc.keys()):
            rec = cve_acc[cid]
            pkgs = tuple(sorted(rec["packages"]))
            if rec["effective_cvss"] is None:
                unscored_cves.append(
                    EnrichedCVE(cid, rec["published"], None, rec["cvss_source"], True, None, None, True, pkgs, len(pkgs), ())
                )
                continue
            cvss_val = float(rec["effective_cvss"])
            epss_raw = rec["epss_raw"]
            if epss_raw is None:
                epss_missing = True
                epss_eff = _select_epss_prior(cvss_val, priors)
            else:
                epss_missing = False
                epss_eff = float(epss_raw)
            scored_pkgs.update(pkgs)
            scored_cves.append(
                EnrichedCVE(
                    cid,
                    rec["published"],
                    cvss_val,
                    rec["cvss_source"],
                    False,
                    float(epss_raw) if epss_raw is not None else None,
                    epss_eff,
                    epss_missing,
                    pkgs,
                    len(pkgs),
                    (),
                )
            )

        tot_u = len(scored_cves) + len(unscored_cves)
        osv_profiles[vid] = VendorCVEProfile(
            vendor_id=vid,
            vendor_group=sbom.vendor_group,
            raw_packages=sbom.raw_packages,
            dedup_packages=sbom.dedup_packages,
            cpe_coverage_pct=round(100.0 * sum(1 for p in sbom.packages if p.purl) / max(sbom.dedup_packages, 1), 2),
            packages_without_cpe=sbom.packages_without_cpe,
            total_unique_cves=tot_u,
            scored_cves=scored_cves,
            unscored_cves=unscored_cves,
            unscored_cve_count=len(unscored_cves),
            unscored_cve_ratio=round(len(unscored_cves) / tot_u, 6) if tot_u > 0 else 0.0,
            epss_missing_count=sum(1 for c in scored_cves if c.epss_missing),
            future_leakage_filtered_count=0,
            affected_scored_package_count=len(scored_pkgs),
            warnings=[],
        )

    osv_rows = _score_vendor_subset(osv_profiles, sample_meta, config)
    comparison: list[dict[str, Any]] = []
    for r in osv_rows:
        vid = r["vendor_id"]
        nvd = orig_by_vid[vid]
        comparison.append(
            {
                "vendor_id": vid,
                "group": r["group"],
                "dedup_packages": r["dedup_packages"],
                "nvd_cpe_coverage_pct": nvd["cpe_coverage_pct"],
                "osv_purl_coverage_pct": osv_profiles[vid].cpe_coverage_pct,
                "nvd_scored_cves": nvd["scored_cve_count"],
                "osv_total_vulns": r["total_unique_cves"],
                "osv_scored_cves": r["scored_cve_count"],
                "osv_unscored_cves": r["unscored_cve_count"],
                "hvrs_nvd_cpe": round(float(nvd["models"]["H_VRS_Full"]["score"]), 2),
                "hvrs_osv_purl": round(float(r["models"]["H_VRS_Full"]["score"]), 2),
                "score_diff_osv_minus_nvd": round(
                    float(r["models"]["H_VRS_Full"]["score"]) - float(nvd["models"]["H_VRS_Full"]["score"]), 2
                ),
                "rank_nvd": nvd["ranks"]["H_VRS_Full"],
                "rank_osv": r["ranks"]["H_VRS_Full"],
            }
        )

    nvd_sc = np.array([c["hvrs_nvd_cpe"] for c in comparison], dtype=float)
    osv_sc = np.array([c["hvrs_osv_purl"] for c in comparison], dtype=float)
    rho = float(stats.spearmanr(nvd_sc, osv_sc).statistic)
    return {
        "unique_purls_queried": osv_cache["unique_purls_queried"],
        "purls_with_osv_vulns": osv_cache["purls_with_vulns"],
        "spearman_rho_nvd_vs_osv": _safe_float(rho, 4),
        "nvd_mean_hvrs": _safe_float(float(nvd_sc.mean()), 2),
        "osv_mean_hvrs": _safe_float(float(osv_sc.mean()), 2),
        "nvd_total_matched_cves": sum(c["nvd_scored_cves"] for c in comparison),
        "osv_total_matched_vulns": sum(c["osv_total_vulns"] for c in comparison),
        "vendors": comparison,
    }


def _load_epss_gz_map(path: Path) -> dict[str, float]:
    out: dict[str, float] = {}
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as gz:
        for line in gz:
            if not line or line.startswith("#") or line.startswith("cve,"):
                continue
            parts = line.rstrip("\n").split(",")
            if len(parts) >= 2:
                try:
                    out[parts[0].strip()] = float(parts[1])
                except ValueError:
                    continue
    return out


def _evaluate_ds10_temporal(
    cross_cfg: dict[str, Any],
    orig_sboms: dict[str, VendorSBOM],
    vendors_lock: dict[str, Any],
    base_config: dict[str, Any],
) -> dict[str, Any]:
    snaps = cross_cfg["external_datasets"]["DS10_temporal_snapshots"]["snapshots"]
    priors = base_config["defensive_policies"]["epss_priors_by_cvss_band"]
    sample_meta = [
        {"id": v["vendor_id"], "dataset_id": "DS10_temporal", "image_ref": f"{v['image_repo']}:{v['pinned_tag']}"}
        for v in vendors_lock["vendors"]
    ]

    # First enrich once without time-cut limit to capture all matching CVEs, then filter per T_k cleanly
    snap_results: dict[str, Any] = {}
    snap_scores_by_id: dict[str, dict[str, float]] = {}

    for snap in snaps:
        sid = snap["snapshot_id"] if "snapshot_id" in snap else snap["id"]
        cutoff = snap["cutoff_utc"]
        epss_map = _load_epss_gz_map(PROJECT_ROOT / snap["local_path"])

        cfg_k = json.loads(json.dumps(base_config))
        cfg_k["t_assessment_utc"] = cutoff
        profs_k = enrich_vendors_from_sqlite(orig_sboms, cfg_k, sqlite_path=DEFAULT_SQLITE_PATH)

        # Override historical EPSS scores from snapshot sid
        patched_profs: dict[str, VendorCVEProfile] = {}
        for vid, prof in profs_k.items():
            new_scored: list[EnrichedCVE] = []
            for c in prof.scored_cves:
                hist_epss = epss_map.get(c.cve_id)
                if hist_epss is None:
                    e_miss = True
                    e_eff = _select_epss_prior(float(c.effective_cvss or 0.0), priors)
                else:
                    e_miss = False
                    e_eff = float(hist_epss)
                new_scored.append(
                    EnrichedCVE(
                        cve_id=c.cve_id,
                        published=c.published,
                        effective_cvss=c.effective_cvss,
                        cvss_source=c.cvss_source,
                        cvss_missing=c.cvss_missing,
                        epss_raw=hist_epss,
                        epss_eff=e_eff,
                        epss_missing=e_miss,
                        affected_packages=c.affected_packages,
                        affected_package_count=c.affected_package_count,
                        matched_cpes=c.matched_cpes,
                    )
                )
            patched_profs[vid] = _clone_profile_with_cves(prof, new_scored, prof.affected_scored_package_count)

        rows_k = _score_vendor_subset(patched_profs, sample_meta, cfg_k)
        snap_scores_by_id[sid] = {r["vendor_id"]: float(r["models"]["H_VRS_Full"]["score"]) for r in rows_k}
        snap_results[sid] = {
            "cutoff_utc": cutoff,
            "epss_records_loaded": len(epss_map),
            "mean_hvrs": _safe_float(float(np.mean([r["models"]["H_VRS_Full"]["score"] for r in rows_k])), 2),
            "mean_b0": _safe_float(float(np.mean([r["models"]["B0_CVSS_Sum"]["score"] for r in rows_k])), 2),
            "total_matched_cves": sum(r["scored_cve_count"] for r in rows_k),
            "vendors": [
                {
                    "vendor_id": r["vendor_id"],
                    "scored_cves": r["scored_cve_count"],
                    "hvrs_score": round(float(r["models"]["H_VRS_Full"]["score"]), 2),
                    "b0_score": round(float(r["models"]["B0_CVSS_Sum"]["score"]), 2),
                    "hvrs_rank": r["ranks"]["H_VRS_Full"],
                }
                for r in rows_k
            ],
        }

    # Build trajectory table across T1 -> T2 -> T3
    ids_ordered = [s["id"] for s in snaps]
    t1_vals = [snap_scores_by_id[ids_ordered[0]][m["id"]] for m in sample_meta]
    t2_vals = [snap_scores_by_id[ids_ordered[1]][m["id"]] for m in sample_meta]
    t3_vals = [snap_scores_by_id[ids_ordered[2]][m["id"]] for m in sample_meta]
    trajectories = []
    for m in sample_meta:
        vid = m["id"]
        v_map = {}
        for sid in ids_ordered:
            row_s = next(x for x in snap_results[sid]["vendors"] if x["vendor_id"] == vid)
            v_map[sid] = row_s
        trajectories.append(
            {
                "vendor_id": vid,
                "T1_score": v_map[ids_ordered[0]]["hvrs_score"],
                "T1_cves": v_map[ids_ordered[0]]["scored_cves"],
                "T1_rank": v_map[ids_ordered[0]]["hvrs_rank"],
                "T2_score": v_map[ids_ordered[1]]["hvrs_score"],
                "T2_cves": v_map[ids_ordered[1]]["scored_cves"],
                "T2_rank": v_map[ids_ordered[1]]["hvrs_rank"],
                "T3_score": v_map[ids_ordered[2]]["hvrs_score"],
                "T3_cves": v_map[ids_ordered[2]]["scored_cves"],
                "T3_rank": v_map[ids_ordered[2]]["hvrs_rank"],
                "delta_T1_to_T3": round(v_map[ids_ordered[2]]["hvrs_score"] - v_map[ids_ordered[0]]["hvrs_score"], 2),
            }
        )

    return {
        "snapshots": snap_results,
        "spearman_T1_vs_T3": _safe_float(float(stats.spearmanr(t1_vals, t3_vals).statistic), 4),
        "spearman_T2_vs_T3": _safe_float(float(stats.spearmanr(t2_vals, t3_vals).statistic), 4),
        "trajectories": trajectories,
    }


def main() -> int:
    t_start = time.perf_counter()
    config, cfg_sha = load_scoring_config()
    vendors_lock = load_vendors_lock()
    cross_cfg = yaml.safe_load(CROSS_CFG_PATH.read_text(encoding="utf-8"))
    seeds = [int(s) for s in cross_cfg["random_seeds"]]

    # 1. Load all SBOMs (Orig_20 + DS01-DS07)
    orig_sboms = load_vendor_sboms_from_parquet(vendors_lock)
    datasets_meta: dict[str, dict[str, Any]] = {
        "Orig_20_cohort": {
            "label": "Tập gốc: 20 Official Docker Images",
            "short_label": "Tập gốc (20)",
            "kind": "container",
            "samples": [
                {
                    "id": v["vendor_id"],
                    "dataset_id": "Orig_20_cohort",
                    "image_ref": f"{v['image_repo']}:{v['pinned_tag']}",
                }
                for v in vendors_lock["vendors"]
            ],
        }
    }
    all_sboms: dict[str, VendorSBOM] = dict(orig_sboms)

    for ds_id, ds_cfg in cross_cfg["container_datasets"].items():
        s_list = []
        for s in ds_cfg["samples"]:
            sid = s["id"]
            sbom_obj = load_syft_json(CROSS_SBOMS_DIR / f"{sid}.syft.json", vendor_id=sid, vendor_group=ds_id)
            all_sboms[sid] = sbom_obj
            s_list.append({"id": sid, "dataset_id": ds_id, "image_ref": s["image_ref"]})
        datasets_meta[ds_id] = {
            "label": ds_cfg["label"],
            "short_label": ds_cfg["short_label"],
            "kind": "container",
            "samples": s_list,
        }

    ds07_cfg = cross_cfg["DS07_source_repo_sbom"]
    ds07_list = []
    for s in ds07_cfg["samples"]:
        sid = s["id"]
        sbom_obj = load_syft_json(CROSS_SBOMS_DIR / f"{sid}.syft.json", vendor_id=sid, vendor_group="DS07_source_repo_sbom")
        all_sboms[sid] = sbom_obj
        ds07_list.append({"id": sid, "dataset_id": "DS07_source_repo_sbom", "image_ref": s["project_name"]})
    datasets_meta["DS07_source_repo_sbom"] = {
        "label": ds07_cfg["label"],
        "short_label": ds07_cfg["short_label"],
        "kind": "lockfile",
        "samples": ds07_list,
    }

    # 2. Per-dataset timed enrichment + scoring + E2 + E3
    pools = _load_real_e3_pools(config)
    proc = psutil.Process()
    dataset_summaries: list[dict[str, Any]] = []
    all_rows: list[dict[str, Any]] = []
    all_profiles: dict[str, VendorCVEProfile] = {}

    for ds_id, ds_info in datasets_meta.items():
        samples = ds_info["samples"]
        ds_sboms = {m["id"]: all_sboms[m["id"]] for m in samples}

        tracemalloc.start()
        t0 = time.perf_counter()
        profs = enrich_vendors_from_sqlite(ds_sboms, config, sqlite_path=DEFAULT_SQLITE_PATH)
        base_rows = _score_vendor_subset(profs, samples, config)
        wall_s = time.perf_counter() - t0
        _, peak_b = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        rss_mb = proc.memory_info().rss / (1024 * 1024)

        all_profiles.update(profs)
        all_rows.extend(base_rows)

        e2_stats = _eval_dataset_stability(ds_id, profs, samples, base_rows, config, seeds, repeats=30)
        e3_stats = _eval_dataset_stress_e3(ds_id, ds_sboms, profs, samples, base_rows, config, pools, seeds)
        size_bias = _compute_size_bias(base_rows)

        vuln_rows = [r for r in base_rows if r["scored_cve_count"] > 0]
        if vuln_rows:
            s_exp = sum(r["models"]["H_VRS_Full"]["penalty_exploit"] for r in vuln_rows)
            s_pat = sum(r["models"]["H_VRS_Full"]["penalty_patch"] for r in vuln_rows)
            s_den = sum(r["models"]["H_VRS_Full"]["penalty_density"] for r in vuln_rows)
            s_tot = max(s_exp + s_pat + s_den, 1e-9)
            share_exp = round(100.0 * s_exp / s_tot, 2)
            share_pat = round(100.0 * s_pat / s_tot, 2)
            share_den = round(100.0 * s_den / s_tot, 2)
        else:
            share_exp = share_pat = share_den = 0.0

        hv_scores = [r["models"]["H_VRS_Full"]["score"] for r in base_rows]
        b0_scores = [r["models"]["B0_CVSS_Sum"]["score"] for r in base_rows]
        b1_scores = [r["models"]["B1_CVSS_Mean"]["score"] for r in base_rows]
        ages = [r["patch_age_summary"]["mean_patch_age_days"] for r in vuln_rows]

        ds_entry = {
            "dataset_id": ds_id,
            "label": ds_info["label"],
            "short_label": ds_info["short_label"],
            "kind": ds_info["kind"],
            "sample_count": len(base_rows),
            "vulnerable_sample_count": len(vuln_rows),
            "dedup_packages_total": sum(r["dedup_packages"] for r in base_rows),
            "mean_packages": _safe_float(float(np.mean([r["dedup_packages"] for r in base_rows])), 1),
            "mean_cpe_coverage_pct": _safe_float(float(np.mean([r["cpe_coverage_pct"] for r in base_rows])), 2),
            "total_unique_cves": sum(r["total_unique_cves"] for r in base_rows),
            "total_scored_cves": sum(r["scored_cve_count"] for r in base_rows),
            "mean_patch_age_days": _safe_float(float(np.mean(ages)), 1) if ages else 0.0,
            "hvrs_mean": _safe_float(float(np.mean(hv_scores)), 2),
            "hvrs_median": _safe_float(float(np.median(hv_scores)), 2),
            "hvrs_min": _safe_float(float(np.min(hv_scores)), 2),
            "hvrs_max": _safe_float(float(np.max(hv_scores)), 2),
            "b0_mean": _safe_float(float(np.mean(b0_scores)), 2),
            "b1_mean": _safe_float(float(np.mean(b1_scores)), 2),
            "max_explainability_err": max(r["models"]["H_VRS_Full"]["explainability_abs_err"] for r in base_rows),
            "pillar_share_pct": {"exploit": share_exp, "patch_age": share_pat, "density": share_den},
            "stability_e2": e2_stats,
            "stress_e3": e3_stats,
            "size_bias": size_bias,
            "performance": {
                "wall_seconds": round(wall_s, 4),
                "tracemalloc_peak_mb": round(peak_b / (1024 * 1024), 2),
                "process_rss_mb": round(rss_mb, 2),
            },
        }
        dataset_summaries.append(ds_entry)
        print(
            f"[{ds_id}] n={len(base_rows)} pkgs={ds_entry['dedup_packages_total']} "
            f"cves={ds_entry['total_scored_cves']} | H-VRS={ds_entry['hvrs_mean']:.2f} "
            f"B0={ds_entry['b0_mean']:.2f} | DR_a={e3_stats['discrimination_ratios']['H_VRS_Full']['DR_a']:.2f}x "
            f"DR_b={e3_stats['discrimination_ratios']['H_VRS_Full']['DR_b']:.2f}x | wall={wall_s:.2f}s",
            flush=True,
        )

    # 3. Global pooled size-bias across all 52 container images & all 57 samples
    container_rows = [r for r in all_rows if r["dataset_id"] != "DS07_source_repo_sbom"]
    global_size_bias_containers = _compute_size_bias(container_rows)
    global_size_bias_all57 = _compute_size_bias(all_rows)

    # 4. DS08 CISA KEV, DS09 OSV.dev PURL, DS10 Temporal Snapshots
    ds08_kev = _evaluate_ds08_kev(all_rows, all_profiles)
    orig_rows_only = [r for r in all_rows if r["dataset_id"] == "Orig_20_cohort"]
    ds09_osv = _evaluate_ds09_osv(orig_sboms, orig_rows_only, vendors_lock, config)
    ds10_temp = _evaluate_ds10_temporal(cross_cfg, orig_sboms, vendors_lock, config)

    # Global combined scalability run over all 57 samples together
    tracemalloc.start()
    t_all0 = time.perf_counter()
    all_profs_combined = enrich_vendors_from_sqlite(all_sboms, config, sqlite_path=DEFAULT_SQLITE_PATH)
    _ = _score_vendor_subset(
        all_profs_combined,
        [s for ds in datasets_meta.values() for s in ds["samples"]],
        config,
    )
    all57_wall = round(time.perf_counter() - t_all0, 4)
    _, all57_peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    all57_rss = round(proc.memory_info().rss / (1024 * 1024), 2)

    summary_payload = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS-CrossDataset",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "scoring_config_sha256": cfg_sha,
        "t_assessment_utc": config["t_assessment_utc"],
        "total_eval_runtime_s": round(time.perf_counter() - t_start, 2),
        "datasets": dataset_summaries,
        "global_size_bias_containers_52": global_size_bias_containers,
        "global_size_bias_all_57": global_size_bias_all57,
        "ds08_cisa_kev": ds08_kev,
        "ds09_osv_purl": ds09_osv,
        "ds10_temporal_snapshots": ds10_temp,
        "combined_57_sample_benchmark": {
            "sample_count": len(all_rows),
            "total_dedup_packages": sum(r["dedup_packages"] for r in all_rows),
            "wall_seconds": all57_wall,
            "tracemalloc_peak_mb": round(all57_peak / (1024 * 1024), 2),
            "process_rss_mb": all57_rss,
        },
        "all_sample_rows": [
            {
                "vendor_id": r["vendor_id"],
                "dataset_id": r["dataset_id"],
                "image_ref": r["image_ref"],
                "dedup_packages": r["dedup_packages"],
                "cpe_coverage_pct": r["cpe_coverage_pct"],
                "scored_cve_count": r["scored_cve_count"],
                "mean_patch_age_days": r["patch_age_summary"]["mean_patch_age_days"],
                "H_VRS_Full": r["models"]["H_VRS_Full"]["score"],
                "B0_CVSS_Sum": r["models"]["B0_CVSS_Sum"]["score"],
                "B1_CVSS_Mean": r["models"]["B1_CVSS_Mean"]["score"],
                "penalty_exploit": r["models"]["H_VRS_Full"]["penalty_exploit"],
                "penalty_patch": r["models"]["H_VRS_Full"]["penalty_patch"],
                "penalty_density": r["models"]["H_VRS_Full"]["penalty_density"],
                "explainability_abs_err": r["models"]["H_VRS_Full"]["explainability_abs_err"],
            }
            for r in all_rows
        ],
    }

    OUT_JSON_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_JSON_PATH.write_text(json.dumps(summary_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # Export clean comparison CSV
    OUT_CSV_PATH.parent.mkdir(parents=True, exist_ok=True)
    csv_fields = [
        "dataset_id",
        "label",
        "sample_count",
        "dedup_packages_total",
        "mean_cpe_coverage_pct",
        "total_scored_cves",
        "hvrs_mean",
        "b0_mean",
        "b1_mean",
        "share_pct_exploit",
        "share_pct_patch_age",
        "share_pct_density",
        "spearman_e2a",
        "kendall_e2a",
        "spearman_e2b",
        "spearman_e2c",
        "hvrs_e3a_drop",
        "hvrs_e3b_drop",
        "hvrs_e3c_drop",
        "dr_a_hvrs",
        "dr_b_hvrs",
        "dr_a_b0",
        "dr_b_b0",
        "p_holm_e3a",
        "p_holm_e3b",
        "wall_seconds",
        "process_rss_mb",
    ]
    with OUT_CSV_PATH.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=csv_fields)
        writer.writeheader()
        for ds in dataset_summaries:
            e2 = ds["stability_e2"]
            e3s = ds["stress_e3"]["scenarios"]
            dr = ds["stress_e3"]["discrimination_ratios"]
            writer.writerow(
                {
                    "dataset_id": ds["dataset_id"],
                    "label": ds["label"],
                    "sample_count": ds["sample_count"],
                    "dedup_packages_total": ds["dedup_packages_total"],
                    "mean_cpe_coverage_pct": ds["mean_cpe_coverage_pct"],
                    "total_scored_cves": ds["total_scored_cves"],
                    "hvrs_mean": ds["hvrs_mean"],
                    "b0_mean": ds["b0_mean"],
                    "b1_mean": ds["b1_mean"],
                    "share_pct_exploit": ds["pillar_share_pct"]["exploit"],
                    "share_pct_patch_age": ds["pillar_share_pct"]["patch_age"],
                    "share_pct_density": ds["pillar_share_pct"]["density"],
                    "spearman_e2a": e2["E2a_weight_perturbation__H_VRS_Full"]["spearman_rho_mean"],
                    "kendall_e2a": e2["E2a_weight_perturbation__H_VRS_Full"]["kendall_tau_mean"],
                    "spearman_e2b": e2["E2b_cve_bootstrap_subsample__H_VRS_Full"]["spearman_rho_mean"],
                    "spearman_e2c": e2["E2c_epss_daily_jitter__H_VRS_Full"]["spearman_rho_mean"],
                    "hvrs_e3a_drop": e3s["E3a_FP_HighCVSS_LowEPSS"]["hvrs_drop_mean"],
                    "hvrs_e3b_drop": e3s["E3b_FP_FreshCVE_LowAge"]["hvrs_drop_mean"],
                    "hvrs_e3c_drop": e3s["E3c_TP_HighRisk_Control"]["hvrs_drop_mean"],
                    "dr_a_hvrs": dr["H_VRS_Full"]["DR_a"],
                    "dr_b_hvrs": dr["H_VRS_Full"]["DR_b"],
                    "dr_a_b0": dr["B0_CVSS_Sum"]["DR_a"],
                    "dr_b_b0": dr["B0_CVSS_Sum"]["DR_b"],
                    "p_holm_e3a": e3s["E3a_FP_HighCVSS_LowEPSS"]["wilcoxon_hvrs_vs_b0_p_holm"],
                    "p_holm_e3b": e3s["E3b_FP_FreshCVE_LowAge"]["wilcoxon_hvrs_vs_b0_p_holm"],
                    "wall_seconds": ds["performance"]["wall_seconds"],
                    "process_rss_mb": ds["performance"]["process_rss_mb"],
                }
            )

    print(
        f"Cross-dataset evaluation complete in {summary_payload['total_eval_runtime_s']}s | "
        f"57 samples ({summary_payload['combined_57_sample_benchmark']['total_dedup_packages']} pkgs) "
        f"combined wall={all57_wall}s, RSS={all57_rss} MB"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
