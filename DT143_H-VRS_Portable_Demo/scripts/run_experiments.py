"""Execute controlled Phase 4 experiment matrix (E1-E4) and bit-for-bit determinism check."""

from __future__ import annotations

import hashlib
import json
import random
import sqlite3
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
import numpy as np
import pandas as pd
import psutil
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.config_loader import load_scoring_config, load_vendors_lock, sha256_file
from src.cve_enrichment import EnrichedCVE, VendorCVEProfile, enrich_vendors_from_sqlite, parse_iso_utc
from src.patch_age import compute_vendor_patch_age
from src.sbom_loader import load_vendor_sboms_from_parquet
from src.scoring import rank_vendors, score_vendor_all_models

MATRIX_PATH = PROJECT_ROOT / "configs" / "experiment_matrix.yaml"
MATRIX_SCHEMA_PATH = PROJECT_ROOT / "configs" / "schemas" / "experiment_matrix_schema.json"
SQLITE_PATH = PROJECT_ROOT / "data" / "processed" / "vuln_store.sqlite"
RAW_DIR = PROJECT_ROOT / "results" / "raw"


def _load_matrix() -> tuple[dict[str, Any], str]:
    matrix = yaml.safe_load(MATRIX_PATH.read_text(encoding="utf-8"))
    schema = json.loads(MATRIX_SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.validate(instance=matrix, schema=schema)
    return matrix, sha256_file(MATRIX_PATH)


def _score_profiles(
    profiles: dict[str, VendorCVEProfile],
    vendor_order: list[dict[str, Any]],
    config: dict[str, Any],
    custom_weights: dict[str, float] | None = None,
) -> list[dict[str, Any]]:
    tau_days = float(config["hvrs_parameters"]["patch_age_tau_days"])
    t_assessment = config["t_assessment_utc"]
    rows: list[dict[str, Any]] = []
    for v in vendor_order:
        vid = v["vendor_id"]
        prof = profiles[vid]
        age_map, age_summary = compute_vendor_patch_age(prof, t_assessment, tau_days)
        models = score_vendor_all_models(prof, age_map, config, custom_weights=custom_weights)
        rows.append(
            {
                "vendor_id": vid,
                "group": prof.vendor_group,
                "image_ref": f"{v['image_repo']}:{v['pinned_tag']}",
                "dedup_packages": prof.dedup_packages,
                "cpe_coverage_pct": prof.cpe_coverage_pct,
                "total_unique_cves": prof.total_unique_cves,
                "scored_cve_count": len(prof.scored_cves),
                "unscored_cve_count": prof.unscored_cve_count,
                "unscored_cve_ratio": prof.unscored_cve_ratio,
                "affected_scored_package_count": prof.affected_scored_package_count,
                "patch_age_summary": age_summary,
                "models": models,
            }
        )
    return rows


def run_e1_core_ablation(
    profiles: dict[str, VendorCVEProfile],
    vendors_lock: dict[str, Any],
    config: dict[str, Any],
    model_names: list[str],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    rows = _score_profiles(profiles, vendors_lock["vendors"], config)
    ranks_map = {m: rank_vendors(rows, m) for m in model_names}
    for r in rows:
        vid = r["vendor_id"]
        r["ranks"] = {m: ranks_map[m][vid] for m in model_names}

    payload = {
        "schema_version": "1.0.0",
        "experiment": "E1_core_ablation",
        "t_assessment_utc": config["t_assessment_utc"],
        "models": model_names,
        "vendor_count": len(rows),
        "vendors": rows,
    }
    return payload, rows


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


def run_e2_stability(
    profiles: dict[str, VendorCVEProfile],
    e1_rows: list[dict[str, Any]],
    vendors_lock: dict[str, Any],
    config: dict[str, Any],
    matrix: dict[str, Any],
    seeds_filter: list[int] | None = None,
) -> pd.DataFrame:
    e2_cfg = matrix["experiments"]["E2_stability_perturbation"]
    seeds = seeds_filter if seeds_filter is not None else matrix["random_seeds"]
    repeats = int(e2_cfg["repeats_per_seed"])
    delta = float(e2_cfg["E2a_weight_perturbation"]["weight_delta"])
    drop_prob = float(e2_cfg["E2b_cve_bootstrap_subsample"]["drop_prob"])
    jitter_rel = float(e2_cfg["E2c_epss_daily_jitter"]["jitter_rel_bound"])
    base_w = config["weights"]

    e1_by_vid = {r["vendor_id"]: r for r in e1_rows}
    records: list[dict[str, Any]] = []

    # E2a: Weight perturbation
    for seed in seeds:
        for rep in range(repeats):
            run_seed = seed * 1000 + rep
            random.seed(run_seed)
            np.random.seed(run_seed)
            raw_w1 = max(0.01, float(base_w["w1_exploit"]) + float(np.random.uniform(-delta, delta)))
            raw_w2 = max(0.01, float(base_w["w2_patch_age"]) + float(np.random.uniform(-delta, delta)))
            raw_w3 = max(0.01, float(base_w["w3_density"]) + float(np.random.uniform(-delta, delta)))
            tot = raw_w1 + raw_w2 + raw_w3
            pw = {"w1_exploit": raw_w1 / tot, "w2_patch_age": raw_w2 / tot, "w3_density": raw_w3 / tot}

            rows = _score_profiles(profiles, vendors_lock["vendors"], config, custom_weights=pw)
            ranks = rank_vendors(rows, "H_VRS_Full")
            w_json = json.dumps({k: round(v, 6) for k, v in pw.items()})
            for r in rows:
                vid = r["vendor_id"]
                b_score = float(e1_by_vid[vid]["models"]["H_VRS_Full"]["score"])
                b_rank = int(e1_by_vid[vid]["ranks"]["H_VRS_Full"])
                p_score = float(r["models"]["H_VRS_Full"]["score"])
                p_rank = int(ranks[vid])
                records.append(
                    {
                        "experiment_id": "E2a_weight_perturbation",
                        "seed": int(seed),
                        "repeat_idx": int(rep),
                        "model_name": "H_VRS_Full",
                        "vendor_id": vid,
                        "perturbed_score": p_score,
                        "baseline_score": b_score,
                        "score_diff": round(p_score - b_score, 6),
                        "perturbed_rank": p_rank,
                        "baseline_rank": b_rank,
                        "rank_diff": p_rank - b_rank,
                        "params_json": w_json,
                    }
                )

    # E2b: CVE Bernoulli subsampling (10% drop) across B0, B1, H_VRS_Full
    e2b_models = e2_cfg["E2b_cve_bootstrap_subsample"]["models"]
    for seed in seeds:
        for rep in range(repeats):
            run_seed = seed * 1000 + 200 + rep
            random.seed(run_seed)
            np.random.seed(run_seed)

            sub_profiles: dict[str, VendorCVEProfile] = {}
            for v in vendors_lock["vendors"]:
                vid = v["vendor_id"]
                orig = profiles[vid]
                kept: list[EnrichedCVE] = []
                kept_pkgs: set[str] = set()
                for cve in orig.scored_cves:
                    if float(np.random.random()) >= drop_prob:
                        kept.append(cve)
                        kept_pkgs.update(cve.affected_packages)
                sub_profiles[vid] = _clone_profile_with_cves(orig, kept, len(kept_pkgs))

            rows = _score_profiles(sub_profiles, vendors_lock["vendors"], config)
            for mname in e2b_models:
                ranks = rank_vendors(rows, mname)
                for r in rows:
                    vid = r["vendor_id"]
                    b_score = float(e1_by_vid[vid]["models"][mname]["score"])
                    b_rank = int(e1_by_vid[vid]["ranks"][mname])
                    p_score = float(r["models"][mname]["score"])
                    p_rank = int(ranks[vid])
                    records.append(
                        {
                            "experiment_id": "E2b_cve_bootstrap_subsample",
                            "seed": int(seed),
                            "repeat_idx": int(rep),
                            "model_name": mname,
                            "vendor_id": vid,
                            "perturbed_score": p_score,
                            "baseline_score": b_score,
                            "score_diff": round(p_score - b_score, 6),
                            "perturbed_rank": p_rank,
                            "baseline_rank": b_rank,
                            "rank_diff": p_rank - b_rank,
                            "params_json": json.dumps({"drop_prob": drop_prob}),
                        }
                    )

    # E2c: EPSS relative daily jitter (+/- 10%)
    for seed in seeds:
        for rep in range(repeats):
            run_seed = seed * 1000 + 400 + rep
            random.seed(run_seed)
            np.random.seed(run_seed)

            jit_profiles: dict[str, VendorCVEProfile] = {}
            for v in vendors_lock["vendors"]:
                vid = v["vendor_id"]
                orig = profiles[vid]
                jit_cves: list[EnrichedCVE] = []
                for cve in orig.scored_cves:
                    factor = float(np.random.uniform(1.0 - jitter_rel, 1.0 + jitter_rel))
                    new_epss = max(0.0, min(1.0, float(cve.epss_eff or 0.0) * factor))
                    jit_cves.append(
                        EnrichedCVE(
                            cve_id=cve.cve_id,
                            published=cve.published,
                            effective_cvss=cve.effective_cvss,
                            cvss_source=cve.cvss_source,
                            cvss_missing=cve.cvss_missing,
                            epss_raw=cve.epss_raw,
                            epss_eff=new_epss,
                            epss_missing=cve.epss_missing,
                            affected_packages=cve.affected_packages,
                            affected_package_count=cve.affected_package_count,
                            matched_cpes=cve.matched_cpes,
                        )
                    )
                jit_profiles[vid] = _clone_profile_with_cves(orig, jit_cves, orig.affected_scored_package_count)

            rows = _score_profiles(jit_profiles, vendors_lock["vendors"], config)
            ranks = rank_vendors(rows, "H_VRS_Full")
            for r in rows:
                vid = r["vendor_id"]
                b_score = float(e1_by_vid[vid]["models"]["H_VRS_Full"]["score"])
                b_rank = int(e1_by_vid[vid]["ranks"]["H_VRS_Full"])
                p_score = float(r["models"]["H_VRS_Full"]["score"])
                p_rank = int(ranks[vid])
                records.append(
                    {
                        "experiment_id": "E2c_epss_daily_jitter",
                        "seed": int(seed),
                        "repeat_idx": int(rep),
                        "model_name": "H_VRS_Full",
                        "vendor_id": vid,
                        "perturbed_score": p_score,
                        "baseline_score": b_score,
                        "score_diff": round(p_score - b_score, 6),
                        "perturbed_rank": p_rank,
                        "baseline_rank": b_rank,
                        "rank_diff": p_rank - b_rank,
                        "params_json": json.dumps({"jitter_rel_bound": jitter_rel}),
                    }
                )

    return pd.DataFrame(records)


def _load_real_e3_pools(config: dict[str, Any]) -> dict[str, list[EnrichedCVE]]:
    t_ref = parse_iso_utc(config["t_assessment_utc"])
    assert t_ref is not None
    conn = sqlite3.connect(SQLITE_PATH)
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


def run_e3_stress_tests(
    profiles: dict[str, VendorCVEProfile],
    sboms: dict[str, Any],
    e1_rows: list[dict[str, Any]],
    vendors_lock: dict[str, Any],
    config: dict[str, Any],
    matrix: dict[str, Any],
    pools: dict[str, list[EnrichedCVE]],
    seeds_filter: list[int] | None = None,
) -> pd.DataFrame:
    e3_cfg = matrix["experiments"]["E3_stress_tests"]
    seeds = seeds_filter if seeds_filter is not None else matrix["random_seeds"]
    k_levels = [int(k) for k in e3_cfg["injection_levels_k"]]
    scenarios = list(e3_cfg["scenarios"].keys())
    e1_by_vid = {r["vendor_id"]: r for r in e1_rows}
    tau_days = float(config["hvrs_parameters"]["patch_age_tau_days"])
    t_assessment = config["t_assessment_utc"]

    records: list[dict[str, Any]] = []
    for s_idx, scen in enumerate(scenarios):
        pool = pools[scen]
        for seed in seeds:
            for k in k_levels:
                run_seed = seed * 10000 + s_idx * 100 + k
                random.seed(run_seed)
                np.random.seed(run_seed)

                for v_idx, v in enumerate(vendors_lock["vendors"]):
                    vid = v["vendor_id"]
                    orig_prof = profiles[vid]
                    existing_ids = {c.cve_id for c in orig_prof.scored_cves} | {c.cve_id for c in orig_prof.unscored_cves}
                    eligible = [c for c in pool if c.cve_id not in existing_ids]
                    sampled = random.sample(eligible, k)

                    pkg_list = sboms[vid].packages
                    injected_cves: list[EnrichedCVE] = []
                    new_affected_pkgs = set()
                    for c in orig_prof.scored_cves:
                        new_affected_pkgs.update(c.affected_packages)

                    for j, sc in enumerate(sampled):
                        target_pkg = pkg_list[j % len(pkg_list)]
                        pkg_label = f"{target_pkg.package_name}@{target_pkg.package_version}"
                        new_affected_pkgs.add(pkg_label)
                        injected_cves.append(
                            EnrichedCVE(
                                cve_id=sc.cve_id,
                                published=sc.published,
                                effective_cvss=sc.effective_cvss,
                                cvss_source=sc.cvss_source,
                                cvss_missing=False,
                                epss_raw=sc.epss_raw,
                                epss_eff=sc.epss_eff,
                                epss_missing=False,
                                affected_packages=(pkg_label,),
                                affected_package_count=1,
                                matched_cpes=target_pkg.cpes[:1],
                            )
                        )

                    mod_prof = _clone_profile_with_cves(
                        orig_prof,
                        orig_prof.scored_cves + injected_cves,
                        len(new_affected_pkgs),
                    )
                    age_map, _ = compute_vendor_patch_age(mod_prof, t_assessment, tau_days)
                    mod_models = score_vendor_all_models(mod_prof, age_map, config)

                    # Ceteris paribus ranking against the other 19 unperturbed vendors
                    counterfactual_rows = [
                        r for r in e1_rows if r["vendor_id"] != vid
                    ] + [{"vendor_id": vid, "models": mod_models}]

                    b0_ranks = rank_vendors(counterfactual_rows, "B0_CVSS_Sum")
                    b1_ranks = rank_vendors(counterfactual_rows, "B1_CVSS_Mean")
                    hv_ranks = rank_vendors(counterfactual_rows, "H_VRS_Full")

                    b0_before = float(e1_by_vid[vid]["models"]["B0_CVSS_Sum"]["score"])
                    b1_before = float(e1_by_vid[vid]["models"]["B1_CVSS_Mean"]["score"])
                    hv_before = float(e1_by_vid[vid]["models"]["H_VRS_Full"]["score"])

                    b0_after = float(mod_models["B0_CVSS_Sum"]["score"])
                    b1_after = float(mod_models["B1_CVSS_Mean"]["score"])
                    hv_after = float(mod_models["H_VRS_Full"]["score"])

                    b0_rb = int(e1_by_vid[vid]["ranks"]["B0_CVSS_Sum"])
                    b1_rb = int(e1_by_vid[vid]["ranks"]["B1_CVSS_Mean"])
                    hv_rb = int(e1_by_vid[vid]["ranks"]["H_VRS_Full"])

                    records.append(
                        {
                            "scenario": scen,
                            "seed": int(seed),
                            "k": int(k),
                            "vendor_id": vid,
                            "vendor_group": orig_prof.vendor_group,
                            "dedup_packages": orig_prof.dedup_packages,
                            "injected_cve_ids_json": json.dumps([c.cve_id for c in injected_cves]),
                            "injected_mean_cvss": round(float(np.mean([c.effective_cvss for c in injected_cves])), 4),
                            "injected_mean_epss": round(float(np.mean([c.epss_eff for c in injected_cves])), 6),
                            "b0_before": b0_before,
                            "b0_after": b0_after,
                            "b0_score_drop": round(b0_before - b0_after, 6),
                            "b0_rank_before": b0_rb,
                            "b0_rank_after": int(b0_ranks[vid]),
                            "b0_rank_drop": int(b0_ranks[vid]) - b0_rb,
                            "b1_before": b1_before,
                            "b1_after": b1_after,
                            "b1_score_drop": round(b1_before - b1_after, 6),
                            "b1_rank_before": b1_rb,
                            "b1_rank_after": int(b1_ranks[vid]),
                            "b1_rank_drop": int(b1_ranks[vid]) - b1_rb,
                            "hvrs_before": hv_before,
                            "hvrs_after": hv_after,
                            "hvrs_score_drop": round(hv_before - hv_after, 6),
                            "hvrs_rank_before": hv_rb,
                            "hvrs_rank_after": int(hv_ranks[vid]),
                            "hvrs_rank_drop": int(hv_ranks[vid]) - hv_rb,
                        }
                    )
    return pd.DataFrame(records)


def run_e4_scalability(
    vendors_lock: dict[str, Any],
    config: dict[str, Any],
    matrix: dict[str, Any],
) -> dict[str, Any]:
    e4_cfg = matrix["experiments"]["E4_scalability_profiling"]
    batch_sizes = [int(b) for b in e4_cfg["batch_sizes"]]
    seeds = matrix["random_seeds"]
    all_sboms = load_vendor_sboms_from_parquet(vendors_lock)
    tau_days = float(config["hvrs_parameters"]["patch_age_tau_days"])
    t_assessment = config["t_assessment_utc"]
    proc = psutil.Process()

    runs: list[dict[str, Any]] = []
    for bsz in batch_sizes:
        subset_vendors = vendors_lock["vendors"][:bsz]
        subset_sboms = {v["vendor_id"]: all_sboms[v["vendor_id"]] for v in subset_vendors}
        pkg_count = sum(s.dedup_packages for s in subset_sboms.values())
        for rep_idx, seed in enumerate(seeds):
            random.seed(seed)
            np.random.seed(seed)
            tracemalloc.start()
            wall0 = time.perf_counter()
            cpu0 = time.process_time()

            profiles = enrich_vendors_from_sqlite(subset_sboms, config, sqlite_path=SQLITE_PATH)
            rows = _score_profiles(profiles, subset_vendors, config)
            _ = rank_vendors(rows, "H_VRS_Full")

            cpu_s = round(time.process_time() - cpu0, 4)
            wall_s = round(time.perf_counter() - wall0, 4)
            _, peak_bytes = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            rss_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

            runs.append(
                {
                    "batch_size": bsz,
                    "repeat_idx": rep_idx,
                    "seed": int(seed),
                    "total_packages_processed": pkg_count,
                    "total_unique_cves_matched": sum(r["total_unique_cves"] for r in rows),
                    "wall_clock_seconds": wall_s,
                    "cpu_time_seconds": cpu_s,
                    "tracemalloc_peak_mb": round(peak_bytes / (1024 * 1024), 2),
                    "process_rss_mb": rss_mb,
                }
            )

    summary_by_batch = []
    df_runs = pd.DataFrame(runs)
    for bsz, grp in df_runs.groupby("batch_size"):
        summary_by_batch.append(
            {
                "batch_size": int(bsz),
                "repeats": int(len(grp)),
                "packages_processed": int(grp["total_packages_processed"].iloc[0]),
                "wall_mean_s": round(float(grp["wall_clock_seconds"].mean()), 4),
                "wall_std_s": round(float(grp["wall_clock_seconds"].std(ddof=1)), 4),
                "cpu_mean_s": round(float(grp["cpu_time_seconds"].mean()), 4),
                "tracemalloc_peak_max_mb": round(float(grp["tracemalloc_peak_mb"].max()), 2),
                "rss_max_mb": round(float(grp["process_rss_mb"].max()), 2),
            }
        )

    return {
        "schema_version": "1.0.0",
        "experiment": "E4_scalability_profiling",
        "batch_sizes": batch_sizes,
        "repeats_per_batch": len(seeds),
        "total_runs": len(runs),
        "summary_by_batch": summary_by_batch,
        "runs": runs,
    }


def verify_determinism_seed42(
    profiles: dict[str, VendorCVEProfile],
    sboms: dict[str, Any],
    vendors_lock: dict[str, Any],
    config: dict[str, Any],
    matrix: dict[str, Any],
    pools: dict[str, list[EnrichedCVE]],
    e1_saved: dict[str, Any],
    df_e2_saved: pd.DataFrame,
    df_e3_saved: pd.DataFrame,
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        e1_check, e1_rows_chk = run_e1_core_ablation(profiles, vendors_lock, config, matrix["experiments"]["E1_core_ablation"]["models"])
        df_e2_chk = run_e2_stability(profiles, e1_rows_chk, vendors_lock, config, matrix, seeds_filter=[42])
        df_e3_chk = run_e3_stress_tests(profiles, sboms, e1_rows_chk, vendors_lock, config, matrix, pools, seeds_filter=[42])

        # Write to temp dir and reload to test full serialization determinism
        (tmp / "e1.json").write_text(json.dumps(e1_check), encoding="utf-8")
        df_e2_chk.to_parquet(tmp / "e2.parquet", index=False)
        df_e3_chk.to_parquet(tmp / "e3.parquet", index=False)

        e1_re = json.loads((tmp / "e1.json").read_text(encoding="utf-8"))
        df_e2_re = pd.read_parquet(tmp / "e2.parquet")
        df_e3_re = pd.read_parquet(tmp / "e3.parquet")

    # Compare E1 scores & ranks
    max_diff_e1 = 0.0
    for r_sav, r_chk in zip(e1_saved["vendors"], e1_re["vendors"]):
        for m in matrix["experiments"]["E1_core_ablation"]["models"]:
            max_diff_e1 = max(max_diff_e1, abs(float(r_sav["models"][m]["score"]) - float(r_chk["models"][m]["score"])))
            assert r_sav["ranks"][m] == r_chk["ranks"][m]

    # Compare E2 seed=42
    e2_s42 = df_e2_saved[df_e2_saved["seed"] == 42].reset_index(drop=True)
    assert len(e2_s42) == len(df_e2_re)
    max_diff_e2 = float((e2_s42["perturbed_score"] - df_e2_re["perturbed_score"]).abs().max())
    rank_diff_e2 = int((e2_s42["perturbed_rank"] - df_e2_re["perturbed_rank"]).abs().max())

    # Compare E3 seed=42
    e3_s42 = df_e3_saved[df_e3_saved["seed"] == 42].reset_index(drop=True)
    assert len(e3_s42) == len(df_e3_re)
    max_diff_e3 = max(
        float((e3_s42["hvrs_after"] - df_e3_re["hvrs_after"]).abs().max()),
        float((e3_s42["b0_after"] - df_e3_re["b0_after"]).abs().max()),
        float((e3_s42["b1_after"] - df_e3_re["b1_after"]).abs().max()),
    )
    assert (e3_s42["injected_cve_ids_json"] == df_e3_re["injected_cve_ids_json"]).all()
    rank_diff_e3 = int((e3_s42["hvrs_rank_after"] - df_e3_re["hvrs_rank_after"]).abs().max())

    overall_max_diff = max(max_diff_e1, max_diff_e2, max_diff_e3)
    return {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "seed_tested": 42,
        "status": "PASS" if (overall_max_diff == 0.0 and rank_diff_e2 == 0 and rank_diff_e3 == 0) else "FAIL",
        "max_abs_diff": overall_max_diff,
        "e1_max_abs_diff": max_diff_e1,
        "e2_seed42_rows_checked": int(len(df_e2_re)),
        "e2_max_abs_diff": max_diff_e2,
        "e2_max_rank_diff": rank_diff_e2,
        "e3_seed42_rows_checked": int(len(df_e3_re)),
        "e3_max_abs_diff": max_diff_e3,
        "e3_max_rank_diff": rank_diff_e3,
    }


def main() -> int:
    RAW_DIR.mkdir(parents=True, exist_ok=True)
    t_start = time.perf_counter()
    proc = psutil.Process()

    matrix, matrix_sha = _load_matrix()
    config, cfg_sha = load_scoring_config()
    if cfg_sha != matrix["scoring_config_sha256"]:
        raise RuntimeError(
            f"scoring_config.json SHA-256 mismatch! expected={matrix['scoring_config_sha256']}, actual={cfg_sha}"
        )

    vendors_lock = load_vendors_lock()
    sboms = load_vendor_sboms_from_parquet(vendors_lock)
    profiles = enrich_vendors_from_sqlite(sboms, config, sqlite_path=SQLITE_PATH)

    print("[E1] Running core models & ablation matrix (6 models x 20 vendors)...", flush=True)
    e1_payload, e1_rows = run_e1_core_ablation(
        profiles, vendors_lock, config, matrix["experiments"]["E1_core_ablation"]["models"]
    )
    e1_path = RAW_DIR / "e1_core_models.json"
    e1_path.write_text(json.dumps(e1_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("[E2] Running 450 ranking stability perturbation runs across 5 seeds...", flush=True)
    df_e2 = run_e2_stability(profiles, e1_rows, vendors_lock, config, matrix)
    e2_path = RAW_DIR / "e2_stability_runs.parquet"
    df_e2.to_parquet(e2_path, index=False, engine="pyarrow")

    print("[E3] Loading real SQLite CVE pools & running 900 controlled stress injections...", flush=True)
    pools = _load_real_e3_pools(config)
    df_e3 = run_e3_stress_tests(profiles, sboms, e1_rows, vendors_lock, config, matrix, pools)
    e3_path = RAW_DIR / "e3_stress_tests.parquet"
    df_e3.to_parquet(e3_path, index=False, engine="pyarrow")

    print("[E4] Running scalability & resource profiling (batch_size 5, 10, 15, 20 x 5 repeats)...", flush=True)
    e4_payload = run_e4_scalability(vendors_lock, config, matrix)
    e4_path = RAW_DIR / "e4_resource_profile.json"
    e4_path.write_text(json.dumps(e4_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print("[Determinism] Independently verifying bit-for-bit reproducibility at seed=42...", flush=True)
    det_payload = verify_determinism_seed42(
        profiles, sboms, vendors_lock, config, matrix, pools, e1_payload, df_e2, df_e3
    )
    det_path = RAW_DIR / "determinism_check.json"
    det_path.write_text(json.dumps(det_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    total_elapsed = round(time.perf_counter() - t_start, 3)
    rss_end_mb = round(proc.memory_info().rss / (1024 * 1024), 2)

    output_files = [e1_path, e2_path, e3_path, e4_path, det_path]
    manifest = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "t_assessment_utc": config["t_assessment_utc"],
        "scoring_config_ref": "configs/scoring_config.json",
        "scoring_config_sha256": cfg_sha,
        "experiment_matrix_ref": "configs/experiment_matrix.yaml",
        "experiment_matrix_sha256": matrix_sha,
        "env_snapshot_ref": "artifacts/env_snapshot.json",
        "random_seeds": matrix["random_seeds"],
        "run_counts": {
            "e1_vendor_model_evaluations": len(e1_rows) * len(matrix["experiments"]["E1_core_ablation"]["models"]),
            "e2_perturbation_runs": 450,
            "e2_vendor_rows": int(len(df_e2)),
            "e3_stress_injections": int(len(df_e3)),
            "e4_scalability_runs": int(e4_payload["total_runs"]),
        },
        "e3_real_cve_pool_sizes": {k: len(v) for k, v in pools.items()},
        "determinism_status": det_payload["status"],
        "determinism_max_abs_diff": det_payload["max_abs_diff"],
        "total_runtime_seconds": total_elapsed,
        "process_rss_end_mb": rss_end_mb,
        "raw_outputs": [
            {
                "file_path": p.relative_to(PROJECT_ROOT).as_posix(),
                "size_bytes": p.stat().st_size,
                "sha256": sha256_file(p),
            }
            for p in output_files
        ],
    }
    manifest_path = RAW_DIR / "experiment_run_manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Phase 4 experiments completed in {total_elapsed}s | Determinism={det_payload['status']} "
        f"(max_abs_diff={det_payload['max_abs_diff']}) | RSS={rss_end_mb} MB",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
