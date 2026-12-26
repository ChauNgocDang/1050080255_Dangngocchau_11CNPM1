"""End-to-end DT143 H-VRS scoring pipeline orchestrator."""

from __future__ import annotations

import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

from src.config_loader import load_scoring_config, load_vendors_lock
from src.cve_enrichment import DEFAULT_SQLITE_PATH, enrich_vendors_from_sqlite
from src.patch_age import compute_vendor_patch_age
from src.sbom_loader import DEFAULT_PARQUET_PATH, load_vendor_sboms_from_parquet
from src.scoring import rank_vendors, score_vendor_all_models

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SMOKE_OUTPUT = PROJECT_ROOT / "artifacts" / "phase3_pipeline_smoke.json"


def run_pipeline(
    config_path: Path | None = None,
    vendors_lock_path: Path | None = None,
    sqlite_path: Path | None = None,
    parquet_path: Path | None = None,
    custom_weights: dict[str, float] | None = None,
) -> dict[str, Any]:
    """Execute the full H-VRS pipeline and measure runtime and peak memory."""
    tracemalloc.start()
    t0 = time.perf_counter()
    proc = psutil.Process()
    rss_start_mb = proc.memory_info().rss / (1024 * 1024)

    config, cfg_sha = load_scoring_config(config_path=config_path)
    vendors_lock = load_vendors_lock(vendors_path=vendors_lock_path)
    sboms = load_vendor_sboms_from_parquet(vendors_lock, parquet_path=parquet_path or DEFAULT_PARQUET_PATH)
    profiles = enrich_vendors_from_sqlite(sboms, config=config, sqlite_path=sqlite_path or DEFAULT_SQLITE_PATH)

    tau_days = float(config["hvrs_parameters"]["patch_age_tau_days"])
    t_assessment = config["t_assessment_utc"]

    vendor_results: list[dict[str, Any]] = []
    for v in vendors_lock["vendors"]:
        vid = v["vendor_id"]
        prof = profiles[vid]
        age_by_cve, age_summary = compute_vendor_patch_age(prof, t_assessment, tau_days)
        models = score_vendor_all_models(prof, age_by_cve, config, custom_weights=custom_weights)

        vendor_results.append(
            {
                "vendor_id": vid,
                "group": prof.vendor_group,
                "image_ref": f"{v['image_repo']}:{v['pinned_tag']}",
                "repo_digest": v["repo_digest"],
                "raw_packages": prof.raw_packages,
                "dedup_packages": prof.dedup_packages,
                "cpe_coverage_pct": prof.cpe_coverage_pct,
                "packages_without_cpe": prof.packages_without_cpe,
                "total_unique_cves": prof.total_unique_cves,
                "scored_cve_count": len(prof.scored_cves),
                "unscored_cve_count": prof.unscored_cve_count,
                "unscored_cve_ratio": prof.unscored_cve_ratio,
                "epss_missing_count": prof.epss_missing_count,
                "future_leakage_filtered_count": prof.future_leakage_filtered_count,
                "affected_scored_package_count": prof.affected_scored_package_count,
                "patch_age_summary": age_summary,
                "warnings": prof.warnings,
                "models": models,
            }
        )

    model_names = [
        "B0_CVSS_Sum",
        "B1_CVSS_Mean",
        "H_VRS_Full",
        "A1_No_EPSS",
        "A2_No_PatchAge",
        "A3_No_Density",
    ]
    ranks_by_model = {m: rank_vendors(vendor_results, m) for m in model_names}
    for row in vendor_results:
        vid = row["vendor_id"]
        row["ranks"] = {m: ranks_by_model[m][vid] for m in model_names}
        row["rank_shift_hvrs_vs_b0"] = row["ranks"]["B0_CVSS_Sum"] - row["ranks"]["H_VRS_Full"]

    elapsed_s = round(time.perf_counter() - t0, 4)
    _, peak_traced_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    rss_end_mb = proc.memory_info().rss / (1024 * 1024)

    max_explain_err = max(r["models"]["H_VRS_Full"]["explainability_abs_err"] for r in vendor_results)

    return {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "t_assessment_utc": t_assessment,
        "scoring_config_sha256": cfg_sha,
        "vendor_count": len(vendor_results),
        "performance": {
            "runtime_seconds": elapsed_s,
            "tracemalloc_peak_mb": round(peak_traced_bytes / (1024 * 1024), 2),
            "process_rss_start_mb": round(rss_start_mb, 2),
            "process_rss_end_mb": round(rss_end_mb, 2),
            "max_explainability_abs_err": max_explain_err,
        },
        "vendors": vendor_results,
    }
