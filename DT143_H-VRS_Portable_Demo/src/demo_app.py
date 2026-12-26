"""FastAPI interactive dashboard and read-only What-If API for DT143 (H-VRS)."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import BaseModel, Field, model_validator

from src.config_loader import load_scoring_config

PROJECT_ROOT = Path(__file__).resolve().parent.parent
E1_PATH = PROJECT_ROOT / "results" / "raw" / "e1_core_models.json"
SUMMARY_PATH = PROJECT_ROOT / "results" / "metrics" / "phase5_evaluation_summary.json"
CROSS_SUMMARY_PATH = PROJECT_ROOT / "results" / "cross_dataset" / "cross_dataset_summary.json"
CHARTS_DIR = PROJECT_ROOT / "evidence" / "charts"
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"

ALLOWED_CHART_FILES = {
    "P7_C01_cross_dataset_dr_and_stability.png",
    "P7_C02_size_bias_and_score_distribution.png",
    "P7_C03_pillar_attribution_and_legacy_shift.png",
    "P7_C04_ground_truth_kev_and_osv_validation.png",
    "P7_C05_temporal_drift_and_scalability.png",
    "P2_C01_cvss_epss_imbalance.png",
    "P2_C02_vendor_pkg_cpe_landscape.png",
    "P2_C03_temporal_leakage_audit.png",
    "P5_C01_ranking_comparison_and_explainability.png",
    "P5_C02_false_penalization_vs_true_risk.png",
    "P5_C03_stability_and_ablation.png",
    "P5_C04_scalability_cost_curve.png",
}

VALID_GROUPS = {"web_proxy", "databases", "infra_observability", "language_runtimes"}
VALID_MODELS = {
    "H_VRS_Full",
    "B0_CVSS_Sum",
    "B1_CVSS_Mean",
    "A1_No_EPSS",
    "A2_No_PatchAge",
    "A3_No_Density",
}


class WhatIfRequest(BaseModel):
    """Validated non-negative weight vector for read-only What-If simulation."""

    w1_exploit: float = Field(..., ge=0.0, le=10.0)
    w2_patch_age: float = Field(..., ge=0.0, le=10.0)
    w3_density: float = Field(..., ge=0.0, le=10.0)

    @model_validator(mode="after")
    def _check_finite_and_positive_sum(self) -> "WhatIfRequest":
        vals = (self.w1_exploit, self.w2_patch_age, self.w3_density)
        if any(math.isnan(v) or math.isinf(v) for v in vals):
            raise ValueError("Weights must be finite numbers.")
        if sum(vals) <= 0.0:
            raise ValueError("Sum of weights must be strictly positive (> 0).")
        return self


def _load_artifacts() -> tuple[dict[str, Any], dict[str, Any], dict[str, Any], str]:
    cfg, cfg_sha = load_scoring_config()
    e1 = json.loads(E1_PATH.read_text(encoding="utf-8"))
    summary = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    return cfg, e1, summary, cfg_sha


def create_app() -> FastAPI:
    app = FastAPI(
        title="DT143 (H-VRS) Vendor Security Scoring Dashboard",
        version="1.0.0",
        description="Read-only evidence explorer and interactive What-If simulator for DT143.",
    )

    @app.get("/", response_class=HTMLResponse)
    def index() -> HTMLResponse:
        return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))

    @app.get("/api/overview")
    def get_overview() -> dict[str, Any]:
        cfg, e1, summary, cfg_sha = _load_artifacts()
        crit = summary["pre_registered_criteria_evaluation"]
        m1 = summary["M1_ranking_stability"]["groups"]
        m2_dr = summary["M2_false_penalization_and_true_risk"]["discrimination_ratios"]
        m5 = summary["M5_scalability_and_cost"]
        return {
            "project": "DT143-HVRS",
            "total_vendors": e1["vendor_count"],
            "t_assessment_utc": e1["t_assessment_utc"],
            "scoring_config_sha256": cfg_sha,
            "default_weights": cfg["weights"],
            "kpis": {
                "dr_a_hvrs": m2_dr["H_VRS_Full"]["DR_a_E3c_over_E3a"],
                "dr_a_b0": m2_dr["B0_CVSS_Sum"]["DR_a_E3c_over_E3a"],
                "dr_b_hvrs": m2_dr["H_VRS_Full"]["DR_b_E3c_over_E3b"],
                "dr_b_b0": m2_dr["B0_CVSS_Sum"]["DR_b_E3c_over_E3b"],
                "spearman_e2a": m1["E2a_weight_perturbation__H_VRS_Full"]["spearman_rho_mean"],
                "spearman_e2b": m1["E2b_cve_bootstrap_subsample__H_VRS_Full"]["spearman_rho_mean"],
                "spearman_e2c": m1["E2c_epss_daily_jitter__H_VRS_Full"]["spearman_rho_mean"],
                "max_explainability_err": summary["M3_explainability_fidelity"]["max_additive_error"],
                "max_runtime_20_s": m5["max_wall_20_vendors_s"],
                "max_rss_mb": m5["max_process_rss_mb"],
            },
            "criteria_passed": {k: bool(v["passed"]) for k, v in crit.items()},
        }

    @app.get("/api/vendors")
    def list_vendors(
        group: str | None = Query(default=None),
        sort_by: str = Query(default="H_VRS_Full"),
    ) -> dict[str, Any]:
        if group is not None and group not in VALID_GROUPS:
            raise HTTPException(status_code=422, detail=f"Invalid group '{group}'. Must be one of {sorted(VALID_GROUPS)}.")
        if sort_by not in VALID_MODELS:
            raise HTTPException(status_code=422, detail=f"Invalid sort_by '{sort_by}'. Must be one of {sorted(VALID_MODELS)}.")

        _, e1, _, _ = _load_artifacts()
        rows = e1["vendors"]
        if group is not None:
            rows = [r for r in rows if r["group"] == group]

        rows_sorted = sorted(rows, key=lambda r: (-float(r["models"][sort_by]["score"]), r["vendor_id"]))
        out = []
        for r in rows_sorted:
            hv = r["models"]["H_VRS_Full"]
            out.append(
                {
                    "vendor_id": r["vendor_id"],
                    "group": r["group"],
                    "image_ref": r["image_ref"],
                    "dedup_packages": r["dedup_packages"],
                    "cpe_coverage_pct": r["cpe_coverage_pct"],
                    "total_unique_cves": r["total_unique_cves"],
                    "unscored_cve_count": r["unscored_cve_count"],
                    "low_cpe_coverage_flag": bool(r["cpe_coverage_pct"] < 80.0),
                    "micro_image_flag": bool(r["dedup_packages"] < 20),
                    "scores": {m: r["models"][m]["score"] for m in VALID_MODELS},
                    "ranks": r["ranks"],
                    "penalties": {
                        "exploit": hv["penalty_exploit"],
                        "patch_age": hv["penalty_patch"],
                        "density": hv["penalty_density"],
                        "total": hv["total_penalty"],
                    },
                }
            )
        return {"count": len(out), "sort_by": sort_by, "group": group, "vendors": out}

    @app.get("/api/vendors/{vendor_id}")
    def get_vendor_detail(vendor_id: str) -> dict[str, Any]:
        _, e1, _, _ = _load_artifacts()
        match = next((r for r in e1["vendors"] if r["vendor_id"] == vendor_id), None)
        if match is None:
            raise HTTPException(status_code=404, detail=f"Vendor '{vendor_id}' not found.")

        hv = match["models"]["H_VRS_Full"]
        return {
            "vendor_id": match["vendor_id"],
            "group": match["group"],
            "image_ref": match["image_ref"],
            "dedup_packages": match["dedup_packages"],
            "cpe_coverage_pct": match["cpe_coverage_pct"],
            "total_unique_cves": match["total_unique_cves"],
            "scored_cve_count": match["scored_cve_count"],
            "unscored_cve_count": match["unscored_cve_count"],
            "unscored_cve_ratio": match["unscored_cve_ratio"],
            "affected_scored_package_count": match["affected_scored_package_count"],
            "low_cpe_coverage_flag": bool(match["cpe_coverage_pct"] < 80.0),
            "micro_image_flag": bool(match["dedup_packages"] < 20),
            "patch_age_summary": match["patch_age_summary"],
            "scores": {m: match["models"][m]["score"] for m in VALID_MODELS},
            "ranks": match["ranks"],
            "hvrs_explainability": {
                "score": hv["score"],
                "total_penalty": hv["total_penalty"],
                "penalty_exploit": hv["penalty_exploit"],
                "penalty_patch": hv["penalty_patch"],
                "penalty_density": hv["penalty_density"],
                "explainability_abs_err": hv["explainability_abs_err"],
                "dimensions": hv["dimensions"],
                "top5_cves": hv["top5_cves"],
            },
        }

    @app.get("/api/evaluation")
    def get_evaluation() -> dict[str, Any]:
        _, _, summary, _ = _load_artifacts()
        return {
            "M1_ranking_stability": summary["M1_ranking_stability"],
            "M2_false_penalization_and_true_risk": summary["M2_false_penalization_and_true_risk"],
            "M4_ablation_study": summary["M4_ablation_study"],
            "M5_scalability_and_cost": summary["M5_scalability_and_cost"],
        }

    @app.post("/api/what-if")
    def post_what_if(req: WhatIfRequest) -> dict[str, Any]:
        _, e1, _, cfg_sha = _load_artifacts()
        total = req.w1_exploit + req.w2_patch_age + req.w3_density
        w1 = req.w1_exploit / total
        w2 = req.w2_patch_age / total
        w3 = req.w3_density / total

        computed = []
        for r in e1["vendors"]:
            dims = r["models"]["H_VRS_Full"]["dimensions"]
            pen_e = 100.0 * w1 * float(dims["D_exploit"])
            pen_p = 100.0 * w2 * float(dims["D_patch"])
            pen_d = 100.0 * w3 * float(dims["D_density"])
            tot_pen = max(0.0, min(100.0, pen_e + pen_p + pen_d))
            sim_score = round(max(0.0, min(100.0, 100.0 - tot_pen)), 6)
            computed.append(
                {
                    "vendor_id": r["vendor_id"],
                    "group": r["group"],
                    "default_score": r["models"]["H_VRS_Full"]["score"],
                    "default_rank": r["ranks"]["H_VRS_Full"],
                    "simulated_score": sim_score,
                    "penalties": {
                        "exploit": round(pen_e, 4),
                        "patch_age": round(pen_p, 4),
                        "density": round(pen_d, 4),
                    },
                }
            )

        computed.sort(key=lambda x: (-x["simulated_score"], x["vendor_id"]))
        for idx, item in enumerate(computed, start=1):
            item["simulated_rank"] = idx
            item["rank_shift_vs_default"] = item["default_rank"] - idx
            item["score_delta"] = round(item["simulated_score"] - item["default_score"], 4)

        return {
            "read_only_simulation": True,
            "locked_config_sha256_unchanged": cfg_sha,
            "normalized_weights": {
                "w1_exploit": round(w1, 6),
                "w2_patch_age": round(w2, 6),
                "w3_density": round(w3, 6),
            },
            "vendors": computed,
        }

    @app.get("/api/cross-dataset")
    def get_cross_dataset() -> dict[str, Any]:
        if not CROSS_SUMMARY_PATH.is_file():
            return {
                "available": False,
                "datasets": [],
                "charts": [],
            }
        data = json.loads(CROSS_SUMMARY_PATH.read_text(encoding="utf-8"))
        return {
            "available": True,
            "generated_at_utc": data.get("generated_at_utc"),
            "scoring_config_sha256": data.get("scoring_config_sha256"),
            "t_assessment_utc": data.get("t_assessment_utc"),
            "datasets": data.get("datasets", []),
            "global_size_bias_containers_52": data.get("global_size_bias_containers_52", {}),
            "global_size_bias_all_57": data.get("global_size_bias_all_57", {}),
            "ds08_cisa_kev": data.get("ds08_cisa_kev", {}),
            "ds09_osv_purl": data.get("ds09_osv_purl", {}),
            "ds10_temporal_snapshots": data.get("ds10_temporal_snapshots", {}),
            "combined_57_sample_benchmark": data.get("combined_57_sample_benchmark", {}),
            "charts": [
                {
                    "filename": "P7_C01_cross_dataset_dr_and_stability.png",
                    "title": "Biểu đồ 1: Tổng quát hóa DR_a, DR_b & Độ ổn định (E2a/E2b)",
                },
                {
                    "filename": "P7_C02_size_bias_and_score_distribution.png",
                    "title": "Biểu đồ 2: Thiên lệch kích thước (52 container) & Phân bố điểm 8 miền",
                },
                {
                    "filename": "P7_C03_pillar_attribution_and_legacy_shift.png",
                    "title": "Biểu đồ 3: Tỷ trọng 3 trụ cột & Đối chứng Hiện đại vs. DS05 Legacy",
                },
                {
                    "filename": "P7_C04_ground_truth_kev_and_osv_validation.png",
                    "title": "Biểu đồ 4: DS08 CISA KEV Ground Truth & DS09 OSV.dev PURL vs. NVD CPE",
                },
                {
                    "filename": "P7_C05_temporal_drift_and_scalability.png",
                    "title": "Biểu đồ 5: DS10 Dịch chuyển thời gian (2024–2026) & Chi phí tới 57 mẫu",
                },
            ],
        }

    @app.get("/api/charts/{filename}")
    def get_chart(filename: str) -> FileResponse:
        if ".." in filename or "/" in filename or "\\" in filename or filename not in ALLOWED_CHART_FILES:
            raise HTTPException(status_code=404, detail="Chart file not found or not allowed.")
        chart_path = (CHARTS_DIR / filename).resolve()
        if chart_path.parent != CHARTS_DIR.resolve() or not chart_path.is_file():
            raise HTTPException(status_code=404, detail="Chart file missing on disk.")
        return FileResponse(path=chart_path, media_type="image/png")

    return app


app = create_app()
