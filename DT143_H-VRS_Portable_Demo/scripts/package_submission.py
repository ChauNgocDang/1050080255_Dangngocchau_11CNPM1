"""Export derived CSV datasets and build clean submission archive for DT143 (H-VRS).

Produces:
  - data/derived/vendor_scores_20.csv
  - data/derived/vendor_top5_cves.csv
  - data/derived/ablation_and_wilcoxon_summary.csv
  - data/derived/DERIVED_DATA_README.md
  - dist/DT143_H-VRS_Submission_Package.zip
  - dist/PACKAGE_MANIFEST.json
"""

from __future__ import annotations

import csv
import hashlib
import json
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_SCORING_SHA256 = (
    "57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7"
)

TOP_LEVEL_ARCHIVE_ITEMS = [
    "README.md",
    "requirements.txt",
    "pyproject.toml",
    ".gitignore",
    "configs",
    "src",
    "scripts",
    "tests",
    "docs",
    "evidence",
    "results",
    "data/manifest.json",
    "data/sboms",
    "data/processed/sbom_packages.parquet",
    "data/derived",
]

EXCLUDE_DIR_PARTS = {"__pycache__", ".pytest_cache", ".venv", ".git", "dist"}
EXCLUDE_FILENAMES = {".env", "vuln_store.sqlite"}
EXCLUDE_SUFFIXES = {".pyc", ".pyo"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def export_derived_datasets() -> dict[str, Any]:
    e1_path = PROJECT_ROOT / "results" / "raw" / "e1_core_models.json"
    eval_path = PROJECT_ROOT / "results" / "metrics" / "phase5_evaluation_summary.json"
    e1 = json.loads(e1_path.read_text(encoding="utf-8"))
    summary = json.loads(eval_path.read_text(encoding="utf-8"))

    derived_dir = PROJECT_ROOT / "data" / "derived"
    derived_dir.mkdir(parents=True, exist_ok=True)

    # 1. vendor_scores_20.csv
    scores_csv = derived_dir / "vendor_scores_20.csv"
    score_fields = [
        "vendor_id",
        "group",
        "image_ref",
        "dedup_packages",
        "cpe_coverage_pct",
        "low_cpe_coverage_flag",
        "total_unique_cves",
        "scored_cve_count",
        "unscored_cve_count",
        "H_VRS_Full_score",
        "H_VRS_Full_rank",
        "B0_CVSS_Sum_score",
        "B0_CVSS_Sum_rank",
        "B1_CVSS_Mean_score",
        "B1_CVSS_Mean_rank",
        "A1_No_EPSS_score",
        "A1_No_EPSS_rank",
        "A2_No_PatchAge_score",
        "A2_No_PatchAge_rank",
        "A3_No_Density_score",
        "A3_No_Density_rank",
        "penalty_exploit",
        "penalty_patch",
        "penalty_density",
        "explainability_abs_err",
    ]
    vendors = sorted(e1["vendors"], key=lambda v: v["ranks"]["H_VRS_Full"])
    with scores_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=score_fields)
        writer.writeheader()
        for v in vendors:
            hvrs = v["models"]["H_VRS_Full"]
            cpe_cov = float(v["cpe_coverage_pct"])
            writer.writerow(
                {
                    "vendor_id": v["vendor_id"],
                    "group": v["group"],
                    "image_ref": v["image_ref"],
                    "dedup_packages": v["dedup_packages"],
                    "cpe_coverage_pct": cpe_cov,
                    "low_cpe_coverage_flag": cpe_cov < 50.0,
                    "total_unique_cves": v["total_unique_cves"],
                    "scored_cve_count": v["scored_cve_count"],
                    "unscored_cve_count": v["unscored_cve_count"],
                    "H_VRS_Full_score": hvrs["score"],
                    "H_VRS_Full_rank": v["ranks"]["H_VRS_Full"],
                    "B0_CVSS_Sum_score": v["models"]["B0_CVSS_Sum"]["score"],
                    "B0_CVSS_Sum_rank": v["ranks"]["B0_CVSS_Sum"],
                    "B1_CVSS_Mean_score": v["models"]["B1_CVSS_Mean"]["score"],
                    "B1_CVSS_Mean_rank": v["ranks"]["B1_CVSS_Mean"],
                    "A1_No_EPSS_score": v["models"]["A1_No_EPSS"]["score"],
                    "A1_No_EPSS_rank": v["ranks"]["A1_No_EPSS"],
                    "A2_No_PatchAge_score": v["models"]["A2_No_PatchAge"]["score"],
                    "A2_No_PatchAge_rank": v["ranks"]["A2_No_PatchAge"],
                    "A3_No_Density_score": v["models"]["A3_No_Density"]["score"],
                    "A3_No_Density_rank": v["ranks"]["A3_No_Density"],
                    "penalty_exploit": hvrs["penalty_exploit"],
                    "penalty_patch": hvrs["penalty_patch"],
                    "penalty_density": hvrs["penalty_density"],
                    "explainability_abs_err": hvrs["explainability_abs_err"],
                }
            )

    # 2. vendor_top5_cves.csv
    top5_csv = derived_dir / "vendor_top5_cves.csv"
    top5_fields = [
        "vendor_id",
        "group",
        "hvrs_rank",
        "hvrs_score",
        "cve_rank_in_vendor",
        "cve_id",
        "cvss",
        "epss",
        "epss_missing",
        "patch_age_days",
        "affected_package_count",
        "affected_packages",
        "exploit_share_pct",
        "patch_share_pct",
        "estimated_penalty_points",
    ]
    top5_rows = 0
    with top5_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=top5_fields)
        writer.writeheader()
        for v in vendors:
            hvrs = v["models"]["H_VRS_Full"]
            for idx, cve in enumerate(hvrs.get("top5_cves", []), start=1):
                top5_rows += 1
                writer.writerow(
                    {
                        "vendor_id": v["vendor_id"],
                        "group": v["group"],
                        "hvrs_rank": v["ranks"]["H_VRS_Full"],
                        "hvrs_score": hvrs["score"],
                        "cve_rank_in_vendor": idx,
                        "cve_id": cve.get("cve_id", ""),
                        "cvss": cve.get("cvss", ""),
                        "epss": cve.get("epss", ""),
                        "epss_missing": cve.get("epss_missing", ""),
                        "patch_age_days": cve.get("patch_age_days", ""),
                        "affected_package_count": cve.get("affected_package_count", ""),
                        "affected_packages": ";".join(cve.get("affected_packages", [])),
                        "exploit_share_pct": cve.get("exploit_share_pct", ""),
                        "patch_share_pct": cve.get("patch_share_pct", ""),
                        "estimated_penalty_points": cve.get("estimated_penalty_points", ""),
                    }
                )

    # 3. ablation_and_wilcoxon_summary.csv
    ablation_csv = derived_dir / "ablation_and_wilcoxon_summary.csv"
    ab_fields = [
        "section",
        "metric_name",
        "model_or_scenario",
        "value",
        "secondary_value",
        "p_value_holm",
        "notes",
    ]
    ab_rows: list[dict[str, Any]] = []

    m1 = summary["M1_ranking_stability"]
    for grp_key, grp_data in m1["groups"].items():
        ab_rows.append(
            {
                "section": "M1_ranking_stability",
                "metric_name": "spearman_rho_mean",
                "model_or_scenario": grp_key,
                "value": grp_data["spearman_rho_mean"],
                "secondary_value": grp_data["spearman_rho_sd"],
                "p_value_holm": "",
                "notes": (
                    f"min={grp_data['spearman_rho_min']}; "
                    f"tau_mean={grp_data['kendall_tau_mean']}; "
                    f"runs={grp_data['num_runs']}"
                ),
            }
        )

    m2 = summary["M2_false_penalization_and_true_risk"]
    wilcoxon_lookup = {
        (w["scenario"], w["comparison"]): w
        for w in m2["wilcoxon_paired_tests"]
        if w.get("k_scope") == "pooled_1_3_5" and w.get("metric") == "score_drop"
    }
    for scen_key in ("E3a_FP_HighCVSS_LowEPSS", "E3b_FP_FreshCVE_LowAge", "E3c_TP_HighRisk_Control"):
        pooled = m2["scenarios"][scen_key]["pooled"]
        w_cmp = wilcoxon_lookup[(scen_key, "H_VRS_Full_minus_B0_CVSS_Sum")]
        ab_rows.append(
            {
                "section": "M2_stress_test",
                "metric_name": "score_drop_mean_hvrs_vs_b0",
                "model_or_scenario": scen_key,
                "value": pooled["H_VRS_Full"]["score_drop_mean"],
                "secondary_value": pooled["B0_CVSS_Sum"]["score_drop_mean"],
                "p_value_holm": w_cmp["p_holm"],
                "notes": (
                    f"w_stat={w_cmp['w_stat']}; "
                    f"rank_biserial_r={w_cmp['rank_biserial_r']}; "
                    f"significant_0_05={w_cmp['significant_holm_0_05']}"
                ),
            }
        )

    dr = m2["discrimination_ratios"]
    for dr_key in ("DR_a_E3c_over_E3a", "DR_b_E3c_over_E3b"):
        ab_rows.append(
            {
                "section": "M2_discrimination_ratio",
                "metric_name": dr_key,
                "model_or_scenario": "H_VRS_Full_vs_B0_CVSS_Sum",
                "value": dr["H_VRS_Full"][dr_key],
                "secondary_value": dr["B0_CVSS_Sum"][dr_key],
                "p_value_holm": "",
                "notes": f"B1_CVSS_Mean={dr['B1_CVSS_Mean'][dr_key]}",
            }
        )

    m4 = summary["M4_ablation_study"]
    for ab_model, ab_data in m4["comparison_vs_hvrs_full"].items():
        ab_rows.append(
            {
                "section": "M4_ablation",
                "metric_name": "spearman_rho_vs_hvrs_full",
                "model_or_scenario": ab_model,
                "value": ab_data["spearman_rho"],
                "secondary_value": ab_data["mean_abs_rank_diff"],
                "p_value_holm": "",
                "notes": (
                    f"kendall_tau={ab_data['kendall_tau']}; "
                    f"max_abs_rank_diff={ab_data['max_abs_rank_diff']}; "
                    f"top5_jaccard={ab_data['top5_jaccard']}"
                ),
            }
        )

    m5 = summary["M5_scalability_and_cost"]
    b20 = [x for x in m5["batch_summary"] if x["batch_size"] == 20][0]
    reg = m5["regression_by_vendor_count"]
    ab_rows.append(
        {
            "section": "M5_scalability",
            "metric_name": "wall_time_20_vendors_s",
            "model_or_scenario": "full_cohort_20",
            "value": b20["wall_mean_s"],
            "secondary_value": m5["max_wall_20_vendors_s"],
            "p_value_holm": "",
            "notes": (
                f"rss_max_mb={m5['max_process_rss_mb']}; "
                f"ms_per_vendor={reg['ms_per_vendor']}; "
                f"r_squared={reg['r_squared']}"
            ),
        }
    )

    with ablation_csv.open("w", encoding="utf-8", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=ab_fields)
        writer.writeheader()
        writer.writerows(ab_rows)

    # 4. DERIVED_DATA_README.md
    readme_md = derived_dir / "DERIVED_DATA_README.md"
    readme_content = f"""# Derived Datasets (`data/derived/`) — DT143 (H-VRS)

Generated at (UTC): `{datetime.now(timezone.utc).isoformat()}`
Source Artifacts:
- `results/raw/e1_core_models.json` (`T_assessment = {e1["t_assessment_utc"]}`)
- `results/metrics/phase5_evaluation_summary.json`
- Locked Scoring Config SHA-256: `{EXPECTED_SCORING_SHA256}`

## Files

1. **`vendor_scores_20.csv`** (`{len(vendors)}` rows)
   - Full cohort table sorted by `H_VRS_Full_rank` ascending (1 = cleanest / highest security score).
   - Includes SBOM coverage (`cpe_coverage_pct`, `low_cpe_coverage_flag`), CVE counts, scores and ranks across all 6 evaluated models (`H_VRS_Full`, `B0_CVSS_Sum`, `B1_CVSS_Mean`, `A1_No_EPSS`, `A2_No_PatchAge`, `A3_No_Density`), and exact additive pillar contributions (`p1_exploit_contrib`, `p2_patch_age_contrib`, `p3_density_contrib`, `additive_error`).

2. **`vendor_top5_cves.csv`** (`{top5_rows}` rows)
   - Top-5 highest risk-contributing CVEs per vendor under `H_VRS_Full`, including raw `cvss_v3`, `epss_score`, `patch_age_days`, `patch_age_imputed`, and exact `weighted_cve_contrib`.

3. **`ablation_and_wilcoxon_summary.csv`** (`{len(ab_rows)}` rows)
   - Consolidated quantitative summary of M1 Ranking Stability (`E2a`, `E2b`, `E2c`), M2 Stress Tests & Holm-Bonferroni Wilcoxon p-values (`E3a`, `E3b`, `E3c`, `DR_a`, `DR_b`), M4 Ablation variants (`A1_No_EPSS`, `A2_No_PatchAge`, `A3_No_Density`), and M5 Scalability & Memory telemetry.
"""
    readme_md.write_text(readme_content, encoding="utf-8")

    return {
        "vendor_scores_rows": len(vendors),
        "vendor_top5_rows": top5_rows,
        "ablation_summary_rows": len(ab_rows),
        "derived_files": [
            "data/derived/vendor_scores_20.csv",
            "data/derived/vendor_top5_cves.csv",
            "data/derived/ablation_and_wilcoxon_summary.csv",
            "data/derived/DERIVED_DATA_README.md",
        ],
    }


def _should_exclude(path: Path) -> bool:
    rel_parts = path.relative_to(PROJECT_ROOT).parts
    if any(part in EXCLUDE_DIR_PARTS for part in rel_parts):
        return True
    if path.name in EXCLUDE_FILENAMES:
        return True
    if path.suffix.lower() in EXCLUDE_SUFFIXES:
        return True
    return False


def collect_archive_files() -> list[Path]:
    collected: list[Path] = []
    for item in TOP_LEVEL_ARCHIVE_ITEMS:
        target = PROJECT_ROOT / item
        if not target.exists():
            raise FileNotFoundError(f"Missing required submission item: {item}")
        if target.is_file():
            if not _should_exclude(target):
                collected.append(target)
        else:
            for p in sorted(target.rglob("*")):
                if p.is_file() and not _should_exclude(p):
                    collected.append(p)
    # Deduplicate preserving sorted order
    seen: set[Path] = set()
    unique: list[Path] = []
    for p in sorted(collected):
        if p not in seen:
            seen.add(p)
            unique.append(p)
    return unique


def build_submission_package(derived_meta: dict[str, Any]) -> dict[str, Any]:
    dist_dir = PROJECT_ROOT / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dist_dir / "DT143_H-VRS_Submission_Package.zip"
    manifest_path = dist_dir / "PACKAGE_MANIFEST.json"

    files = collect_archive_files()
    entries: list[dict[str, Any]] = []

    with zipfile.ZipFile(zip_path, mode="w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for file_path in files:
            arcname = file_path.relative_to(PROJECT_ROOT).as_posix()
            zf.write(file_path, arcname=arcname)
            entries.append(
                {
                    "path": arcname,
                    "size_bytes": file_path.stat().st_size,
                    "sha256": sha256_file(file_path),
                }
            )

    zip_sha = sha256_file(zip_path)
    zip_size = zip_path.stat().st_size

    manifest = {
        "schema_version": "1.0.0",
        "project": "DT143_H-VRS",
        "packaged_at_utc": datetime.now(timezone.utc).isoformat(),
        "archive_path": "dist/DT143_H-VRS_Submission_Package.zip",
        "archive_size_bytes": zip_size,
        "archive_sha256": zip_sha,
        "scoring_config_sha256": EXPECTED_SCORING_SHA256,
        "excluded_patterns": [
            ".venv/",
            ".git/",
            ".env",
            "__pycache__/",
            ".pytest_cache/",
            "data/raw/",
            "data/processed/vuln_store.sqlite",
            "dist/",
        ],
        "derived_data_summary": derived_meta,
        "archived_file_count": len(entries),
        "total_uncompressed_bytes": sum(e["size_bytes"] for e in entries),
        "files": entries,
    }
    manifest_path.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return manifest


def main() -> int:
    derived_meta = export_derived_datasets()
    manifest = build_submission_package(derived_meta)
    print(
        f"Packaging complete: {manifest['archive_path']} | "
        f"files={manifest['archived_file_count']} | "
        f"zip_mb={manifest['archive_size_bytes'] / (1024 * 1024):.2f} MB | "
        f"zip_sha256={manifest['archive_sha256'][:16]}..."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
