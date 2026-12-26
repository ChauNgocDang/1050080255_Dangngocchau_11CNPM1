# Derived Datasets (`data/derived/`) — DT143 (H-VRS)

Generated at (UTC): `2026-12-07T12:50:48.783697+00:00`
Source Artifacts:
- `results/raw/e1_core_models.json` (`T_assessment = 2026-12-06T20:01:32.427176+00:00`)
- `results/metrics/phase5_evaluation_summary.json`
- Locked Scoring Config SHA-256: `57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7`

## Files

1. **`vendor_scores_20.csv`** (`20` rows)
   - Full cohort table sorted by `H_VRS_Full_rank` ascending (1 = cleanest / highest security score).
   - Includes SBOM coverage (`cpe_coverage_pct`, `low_cpe_coverage_flag`), CVE counts, scores and ranks across all 6 evaluated models (`H_VRS_Full`, `B0_CVSS_Sum`, `B1_CVSS_Mean`, `A1_No_EPSS`, `A2_No_PatchAge`, `A3_No_Density`), and exact additive pillar contributions (`p1_exploit_contrib`, `p2_patch_age_contrib`, `p3_density_contrib`, `additive_error`).

2. **`vendor_top5_cves.csv`** (`71` rows)
   - Top-5 highest risk-contributing CVEs per vendor under `H_VRS_Full`, including raw `cvss_v3`, `epss_score`, `patch_age_days`, `patch_age_imputed`, and exact `weighted_cve_contrib`.

3. **`ablation_and_wilcoxon_summary.csv`** (`16` rows)
   - Consolidated quantitative summary of M1 Ranking Stability (`E2a`, `E2b`, `E2c`), M2 Stress Tests & Holm-Bonferroni Wilcoxon p-values (`E3a`, `E3b`, `E3c`, `DR_a`, `DR_b`), M4 Ablation variants (`A1_No_EPSS`, `A2_No_PatchAge`, `A3_No_Density`), and M5 Scalability & Memory telemetry.
