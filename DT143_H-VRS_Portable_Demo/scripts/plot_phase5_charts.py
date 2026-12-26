"""Generate 4 publication-ready 300-DPI evaluation charts for Phase 5."""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
E1_PATH = PROJECT_ROOT / "results" / "raw" / "e1_core_models.json"
SUMMARY_PATH = PROJECT_ROOT / "results" / "metrics" / "phase5_evaluation_summary.json"
CHARTS_DIR = PROJECT_ROOT / "evidence" / "charts"


def setup_style() -> None:
    plt.rcParams.update(
        {
            "font.size": 9.8,
            "axes.titlesize": 11.5,
            "axes.titleweight": "bold",
            "axes.labelsize": 10,
            "axes.edgecolor": "#475569",
            "figure.facecolor": "white",
            "axes.facecolor": "#f8fafc",
            "grid.color": "#cbd5e1",
            "grid.linestyle": "--",
            "grid.linewidth": 0.6,
        }
    )


def plot_c01(e1: dict) -> None:
    vendors = sorted(e1["vendors"], key=lambda r: r["ranks"]["H_VRS_Full"])
    vids = [v["vendor_id"] for v in vendors]
    r_b0 = [v["ranks"]["B0_CVSS_Sum"] for v in vendors]
    r_hv = [v["ranks"]["H_VRS_Full"] for v in vendors]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.5, 6.8), dpi=300)

    y = np.arange(len(vids))
    highlights = {"v19_temurin_jre": "#059669", "v07_mysql": "#dc2626", "v12_nats": "#d97706", "v17_node_slim": "#7c3aed"}

    for idx, vid in enumerate(vids):
        col = highlights.get(vid, "#94a3b8")
        lw = 2.5 if vid in highlights else 1.3
        ax1.plot([r_b0[idx], r_hv[idx]], [idx, idx], color=col, linewidth=lw, alpha=0.9, zorder=2)

    ax1.scatter(r_b0, y, color="#64748b", s=46, label="B0_CVSS_Sum Rank", zorder=3, edgecolors="#1e293b", linewidths=0.6)
    ax1.scatter(r_hv, y, color="#0284c7", s=54, label="H-VRS Rank", zorder=4, edgecolors="#0f172a", linewidths=0.7)

    for idx, vid in enumerate(vids):
        shift = r_b0[idx] - r_hv[idx]
        if vid in highlights:
            sign = f"+{shift}" if shift > 0 else str(shift)
            xpos = max(r_b0[idx], r_hv[idx]) + 0.55
            ax1.text(xpos, idx, f"{sign}", va="center", ha="left", fontsize=8.5, fontweight="bold", color=highlights[vid])

    ax1.set_yticks(y)
    ax1.set_yticklabels(vids, fontsize=8.5)
    ax1.invert_yaxis()
    ax1.set_xlim(0, 22.8)
    ax1.set_xticks(range(1, 21, 2))
    ax1.set_xlabel("Vendor Safety Rank (1 = Safest, 20 = Riskiest)")
    ax1.set_title("Rank Shift: Baseline B0_CVSS_Sum vs. H-VRS")
    ax1.grid(axis="x", alpha=0.6)
    ax1.legend(loc="lower left", frameon=True, fontsize=8.8)

    # Right panel: Additive penalty breakdown for 15 vulnerable vendors
    vuln = [v for v in vendors if v["scored_cve_count"] > 0]
    yv = np.arange(len(vuln))
    v_labels = [f"{v['vendor_id']} ({v['models']['H_VRS_Full']['score']:.1f})" for v in vuln]
    p_exp = np.array([v["models"]["H_VRS_Full"]["penalty_exploit"] for v in vuln])
    p_pat = np.array([v["models"]["H_VRS_Full"]["penalty_patch"] for v in vuln])
    p_den = np.array([v["models"]["H_VRS_Full"]["penalty_density"] for v in vuln])

    ax2.barh(yv, p_exp, color="#dc2626", alpha=0.88, edgecolor="#1e293b", linewidth=0.5, label="Exploit Penalty (w1=0.45)")
    ax2.barh(yv, p_pat, left=p_exp, color="#f59e0b", alpha=0.88, edgecolor="#1e293b", linewidth=0.5, label="Patch-Age Penalty (w2=0.35)")
    ax2.barh(yv, p_den, left=p_exp + p_pat, color="#2563eb", alpha=0.88, edgecolor="#1e293b", linewidth=0.5, label="Density Penalty (w3=0.20)")

    totals = p_exp + p_pat + p_den
    for idx, tot in enumerate(totals):
        ax2.text(tot + 0.6, idx, f"-{tot:.2f}", va="center", ha="left", fontsize=8.2, fontweight="bold")

    ax2.set_yticks(yv)
    ax2.set_yticklabels(v_labels, fontsize=8.5)
    ax2.invert_yaxis()
    ax2.set_xlim(0, max(totals) * 1.18)
    ax2.set_xlabel("Additive Penalty Points Deducted from 100.0 (max err = 7.11e-15)")
    ax2.set_title("Exact Additive Explainability (15 Vulnerable Vendors)")
    ax2.grid(axis="x", alpha=0.6)
    ax2.legend(loc="upper right", frameon=True, fontsize=8.5)

    fig.suptitle(
        "DT143 Evaluation (M3): Ranking Comparison & Additive Pillar Decomposition (20 Real Docker Vendors)",
        fontsize=13,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    fig.savefig(CHARTS_DIR / "P5_C01_ranking_comparison_and_explainability.png", dpi=300)
    plt.close(fig)


def plot_c02(summary: dict) -> None:
    m2 = summary["M2_false_penalization_and_true_risk"]
    scenarios = [
        ("E3a_FP_HighCVSS_LowEPSS", "E3a: False Penalization\n(CVSS >= 8.0, EPSS < 0.01)"),
        ("E3b_FP_FreshCVE_LowAge", "E3b: Fresh CVE <= 7d\n(CVSS >= 7.0, EPSS < 0.05)"),
        ("E3c_TP_HighRisk_Control", "E3c: True High-Risk Control\n(Age >= 365d, EPSS >= 0.50)"),
    ]
    models = [("B0_CVSS_Sum", "#64748b"), ("B1_CVSS_Mean", "#94a3b8"), ("H_VRS_Full", "#0284c7")]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.2, 5.8), dpi=300)

    x = np.arange(len(scenarios))
    width = 0.25

    for idx, (mname, col) in enumerate(models):
        means = [m2["scenarios"][s]["pooled"][mname]["score_drop_mean"] for s, _ in scenarios]
        ci_lo = [m2["scenarios"][s]["pooled"][mname]["score_drop_ci95"][0] for s, _ in scenarios]
        ci_hi = [m2["scenarios"][s]["pooled"][mname]["score_drop_ci95"][1] for s, _ in scenarios]
        yerr = [np.array(means) - np.array(ci_lo), np.array(ci_hi) - np.array(means)]
        bars = ax1.bar(x + (idx - 1) * width, means, width=width, color=col, edgecolor="#1e293b", linewidth=0.6, yerr=yerr, capsize=3.5, label=mname)
        for b, val in zip(bars, means):
            ax1.text(b.get_x() + b.get_width() / 2, val + 1.8, f"{val:.1f}", ha="center", va="bottom", fontsize=7.8, fontweight="bold")

    ax1.set_xticks(x)
    ax1.set_xticklabels([lbl for _, lbl in scenarios], fontsize=8.8)
    ax1.set_ylabel("Mean Score Drop (Points Deducted, 95% CI)")
    ax1.set_ylim(0, 41)
    ax1.set_title("Pooled Score Drop Across Stress Scenarios (n=300 each)")
    ax1.grid(axis="y", alpha=0.6)
    ax1.legend(loc="upper left", frameon=True, fontsize=8.6)

    # Annotate Wilcoxon p_holm on E3a, E3b, E3c
    ax1.annotate("Wilcoxon vs B0:\np_holm = 3.71e-27", xy=(0.25, 4.2), xytext=(-0.35, 31.5),
                 fontsize=7.8, fontweight="bold", color="#0369a1",
                 bbox=dict(boxstyle="round,pad=0.3", facecolor="#e0f2fe", edgecolor="#0284c7"))
    ax1.annotate("Wilcoxon vs B0:\np_holm = 4.90e-32", xy=(1.25, 2.5), xytext=(0.65, 29.0),
                 fontsize=7.8, fontweight="bold", color="#0369a1",
                 bbox=dict(boxstyle="round,pad=0.3", facecolor="#e0f2fe", edgecolor="#0284c7"))
    ax1.annotate("True-Risk Sensitivity:\np_holm = 7.30e-50\n(r_rb = 1.000)", xy=(2.25, 33.8), xytext=(1.42, 34.5),
                 fontsize=7.8, fontweight="bold", color="#065f46",
                 bbox=dict(boxstyle="round,pad=0.3", facecolor="#ecfdf5", edgecolor="#059669"))

    # Right panel: Discrimination Ratio DR_a (E3c/E3a) and DR_b (E3c/E3b)
    dr = m2["discrimination_ratios"]
    m_keys = ["B0_CVSS_Sum", "B1_CVSS_Mean", "H_VRS_Full"]
    dra = [dr[m]["DR_a_E3c_over_E3a"] for m in m_keys]
    dra_err = [
        [dr[m]["DR_a_E3c_over_E3a"] - dr[m]["DR_a_ci95"][0] for m in m_keys],
        [dr[m]["DR_a_ci95"][1] - dr[m]["DR_a_E3c_over_E3a"] for m in m_keys],
    ]
    drb = [dr[m]["DR_b_E3c_over_E3b"] for m in m_keys]
    drb_err = [
        [dr[m]["DR_b_E3c_over_E3b"] - dr[m]["DR_b_ci95"][0] for m in m_keys],
        [dr[m]["DR_b_ci95"][1] - dr[m]["DR_b_E3c_over_E3b"] for m in m_keys],
    ]

    x2 = np.arange(len(m_keys))
    w2 = 0.34
    b_a = ax2.bar(x2 - w2 / 2, dra, width=w2, color="#0284c7", edgecolor="#1e293b", yerr=dra_err, capsize=4, label="DR_a = E3c / E3a (Low-EPSS Rejection)")
    b_b = ax2.bar(x2 + w2 / 2, drb, width=w2, color="#059669", edgecolor="#1e293b", yerr=drb_err, capsize=4, label="DR_b = E3c / E3b (Fresh-CVE Rejection)")
    ax2.axhline(1.0, color="#dc2626", linestyle="--", linewidth=1.3, label="DR = 1.0 (Zero Discrimination)")

    for b, val in zip(b_a, dra):
        ax2.text(b.get_x() + b.get_width() / 2, val + 1.1, f"{val:.2f}x", ha="center", va="bottom", fontsize=8.5, fontweight="bold")
    for b, val in zip(b_b, drb):
        ax2.text(b.get_x() + b.get_width() / 2, val + 1.8, f"{val:.2f}x", ha="center", va="bottom", fontsize=8.5, fontweight="bold")

    ax2.set_xticks(x2)
    ax2.set_xticklabels(m_keys, fontsize=9.2)
    ax2.set_ylabel("Signal-to-Noise Discrimination Ratio (95% CI)")
    ax2.set_ylim(0, 19.2)
    ax2.set_title("True-Risk vs. False-Penalization Discrimination Ratio")
    ax2.grid(axis="y", alpha=0.6)
    ax2.legend(loc="upper left", frameon=True, fontsize=8.3)

    fig.suptitle(
        "DT143 Evaluation (M2): Controlled Stress Tests (900 Real-CVE Injections, 5 Seeds)",
        fontsize=13,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    fig.savefig(CHARTS_DIR / "P5_C02_false_penalization_vs_true_risk.png", dpi=300)
    plt.close(fig)


def plot_c03(summary: dict) -> None:
    m1 = summary["M1_ranking_stability"]["groups"]
    m4 = summary["M4_ablation_study"]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(14.2, 5.8), dpi=300)

    keys = [
        ("E2a_weight_perturbation__H_VRS_Full", "E2a: Weight\n(+/-0.05)"),
        ("E2b_cve_bootstrap_subsample__H_VRS_Full", "E2b: H-VRS\n(10% drop)"),
        ("E2b_cve_bootstrap_subsample__B0_CVSS_Sum", "E2b: B0\n(10% drop)"),
        ("E2b_cve_bootstrap_subsample__B1_CVSS_Mean", "E2b: B1\n(10% drop)"),
        ("E2c_epss_daily_jitter__H_VRS_Full", "E2c: EPSS\n(+/-10%)"),
    ]
    x = np.arange(len(keys))
    w = 0.35
    rhos = [m1[k]["spearman_rho_mean"] for k, _ in keys]
    rho_err = [
        [m1[k]["spearman_rho_mean"] - m1[k]["spearman_rho_ci95"][0] for k, _ in keys],
        [m1[k]["spearman_rho_ci95"][1] - m1[k]["spearman_rho_mean"] for k, _ in keys],
    ]
    taus = [m1[k]["kendall_tau_mean"] for k, _ in keys]
    tau_err = [
        [m1[k]["kendall_tau_mean"] - m1[k]["kendall_tau_ci95"][0] for k, _ in keys],
        [m1[k]["kendall_tau_ci95"][1] - m1[k]["kendall_tau_mean"] for k, _ in keys],
    ]

    b1 = ax1.bar(x - w / 2, rhos, width=w, color="#0284c7", edgecolor="#1e293b", yerr=rho_err, capsize=3, label="Spearman rho (95% CI)")
    b2 = ax1.bar(x + w / 2, taus, width=w, color="#7c3aed", edgecolor="#1e293b", yerr=tau_err, capsize=3, label="Kendall tau (95% CI)")
    ax1.axhline(0.85, color="#0284c7", linestyle="--", linewidth=1.2, label="Min rho = 0.85")
    ax1.axhline(0.75, color="#7c3aed", linestyle=":", linewidth=1.4, label="Min tau = 0.75")

    for b, val in zip(b1, rhos):
        ax1.text(b.get_x() + b.get_width() / 2, val + 0.008, f"{val:.3f}", ha="center", va="bottom", fontsize=7.4, fontweight="bold")
    for b, val in zip(b2, taus):
        ax1.text(b.get_x() + b.get_width() / 2, val + 0.008, f"{val:.3f}", ha="center", va="bottom", fontsize=7.4, fontweight="bold")

    ax1.set_xticks(x)
    ax1.set_xticklabels([lbl for _, lbl in keys], fontsize=8.4)
    ax1.set_ylim(0.70, 1.07)
    ax1.set_ylabel("Rank Correlation (vs. E1 Unperturbed)")
    ax1.set_title("Ranking Stability Across 450 Perturbation Runs (5 Seeds)")
    ax1.grid(axis="y", alpha=0.6)
    ax1.legend(loc="lower left", ncol=2, frameon=True, fontsize=8.0)

    # Right panel: 6x6 Spearman correlation heatmap
    models = m4["models"]
    mat = np.array([[m4["spearman_matrix"][r][c] for c in models] for r in models])
    im = ax2.imshow(mat, cmap="YlGnBu", vmin=0.30, vmax=1.0)
    cbar = fig.colorbar(im, ax=ax2, fraction=0.046, pad=0.04)
    cbar.set_label("Spearman rho")

    short_names = ["H-VRS", "A1_NoEPSS", "A2_NoAge", "A3_NoDen", "B0_Sum", "B1_Mean"]
    ax2.set_xticks(range(len(models)))
    ax2.set_yticks(range(len(models)))
    ax2.set_xticklabels(short_names, rotation=28, ha="right", fontsize=8.6)
    ax2.set_yticklabels(short_names, fontsize=8.6)
    for i in range(len(models)):
        for j in range(len(models)):
            val = mat[i, j]
            txt_col = "white" if val > 0.72 else "#0f172a"
            ax2.text(j, i, f"{val:.3f}", ha="center", va="center", color=txt_col, fontsize=8.2, fontweight="bold")
    ax2.set_title("Ablation & Baseline Rank Correlation Matrix (Spearman rho)")

    fig.suptitle(
        "DT143 Evaluation (M1 & M4): Ranking Stability Under Perturbation & Ablation Structure",
        fontsize=13,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.95])
    fig.savefig(CHARTS_DIR / "P5_C03_stability_and_ablation.png", dpi=300)
    plt.close(fig)


def plot_c04(summary: dict) -> None:
    m5 = summary["M5_scalability_and_cost"]
    bs = m5["batch_summary"]
    reg = m5["regression_by_vendor_count"]

    x = np.array([r["batch_size"] for r in bs], dtype=float)
    wall_m = np.array([r["wall_mean_s"] for r in bs])
    wall_sd = np.array([r["wall_std_s"] for r in bs])
    rss_m = np.array([r["rss_max_mb"] for r in bs])
    tm_m = np.array([r["tracemalloc_peak_max_mb"] for r in bs])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(13.5, 5.2), dpi=300)

    ax1.errorbar(x, wall_m, yerr=wall_sd, fmt="o-", color="#0284c7", linewidth=2.2, markersize=7, capsize=4, label="Observed Wall-Clock (Mean +/- SD)")
    x_fit = np.linspace(4, 21, 50)
    y_fit = reg["slope_sec_per_vendor"] * x_fit + reg["intercept_sec"]
    ax1.plot(x_fit, y_fit, "--", color="#dc2626", linewidth=1.6,
             label=f"Linear Fit: {reg['ms_per_vendor']:.1f} ms/vendor (R^2 = {reg['r_squared']:.4f})")
    for xi, yi in zip(x, wall_m):
        ax1.text(xi, yi + 0.35, f"{yi:.2f}s", ha="center", va="bottom", fontsize=8.6, fontweight="bold")

    ax1.set_xticks(x)
    ax1.set_xlabel("Vendor Batch Size (Images)")
    ax1.set_ylabel("End-to-End Runtime (Seconds)")
    ax1.set_ylim(0, max(wall_m) * 1.28)
    ax1.set_title("End-to-End Runtime Scaling (Budget < 60s)")
    ax1.grid(alpha=0.6)
    ax1.legend(loc="upper left", frameon=True, fontsize=8.5)

    ax2.plot(x, rss_m, "s-", color="#7c3aed", linewidth=2.2, markersize=7, label="Process RSS Max (MB)")
    ax2.plot(x, tm_m, "^-", color="#059669", linewidth=2.0, markersize=7, label="Tracemalloc Peak (MB)")
    for xi, ri, ti in zip(x, rss_m, tm_m):
        ax2.text(xi, ri + 4.5, f"{ri:.1f} MB", ha="center", va="bottom", fontsize=8.3, fontweight="bold", color="#5b21b6")
        ax2.text(xi, ti + 4.5, f"{ti:.1f} MB", ha="center", va="bottom", fontsize=8.3, fontweight="bold", color="#065f46")

    ax2.set_xticks(x)
    ax2.set_xlabel("Vendor Batch Size (Images)")
    ax2.set_ylabel("Memory Footprint (MB)")
    ax2.set_ylim(0, max(rss_m) * 1.22)
    ax2.set_title("Memory Footprint Across Batch Sizes (Budget < 1024 MB)")
    ax2.grid(alpha=0.6)
    ax2.legend(loc="center left", frameon=True, fontsize=8.6)

    fig.suptitle(
        "DT143 Evaluation (M5): Scalability & Resource Cost Profile (Projected: 100 imgs ~ 30.7s, 500 imgs ~ 156.2s)",
        fontsize=12.6,
        fontweight="bold",
        y=0.99,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(CHARTS_DIR / "P5_C04_scalability_cost_curve.png", dpi=300)
    plt.close(fig)


def main() -> int:
    setup_style()
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    e1 = json.loads(E1_PATH.read_text(encoding="utf-8"))
    summary = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))
    plot_c01(e1)
    plot_c02(summary)
    plot_c03(summary)
    plot_c04(summary)
    print("Generated P5_C01..P5_C04 300-DPI charts in evidence/charts/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
