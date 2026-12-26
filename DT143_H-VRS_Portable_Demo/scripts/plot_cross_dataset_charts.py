"""Generate 5 publication-ready 300-DPI Vietnamese comparison charts for Phase 7."""

from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SUMMARY_PATH = PROJECT_ROOT / "results" / "cross_dataset" / "cross_dataset_summary.json"
CHARTS_DIR = PROJECT_ROOT / "evidence" / "charts"


def setup_style() -> None:
    plt.rcParams.update(
        {
            "font.family": ["DejaVu Sans", "Segoe UI", "Arial", "sans-serif"],
            "font.size": 9.5,
            "axes.titlesize": 11.0,
            "axes.titleweight": "bold",
            "axes.labelsize": 9.8,
            "axes.edgecolor": "#475569",
            "figure.facecolor": "white",
            "axes.facecolor": "#f8fafc",
            "grid.color": "#cbd5e1",
            "grid.linestyle": "--",
            "grid.linewidth": 0.6,
        }
    )


def plot_p7_c01(data: dict[str, Any]) -> None:
    ds_list = data["datasets"]
    labels = [d["short_label"] for d in ds_list]
    x = np.arange(len(ds_list))
    w = 0.20

    dr_a_hv = [d["stress_e3"]["discrimination_ratios"]["H_VRS_Full"]["DR_a"] for d in ds_list]
    dr_b_hv = [d["stress_e3"]["discrimination_ratios"]["H_VRS_Full"]["DR_b"] for d in ds_list]
    dr_a_b0 = [d["stress_e3"]["discrimination_ratios"]["B0_CVSS_Sum"]["DR_a"] for d in ds_list]
    dr_b_b0 = [d["stress_e3"]["discrimination_ratios"]["B0_CVSS_Sum"]["DR_b"] for d in ds_list]

    rho_e2a = [d["stability_e2"]["E2a_weight_perturbation__H_VRS_Full"]["spearman_rho_mean"] for d in ds_list]
    rho_e2b = [d["stability_e2"]["E2b_cve_bootstrap_subsample__H_VRS_Full"]["spearman_rho_mean"] for d in ds_list]
    tau_e2a = [d["stability_e2"]["E2a_weight_perturbation__H_VRS_Full"]["kendall_tau_mean"] for d in ds_list]
    tau_e2b = [d["stability_e2"]["E2b_cve_bootstrap_subsample__H_VRS_Full"]["kendall_tau_mean"] for d in ds_list]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.2, 6.2), dpi=300)

    b1 = ax1.bar(x - 1.5 * w, dr_a_b0, w, color="#94a3b8", edgecolor="#334155", linewidth=0.5, label="B0_CVSS_Sum DR_a")
    b2 = ax1.bar(x - 0.5 * w, dr_a_hv, w, color="#0284c7", edgecolor="#0f172a", linewidth=0.5, label="H-VRS DR_a (Thật / EPSS thấp)")
    b3 = ax1.bar(x + 0.5 * w, dr_b_b0, w, color="#cbd5e1", edgecolor="#475569", linewidth=0.5, label="B0_CVSS_Sum DR_b")
    b4 = ax1.bar(x + 1.5 * w, dr_b_hv, w, color="#059669", edgecolor="#0f172a", linewidth=0.5, label="H-VRS DR_b (Thật / CVE ≤ 7d)")

    for bar in list(b2) + list(b4):
        h = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width() / 2, h + 0.45, f"{h:.1f}x", ha="center", va="bottom", fontsize=6.8, fontweight="bold", color="#0f172a")

    ax1.axhline(1.0, color="#dc2626", linestyle=":", linewidth=1.1, label="Ngưỡng phân tách bằng 0 (1.0x)")
    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, rotation=22, ha="right", fontsize=8.5)
    ax1.set_ylabel("Tỷ lệ phân tách Tín hiệu / Nhiễu (DR)")
    ax1.set_ylim(0, max(dr_b_hv) * 1.18)
    ax1.set_title("A. Tổng quát hóa Tỷ lệ phân tách (DR_a, DR_b) qua 8 tập")
    ax1.grid(axis="y", alpha=0.6)
    ax1.legend(loc="upper left", fontsize=7.8, frameon=True)

    ax2.plot(x, rho_e2a, marker="o", linewidth=2.0, color="#0284c7", label="Spearman ρ (E2a: Nhiễu trọng số ±0.05)")
    ax2.plot(x, rho_e2b, marker="s", linewidth=2.0, color="#059669", label="Spearman ρ (E2b: Thiếu 10% CVE)")
    ax2.plot(x, tau_e2a, marker="^", linewidth=1.6, linestyle="--", color="#2563eb", label="Kendall τ (E2a: Nhiễu trọng số)")
    ax2.plot(x, tau_e2b, marker="D", linewidth=1.6, linestyle="--", color="#d97706", label="Kendall τ (E2b: Thiếu 10% CVE)")
    ax2.axhline(0.85, color="#0284c7", linestyle=":", linewidth=1.2, label="Ngưỡng khóa Spearman (0.85)")
    ax2.axhline(0.75, color="#d97706", linestyle="-.", linewidth=1.1, label="Ngưỡng khóa Kendall (0.75)")

    ax2.set_xticks(x)
    ax2.set_xticklabels(labels, rotation=22, ha="right", fontsize=8.5)
    ax2.set_ylabel("Hệ số tương quan thứ bậc")
    ax2.set_ylim(0.73, 1.03)
    ax2.set_title("B. Độ ổn định xếp hạng dưới nhiễu (E2a/E2b — 5 seeds)")
    ax2.grid(True, alpha=0.55)
    ax2.legend(loc="lower left", fontsize=7.6, frameon=True, ncol=1)

    fig.suptitle(
        "Pha 7 — Tổng quát hóa Zero-Tuning trên Tập gốc & DS01–DS07: Phân tách rủi ro & Độ ổn định",
        fontsize=12.5,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(CHARTS_DIR / "P7_C01_cross_dataset_dr_and_stability.png", dpi=300)
    plt.close(fig)


def plot_p7_c02(data: dict[str, Any]) -> None:
    rows = data["all_sample_rows"]
    sb = data["global_size_bias_containers_52"]
    containers = [r for r in rows if r["dataset_id"] != "DS07_source_repo_sbom"]

    log_n = np.array([math.log10(max(int(r["dedup_packages"]), 1)) for r in containers], dtype=float)
    hv = np.array([r["H_VRS_Full"] for r in containers], dtype=float)
    b0 = np.array([r["B0_CVSS_Sum"] for r in containers], dtype=float)
    b1 = np.array([r["B1_CVSS_Mean"] for r in containers], dtype=float)

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 6.0), dpi=300)

    # Panel A: Scatter + linear fit vs log10(N_pkg)
    ax1.axvspan(0, math.log10(20), color="#fef3c7", alpha=0.55, label="Vùng Micro-image (< 20 gói)")
    ax1.scatter(log_n, b0, color="#64748b", alpha=0.65, s=36, marker="^", label=f"B0_CVSS_Sum (|r| = {sb['B0_CVSS_Sum']['abs_pearson_r']:.3f})")
    ax1.scatter(log_n, b1, color="#f59e0b", alpha=0.60, s=34, marker="x", label=f"B1_CVSS_Mean (|r| = {sb['B1_CVSS_Mean']['abs_pearson_r']:.3f})")
    ax1.scatter(log_n, hv, color="#0284c7", alpha=0.88, s=46, marker="o", edgecolors="#0f172a", linewidths=0.5, label=f"H-VRS Full (|r| = {sb['H_VRS_Full']['abs_pearson_r']:.3f})")

    x_grid = np.linspace(log_n.min(), log_n.max(), 100)
    for arr, col, ls in ((b0, "#475569", "--"), (hv, "#0369a1", "-")):
        m, c = np.polyfit(log_n, arr, 1)
        ax1.plot(x_grid, m * x_grid + c, color=col, linestyle=ls, linewidth=2.0)

    ax1.set_xlabel("Quy mô SBOM: log10(N_pkg) [từ 1 gói BusyBox đến 1,465 gói Ghost]")
    ax1.set_ylabel("Điểm an toàn (0–100, cao hơn = an toàn hơn)")
    ax1.set_ylim(-4, 106)
    ax1.set_title("A. Thiên lệch kích thước trên 52 Docker Container Images (DS01–DS06 + Gốc)")
    ax1.grid(True, alpha=0.55)
    ax1.legend(loc="lower left", fontsize=8.0, frameon=True)

    # Panel B: Dataset mean comparison H-VRS vs B0 vs B1 across Orig_20 + DS01..DS07
    ds_list = data["datasets"]
    x = np.arange(len(ds_list))
    w = 0.26
    ax2.bar(x - w, [d["b0_mean"] for d in ds_list], w, color="#64748b", label="B0_CVSS_Sum (TB)")
    ax2.bar(x, [d["b1_mean"] for d in ds_list], w, color="#f59e0b", label="B1_CVSS_Mean (TB)")
    ax2.bar(x + w, [d["hvrs_mean"] for d in ds_list], w, color="#0284c7", edgecolor="#0f172a", linewidth=0.5, label="H-VRS Full (TB)")

    for xi, d in enumerate(ds_list):
        ax2.text(xi + w, d["hvrs_mean"] + 1.5, f"{d['hvrs_mean']:.1f}", ha="center", va="bottom", fontsize=7.3, fontweight="bold", color="#0369a1")

    ax2.set_xticks(x)
    ax2.set_xticklabels([d["short_label"] for d in ds_list], rotation=22, ha="right", fontsize=8.5)
    ax2.set_ylabel("Điểm trung bình theo tập dữ liệu")
    ax2.set_ylim(0, 118)
    ax2.set_title("B. Phân bố điểm trung bình qua 8 miền hệ sinh thái khác nhau")
    ax2.grid(axis="y", alpha=0.6)
    ax2.legend(loc="upper center", ncol=3, fontsize=7.6, frameon=True)

    fig.suptitle(
        "Phân tích Thiên lệch kích thước (Size Bias) & Phân bố điểm từ Micro-Image (DS01) đến AI/ML (DS02)",
        fontsize=12.5,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(CHARTS_DIR / "P7_C02_size_bias_and_score_distribution.png", dpi=300)
    plt.close(fig)


def plot_p7_c03(data: dict[str, Any]) -> None:
    ds_list = data["datasets"]
    vuln_ds = [d for d in ds_list if d["vulnerable_sample_count"] > 0]
    labels = [d["short_label"] for d in vuln_ds]
    x = np.arange(len(vuln_ds))

    exp_sh = np.array([d["pillar_share_pct"]["exploit"] for d in vuln_ds])
    pat_sh = np.array([d["pillar_share_pct"]["patch_age"] for d in vuln_ds])
    den_sh = np.array([d["pillar_share_pct"]["density"] for d in vuln_ds])

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 6.0), dpi=300)

    ax1.bar(x, exp_sh, color="#dc2626", edgecolor="#1e293b", linewidth=0.5, label="Trụ 1: Khai thác (CVSS×EPSS)")
    ax1.bar(x, pat_sh, bottom=exp_sh, color="#f59e0b", edgecolor="#1e293b", linewidth=0.5, label="Trụ 2: Tuổi bản vá (Patch-Age)")
    ax1.bar(x, den_sh, bottom=exp_sh + pat_sh, color="#2563eb", edgecolor="#1e293b", linewidth=0.5, label="Trụ 3: Mật độ gói (Density)")

    for idx in range(len(vuln_ds)):
        if exp_sh[idx] >= 8:
            ax1.text(idx, exp_sh[idx] / 2, f"{exp_sh[idx]:.1f}%", ha="center", va="center", color="white", fontsize=7.5, fontweight="bold")
        if pat_sh[idx] >= 8:
            ax1.text(idx, exp_sh[idx] + pat_sh[idx] / 2, f"{pat_sh[idx]:.1f}%", ha="center", va="center", color="#0f172a", fontsize=7.5, fontweight="bold")
        if den_sh[idx] >= 8:
            ax1.text(idx, exp_sh[idx] + pat_sh[idx] + den_sh[idx] / 2, f"{den_sh[idx]:.1f}%", ha="center", va="center", color="white", fontsize=7.5, fontweight="bold")

    ax1.set_xticks(x)
    ax1.set_xticklabels(labels, rotation=22, ha="right", fontsize=8.5)
    ax1.set_ylabel("Tỷ trọng đóng góp điểm trừ (%)")
    ax1.set_ylim(0, 108)
    ax1.set_title("A. Cấu trúc phân rã 3 trụ cột qua các miền ứng dụng")
    ax1.legend(loc="upper center", ncol=3, fontsize=7.6, frameon=True)
    ax1.grid(axis="y", alpha=0.5)

    # Panel B: Modern vs Legacy paired comparison (Orig_20 vs DS05_legacy_outdated + Debian 12 vs Debian 10 + Ubuntu 24.04 vs 20.04)
    sample_map = {r["vendor_id"]: r for r in data["all_sample_rows"]}
    pairs = [
        ("Ubuntu\n24.04 vs 20.04", "ds06_ubuntu_2404", "ds05_ubuntu_2004"),
        ("Debian\n12 vs 10 (EOL)", "ds06_debian_12", "ds05_debian_10"),
        ("Node\n20-slim vs 16", "v17_node_slim", "ds05_node_16"),
        ("Python\n3.12-slim vs 3.8", "v16_python_slim", "ds05_python_38"),
        ("MySQL\nlatest vs 5.7", "v07_mysql", "ds05_mysql_57"),
        ("PostgreSQL\nlatest vs 12", "v06_postgres", "ds05_postgres_12"),
    ]
    px = np.arange(len(pairs))
    pw = 0.36
    mod_scores = [sample_map[p[1]]["H_VRS_Full"] for p in pairs]
    leg_scores = [sample_map[p[2]]["H_VRS_Full"] for p in pairs]
    mod_cves = [sample_map[p[1]]["scored_cve_count"] for p in pairs]
    leg_cves = [sample_map[p[2]]["scored_cve_count"] for p in pairs]

    bm = ax2.bar(px - pw / 2, mod_scores, pw, color="#0284c7", edgecolor="#0f172a", linewidth=0.5, label="Phiên bản hiện đại (Tập gốc / DS06)")
    bl = ax2.bar(px + pw / 2, leg_scores, pw, color="#dc2626", alpha=0.85, edgecolor="#0f172a", linewidth=0.5, label="Phiên bản cũ / EOL (DS05 Legacy)")

    for i in range(len(pairs)):
        ax2.text(px[i] - pw / 2 - 0.02, mod_scores[i] + 1.5, f"{mod_scores[i]:.1f}\n({mod_cves[i]})", ha="center", va="bottom", fontsize=6.5, color="#0369a1", fontweight="bold")
        ax2.text(px[i] + pw / 2 + 0.02, leg_scores[i] + 1.5, f"{leg_scores[i]:.1f}\n({leg_cves[i]})", ha="center", va="bottom", fontsize=6.5, color="#b91c1c", fontweight="bold")

    ax2.set_xticks(px)
    ax2.set_xticklabels([p[0] for p in pairs], fontsize=8.3)
    ax2.set_ylabel("Điểm H-VRS (0–100; ngoặc = số CVE)")
    ax2.set_ylim(0, 122)
    ax2.set_title("B. Đối chứng Hiện đại vs. Phiên bản cũ DS05 (cùng nhà cung cấp)")
    ax2.grid(axis="y", alpha=0.6)
    ax2.legend(loc="upper right", fontsize=7.6, frameon=True)

    fig.suptitle(
        "Phân rã Trụ cột theo Miền & Độ nhạy phân biệt Phiên bản Hiện đại so với Legacy (DS05)",
        fontsize=12.5,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(CHARTS_DIR / "P7_C03_pillar_attribution_and_legacy_shift.png", dpi=300)
    plt.close(fig)


def plot_p7_c04(data: dict[str, Any]) -> None:
    kev = data["ds08_cisa_kev"]
    kev_ids = {v["vendor_id"] for v in kev["kev_positive_vendors"]}
    vuln_rows = [r for r in data["all_sample_rows"] if r["scored_cve_count"] > 0]
    with_k = [r for r in vuln_rows if r["vendor_id"] in kev_ids]
    no_k = [r for r in vuln_rows if r["vendor_id"] not in kev_ids]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 6.0), dpi=300)

    # Panel A: KEV vs non-KEV comparison on vulnerable samples (n=44)
    models = [("H_VRS_Full", "H-VRS", "#0284c7"), ("B0_CVSS_Sum", "B0_Sum", "#64748b"), ("B1_CVSS_Mean", "B1_Mean", "#f59e0b")]
    positions = []
    box_data = []
    box_colors = []
    tick_pos = []
    tick_lbls = []
    kev_m = kev["vulnerable_samples_only"]["models"]

    for i, (mkey, mname, col) in enumerate(models):
        p_no = i * 3 + 1
        p_yes = i * 3 + 2
        positions.extend([p_no, p_yes])
        box_data.append([r[mkey] for r in no_k])
        box_data.append([r[mkey] for r in with_k])
        box_colors.extend(["#cbd5e1", col])
        tick_pos.append(i * 3 + 1.5)
        pval = kev_m[mkey]["mann_whitney_u_less_p"]
        delta = kev_m[mkey]["cliffs_delta"]
        tick_lbls.append(f"{mname}\n(p={pval:.3f}, δ={delta:.2f})")

    bp = ax1.boxplot(box_data, positions=positions, widths=0.65, patch_artist=True, showfliers=True)
    for patch, col in zip(bp["boxes"], box_colors):
        patch.set_facecolor(col)
        patch.set_alpha(0.85)
    for med in bp["medians"]:
        med.set_color("#0f172a")
        med.set_linewidth(1.8)

    ax1.set_xticks(tick_pos)
    ax1.set_xticklabels(tick_lbls, fontsize=8.8)
    ax1.set_ylabel("Điểm an toàn (0–100) [Nhóm có CVE, n = 44]")
    ax1.set_ylim(-5, 110)
    ax1.set_title("A. DS08 CISA KEV: Không có KEV (xám, n=40) vs. Có KEV (màu, n=4)")
    ax1.grid(axis="y", alpha=0.6)
    ax1.text(
        0.97,
        0.96,
        "Chỉ H-VRS phân tách có ý nghĩa thống kê\n(p = 0.041 < 0.05; lệch trung vị 25.36 điểm)",
        transform=ax1.transAxes,
        ha="right",
        va="top",
        fontsize=8.0,
        bbox=dict(boxstyle="round,pad=0.35", facecolor="#e0f2fe", edgecolor="#0284c7"),
    )

    # Panel B: DS09 OSV.dev PURL vs NVD CPE on key vendors
    osv_v = {v["vendor_id"]: v for v in data["ds09_osv_purl"]["vendors"]}
    focus_ids = [
        "v18_golang_alpine",
        "v14_grafana",
        "v15_prometheus",
        "v04_traefik",
        "v03_caddy",
        "v07_mysql",
        "v19_temurin_jre",
        "v09_mongo",
    ]
    ox = np.arange(len(focus_ids))
    ow = 0.34
    nvd_s = [osv_v[v]["hvrs_nvd_cpe"] for v in focus_ids]
    osv_s = [osv_v[v]["hvrs_osv_purl"] for v in focus_ids]
    nvd_c = [osv_v[v]["nvd_scored_cves"] for v in focus_ids]
    osv_c = [osv_v[v]["osv_total_vulns"] for v in focus_ids]

    ax2.bar(ox - ow / 2, nvd_s, ow, color="#0284c7", edgecolor="#0f172a", linewidth=0.5, label="NVD CPE (397 tổng CVE)")
    ax2.bar(ox + ow / 2, osv_s, ow, color="#7c3aed", alpha=0.85, edgecolor="#0f172a", linewidth=0.5, label="OSV.dev PURL (1,832 tổng lỗ hổng)")
    for i in range(len(focus_ids)):
        ax2.text(ox[i] - ow / 2, nvd_s[i] + 1.5, f"{nvd_c[i]}", ha="center", va="bottom", fontsize=7.0, color="#0369a1", fontweight="bold")
        ax2.text(ox[i] + ow / 2, osv_s[i] + 1.5, f"{osv_c[i]}", ha="center", va="bottom", fontsize=7.0, color="#6d28d9", fontweight="bold")

    ax2.set_xticks(ox)
    ax2.set_xticklabels([v.replace("_", "\n", 1) for v in focus_ids], fontsize=7.8)
    ax2.set_ylabel("Điểm H-VRS (số trên cột = số lỗ hổng khớp)")
    ax2.set_ylim(0, 114)
    ax2.set_title("B. DS09 OSV.dev PURL vs. NVD CPE (phát hiện điểm mù CPE & distro)")
    ax2.grid(axis="y", alpha=0.6)
    ax2.legend(loc="lower left", fontsize=8.0, frameon=True)

    fig.suptitle(
        "Đối chứng Thực nghiệm Ngoài mẫu: CISA KEV Ground Truth (DS08) & OSV.dev PURL (DS09)",
        fontsize=12.5,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(CHARTS_DIR / "P7_C04_ground_truth_kev_and_osv_validation.png", dpi=300)
    plt.close(fig)


def plot_p7_c05(data: dict[str, Any]) -> None:
    temp = data["ds10_temporal_snapshots"]
    snaps = temp["snapshots"]
    traj = {t["vendor_id"]: t for t in temp["trajectories"]}

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15.0, 6.0), dpi=300)

    # Panel A: Multi-year trajectories T1 -> T2 -> T3
    t_x = [0, 1, 2]
    t_lbls = ["T1: 2024-12-06\n(73 CVEs)", "T2: 2025-12-06\n(117 CVEs)", "T3: 2026-12-06\n(397 CVEs)"]
    mean_hv = [snaps["T1_2024_12_06"]["mean_hvrs"], snaps["T2_2025_12_06"]["mean_hvrs"], snaps["T3_2026_12_06"]["mean_hvrs"]]
    mean_b0 = [snaps["T1_2024_12_06"]["mean_b0"], snaps["T2_2025_12_06"]["mean_b0"], snaps["T3_2026_12_06"]["mean_b0"]]

    ax1.plot(t_x, mean_hv, marker="o", linewidth=2.6, color="#0284c7", label="Trung bình 20 vendors — H-VRS")
    ax1.plot(t_x, mean_b0, marker="^", linewidth=2.2, linestyle="--", color="#64748b", label="Trung bình 20 vendors — B0_CVSS_Sum")

    case_styles = [
        ("v07_mysql", "#dc2626", "v07_mysql"),
        ("v17_node_slim", "#7c3aed", "v17_node_slim"),
        ("v18_golang_alpine", "#d97706", "v18_golang_alpine"),
        ("v19_temurin_jre", "#059669", "v19_temurin_jre"),
    ]
    for vid, col, lbl in case_styles:
        r = traj[vid]
        ys = [r["T1_score"], r["T2_score"], r["T3_score"]]
        ax1.plot(t_x, ys, marker=".", linewidth=1.6, alpha=0.85, color=col, label=f"{lbl} ({r['delta_T1_to_T3']:+.1f})")

    ax1.set_xticks(t_x)
    ax1.set_xticklabels(t_lbls, fontsize=8.8)
    ax1.set_ylabel("Điểm an toàn (0–100)")
    ax1.set_ylim(38, 105)
    ax1.set_title(f"A. DS10 Dịch chuyển theo thời gian (ρ T1→T3 = {temp['spearman_T1_vs_T3']:.3f})")
    ax1.grid(True, alpha=0.55)
    ax1.legend(loc="lower left", fontsize=7.6, frameon=True)

    # Panel B: Scalability across datasets (packages vs wall seconds & RSS MB)
    ds_list = list(data["datasets"])
    pts = [
        (d["dedup_packages_total"], d["performance"]["wall_seconds"], d["performance"]["process_rss_mb"], d["short_label"])
        for d in ds_list
    ]
    comb = data["combined_57_sample_benchmark"]
    pts.append((comb["total_dedup_packages"], comb["wall_seconds"], comb["process_rss_mb"], "Tổng 57 mẫu"))
    pts.sort(key=lambda t: t[0])

    px = np.array([p[0] for p in pts], dtype=float)
    pt = np.array([p[1] for p in pts], dtype=float)
    pr = np.array([p[2] for p in pts], dtype=float)

    ax2.scatter(px, pt, color="#0284c7", s=56, zorder=4, label="Thời gian thực thi (giây)")
    m, c = np.polyfit(px, pt, 1)
    xg = np.linspace(0, px.max() * 1.05, 100)
    ax2.plot(xg, m * xg + c, color="#0284c7", linestyle="--", linewidth=1.6, label=f"Hồi quy: {m * 1000:.2f} ms/gói")

    for x_v, y_v, _, lbl in pts:
        if x_v == comb["total_dedup_packages"]:
            ax2.annotate(lbl, (x_v, y_v), xytext=(-68, 8), textcoords="offset points", fontsize=7.6, fontweight="bold", color="#0f172a")
        elif x_v == 65:
            ax2.annotate(
                lbl,
                (x_v, y_v),
                xytext=(-2, 34),
                textcoords="offset points",
                fontsize=7.5,
                color="#0f172a",
                arrowprops=dict(arrowstyle="-", color="#64748b", lw=0.7),
            )
        elif x_v in (3614, 2542):
            ax2.annotate(lbl, (x_v, y_v), xytext=(6, 5), textcoords="offset points", fontsize=7.5, color="#0f172a")

    ax2_r = ax2.twinx()
    ax2_r.plot(px, pr, color="#dc2626", marker="s", markersize=4.5, linewidth=1.4, alpha=0.75, label="RSS bộ nhớ (MB)")
    ax2_r.set_ylabel("Process RSS (MB)", color="#dc2626")
    ax2_r.set_ylim(0, 350)

    ax2.set_xlabel("Tổng số gói SBOM đã loại trùng trong mỗi đợt chạy")
    ax2.set_ylabel("Thời gian chạy đầu-cuối (giây)", color="#0284c7")
    ax2.set_xlim(-600, px.max() * 1.12)
    ax2.set_ylim(0, max(pt) * 1.18)
    ax2.set_title("B. Chi phí mở rộng thời gian & RAM tới 57 mẫu (13,830 gói)")
    ax2.grid(True, alpha=0.55)
    lines1, lbl1 = ax2.get_legend_handles_labels()
    lines2, lbl2 = ax2_r.get_legend_handles_labels()
    ax2.legend(lines1 + lines2, lbl1 + lbl2, loc="upper left", fontsize=7.8, frameon=True)

    fig.suptitle(
        "Độ nhạy Trôi theo Thời gian (2024–2026) & Đường cong Khả năng Mở rộng (13,830 gói)",
        fontsize=12.5,
        fontweight="bold",
        y=0.98,
    )
    fig.tight_layout(rect=[0, 0, 1, 0.94])
    fig.savefig(CHARTS_DIR / "P7_C05_temporal_drift_and_scalability.png", dpi=300)
    plt.close(fig)


def main() -> int:
    setup_style()
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)
    data = json.loads(SUMMARY_PATH.read_text(encoding="utf-8"))

    plot_p7_c01(data)
    plot_p7_c02(data)
    plot_p7_c03(data)
    plot_p7_c04(data)
    plot_p7_c05(data)
    print("Generated 5 Phase 7 300-DPI charts in evidence/charts/P7_C01..C05.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
