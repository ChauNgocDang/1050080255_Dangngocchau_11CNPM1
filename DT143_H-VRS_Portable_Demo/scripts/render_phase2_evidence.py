"""Render high-resolution Phase 2 PNG evidence screenshots via Playwright Chromium."""

from __future__ import annotations

import html
import json
import re
from pathlib import Path

from playwright.sync_api import sync_playwright

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCREENSHOTS_DIR = PROJECT_ROOT / "evidence" / "screenshots"

BASE_CSS = """
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 26px 32px;
  font-family: "Segoe UI", "Inter", system-ui, -apple-system, sans-serif;
  background: #0f172a;
  color: #e2e8f0;
  width: 1440px;
}
.header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  border-bottom: 2px solid #334155;
  padding-bottom: 12px;
  margin-bottom: 18px;
}
.header h1 { margin: 0; font-size: 21px; color: #38bdf8; }
.badge {
  background: #064e3b;
  color: #6ee7b7;
  border: 1px solid #10b981;
  padding: 5px 12px;
  border-radius: 999px;
  font-size: 12.5px;
  font-weight: 600;
}
.kpi-row {
  display: grid;
  grid-template-columns: repeat(4, 1fr);
  gap: 14px;
  margin-bottom: 16px;
}
.kpi {
  background: #1e293b;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 12px 16px;
}
.kpi .label { font-size: 11.5px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; }
.kpi .val { font-size: 22px; font-weight: 700; color: #38bdf8; margin-top: 4px; }
.kpi .sub { font-size: 11.5px; color: #cbd5e1; margin-top: 2px; }
.card {
  background: #1e293b;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 14px 16px;
  margin-bottom: 16px;
}
.card h2 {
  margin: 0 0 10px 0;
  font-size: 14px;
  text-transform: uppercase;
  letter-spacing: 0.6px;
  color: #93c5fd;
  border-bottom: 1px solid #334155;
  padding-bottom: 6px;
}
table { width: 100%; border-collapse: collapse; font-size: 12.2px; }
th, td { border: 1px solid #334155; padding: 6.5px 9px; text-align: left; vertical-align: top; }
th { background: #0f172a; color: #7dd3fc; font-weight: 600; }
tr:nth-child(even) td { background: #172033; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
code { font-family: "Cascadia Code", "Consolas", monospace; color: #fcd34d; font-size: 11.5px; }
.formula-box {
  background: #0b1120;
  border: 1px solid #334155;
  border-radius: 8px;
  padding: 12px 14px;
  font-family: "Cascadia Code", "Consolas", monospace;
  font-size: 12.5px;
  line-height: 1.55;
  color: #e2e8f0;
}
.footer {
  margin-top: 10px;
  font-size: 11.5px;
  color: #94a3b8;
  display: flex;
  justify-content: space-between;
}
"""


def _render_html_to_png(html_doc: str, out_path: Path, wait_mermaid: bool = False) -> None:
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
        page.set_content(html_doc, wait_until="networkidle" if wait_mermaid else "load")
        if wait_mermaid:
            page.wait_for_selector(".mermaid svg", timeout=20000)
        page.locator("body").screenshot(path=str(out_path))
        browser.close()


def render_p2_01() -> None:
    eda = json.loads((PROJECT_ROOT / "artifacts" / "eda_report.json").read_text(encoding="utf-8"))
    cves = eda["cve_epss_eda"]
    fp = cves["false_penalization_zone"]
    ep = cves["epss_distribution"]
    tmp = cves["temporal_exposure_audit"]
    sb = eda["sbom_eda"]
    skew = sb["vendor_size_skew"]
    probe = sb["dry_run_cpe_key_probe"]

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 2: Quantitative EDA Findings Summary (SQLite + Parquet)</h1>
    <span class="badge">0 TEMPORAL LEAKAGE • {fp['high_crit_with_epss_lt_0_05_pct_of_high_crit']}% HIGH/CRIT IN FP ZONE</span>
  </div>
  <div class="kpi-row">
    <div class="kpi"><div class="label">False Penalization Zone</div><div class="val">{fp['high_crit_with_epss_lt_0_05_count']:,} CVEs</div><div class="sub">{fp['high_crit_with_epss_lt_0_05_pct_of_high_crit']}% of High/Crit have EPSS &lt; 0.05</div></div>
    <div class="kpi"><div class="label">EPSS Tail Skew</div><div class="val">p50 = {ep['p50_median']}</div><div class="sub">{ep['lt_0_01_pct']}% &lt; 0.01 | only {ep['gte_0_10_pct']}% &ge; 0.10</div></div>
    <div class="kpi"><div class="label">Vendor Package Skew</div><div class="val">{skew['max_to_min_ratio']}x Ratio</div><div class="sub">{skew['min_vendor']} (11) vs {skew['max_vendor']} (785)</div></div>
    <div class="kpi"><div class="label">Temporal Leakage</div><div class="val">{tmp['future_published_leakage_count']} CVEs</div><div class="sub">All published &le; T_assessment (2026-12-06)</div></div>
  </div>
  <div style="display:grid; grid-template-columns: 1.15fr 1fr; gap: 16px;">
    <div class="card">
      <h2>1. CVSS Imbalance, EPSS Quantiles &amp; Exposure Age</h2>
      <table>
        <tr><th>EDA Metric</th><th class="num">Observed Value</th><th>Design Implication</th></tr>
        <tr><td>Critical (&ge;9.0) / High (7.0-8.9)</td><td class="num">{cves['cvss_severity_counts']['Critical (9.0-10.0)']:,} / {cves['cvss_severity_counts']['High (7.0-8.9)']:,}</td><td>51.45% of active CVEs are High/Critical</td></tr>
        <tr><td>Medium (4.0-6.9) / Low (&lt;4.0)</td><td class="num">{cves['cvss_severity_counts']['Medium (4.0-6.9)']:,} / {cves['cvss_severity_counts']['Low (0.0-3.9)']:,}</td><td>Strong mid/high severity concentration</td></tr>
        <tr><td>Missing CVSS (97.9% in 2025-26)</td><td class="num">{cves['cvss_severity_counts']['Missing']:,} ({cves['cvss_severity_pct']['Missing']}%)</td><td>Tracked via <code>unscored_cve_count/ratio</code></td></tr>
        <tr><td>High/Crit with EPSS &lt; 0.01</td><td class="num">{fp['high_crit_with_epss_lt_0_01_count']:,} ({fp['high_crit_with_epss_lt_0_01_pct_of_high_crit']}%)</td><td>Justifies CVSS &times; EPSS weighting (RQ1)</td></tr>
        <tr><td>EPSS Priors (Crit/High/Med/Low)</td><td class="num">0.0108 / 0.0056 / 0.0039 / 0.0027</td><td>Conservative fallback for missing EPSS</td></tr>
        <tr><td>Exposure Age (Median / Mean)</td><td class="num">{tmp['age_days_median']}d / {tmp['age_days_mean']}d</td><td>33.1% &le; 365d &rarr; locks <code>tau = 365d</code></td></tr>
      </table>
    </div>
    <div class="card">
      <h2>2. CPE Gaps &amp; Dry-Run NVD Key Coverage Probe</h2>
      <table>
        <tr><th>SBOM / CPE Metric</th><th class="num">Observed Value</th><th>Notes</th></tr>
        <tr><td>Packages Without CPE</td><td class="num">{sb['cpe_gaps']['total_packages_without_cpe']} / {skew['dedup_packages_total']:,} ({sb['cpe_gaps']['missing_cpe_pct']}%)</td><td>100% are <code>go-module</code> (e.g. <code>cmd/*</code>)</td></tr>
        <tr><td>Outlier: v18_golang_alpine</td><td class="num">19 / 38 (50.0%)</td><td>Go toolchain sub-packages lack CPE</td></tr>
        <tr><td>Unique SBOM (vendor, product)</td><td class="num">{probe['unique_sbom_vendor_product_pairs']:,}</td><td>Probed against {probe['unique_nvd_vendor_product_pairs']:,} NVD pairs</td></tr>
        <tr><td>(vendor, product) Key Hits</td><td class="num">{probe['matched_vendor_product_pairs']} ({probe['pair_overlap_pct']}%)</td><td>Covers {probe['packages_with_nvd_key_hit']}/{probe['cpe_bearing_packages_total']} CPE pkgs ({probe['package_key_hit_pct']}%)</td></tr>
        <tr><td>Key Hit: binary / python / apk</td><td class="num">82.35% / 36.36% / 18.95%</td><td>deb=1.19%, go-module=7.18%, npm=9.27%</td></tr>
      </table>
    </div>
  </div>
  <div class="footer">
    <span>Source: artifacts/eda_report.json &amp; docs/eda_summary.md</span>
    <span>Evidence ID: P2_01_eda_findings_summary.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P2_01_eda_findings_summary.png")


def _md_inline_to_html(text: str) -> str:
    replacements = {
        r"$\ln(1 + N_{\text{pkg}})$": "ln(1 + N_pkg)",
        r"$N_{\text{pkg}}$": "N_pkg",
        r"$N_{\text{pkg}} = 0$": "N_pkg = 0",
        r"$\max(N_{\text{pkg}}, 1)$": "max(N_pkg, 1)",
        r"$\Delta t = \max(0, \Delta t)$": "Δt = max(0, Δt)",
        r"$\Delta t < 0$": "Δt < 0",
        r"$\sum w_i = 1.0 \pm 10^{-9}$": "Σ w_i = 1.0 ± 1e-9",
        r"$\tau, w_1, w_2, w_3$": "τ, w_1, w_2, w_3",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    escaped = html.escape(text)
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"\*(.+?)\*", r"<em>\1</em>", escaped)
    escaped = re.sub(r"`(.+?)`", r"<code>\1</code>", escaped)
    return escaped


def render_p2_02() -> None:
    tm_text = (PROJECT_ROOT / "docs" / "threat_model.md").read_text(encoding="utf-8")
    m_diag = re.search(r"```mermaid\s*(.*?)\s*```", tm_text, flags=re.DOTALL)
    mermaid_code = m_diag.group(1) if m_diag else "flowchart LR\nA-->B"

    rows = re.findall(
        r"^\|\s*\*\*(T-\d+)\*\*\s*\|\s*\*\*(.*?)\*\*\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*`(.*?)`\s*\|$",
        tm_text,
        flags=re.MULTILINE,
    )[:8]
    rows_html = "".join(
        f"<tr><td><code>{html.escape(tid)}</code></td><td>{html.escape(stride)}</td>"
        f"<td>{_md_inline_to_html(zone)}</td><td>{_md_inline_to_html(desc)}</td>"
        f"<td>{_md_inline_to_html(mit)}</td><td><code>{html.escape(tst)}</code></td></tr>"
        for tid, stride, zone, desc, _, mit, tst in rows
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="vi">
<head>
<meta charset="utf-8">
<style>
{BASE_CSS}
.mermaid-wrap {{
  background: #ffffff;
  border-radius: 8px;
  padding: 12px;
  text-align: center;
}}
</style>
<script src="https://cdn.jsdelivr.net/npm/mermaid@11/dist/mermaid.min.js"></script>
<script>mermaid.initialize({{ startOnLoad: true, theme: 'default', securityLevel: 'loose' }});</script>
</head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 2: Threat Model, 4 Trust Boundaries &amp; STRIDE Mitigations</h1>
    <span class="badge">4 TRUST ZONES • 10 THREATS MAPPED TO NEGATIVE TESTS</span>
  </div>
  <div class="card">
    <h2>System Data Flow &amp; Trust Boundary Architecture (Mermaid)</h2>
    <div class="mermaid-wrap">
      <div class="mermaid">
{mermaid_code}
      </div>
    </div>
  </div>
  <div class="card">
    <h2>Key Threat Matrix Summary (First 8 of 10 STRIDE / Data-Security Threats in docs/threat_model.md)</h2>
    <table>
      <tr>
        <th style="width:6%;">ID</th>
        <th style="width:13%;">STRIDE</th>
        <th style="width:12%;">Zone</th>
        <th style="width:28%;">Threat Scenario</th>
        <th style="width:27%;">Architectural Mitigation</th>
        <th style="width:14%;">Negative Test</th>
      </tr>
      {rows_html}
    </table>
  </div>
  <div class="footer">
    <span>Source: docs/threat_model.md</span>
    <span>Evidence ID: P2_02_threat_model_trust_boundary.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P2_02_threat_model_trust_boundary.png", wait_mermaid=True)


def render_p2_03() -> None:
    cfg = json.loads((PROJECT_ROOT / "configs" / "scoring_config.json").read_text(encoding="utf-8"))
    w = cfg["weights"]
    hp = cfg["hvrs_parameters"]
    crit = cfg["pre_registered_success_criteria"]

    ab_rows = "".join(
        f"<tr><td><code>{html.escape(k)}</code></td><td>{html.escape(v['description'])}</td>"
        f"<td class='num'>{v['w1_exploit']:.4f}</td><td class='num'>{v['w2_patch_age']:.4f}</td>"
        f"<td class='num'>{v['w3_density']:.4f}</td><td class='num'>1.0000</td></tr>"
        for k, v in cfg["ablation_variants"].items()
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 2: Locked Mathematical Design, Ablation Matrix &amp; Success Criteria</h1>
    <span class="badge">PRE-REGISTERED LOCK: configs/scoring_config.json • NO POST-HOC TUNING</span>
  </div>
  <div class="card">
    <h2>1. Baseline vs. Hierarchical Vendor Risk Scoring (H-VRS, 0–100 Higher = Safer)</h2>
    <div class="formula-box">
      <b>Baseline B0_CVSS_Sum:</b>  B0(v) = 100 * exp( - sum_{'{c in U(v)}'} (CVSS(c)/10) / {hp['baseline_sum_saturation_k']} )   |   <b>B1_CVSS_Mean:</b>  100 * (1 - mean(CVSS)/10)<br>
      <b>H-VRS (Full):</b>         H-VRS(v) = 100 * (1 - [ w1*D_exploit(v) + w2*D_patch(v) + w3*D_density(v) ]),   S(v) = ln(1 + max(N_pkg, 1))<br>
      &nbsp;&nbsp;&bull; <b>D_exploit(v)</b> = 1 - exp( - [ sum (CVSS/10)*EPSS_eff / S(v) ] / {hp['exploit_saturation_k']} )   (w1 = {w['w1_exploit']})<br>
      &nbsp;&nbsp;&bull; <b>D_patch(v)</b>   = 1 - exp( - [ sum (CVSS/10)*(0.25 + 0.75*EPSS_eff)*(1 - exp(-age/{hp['patch_age_tau_days']})) / S(v) ] / {hp['patch_saturation_k']} )   (w2 = {w['w2_patch_age']})<br>
      &nbsp;&nbsp;&bull; <b>D_density(v)</b> = 1 - exp( - [ (N_vuln_pkgs / max(N_pkg, 1)) ] / {hp['density_saturation_k']} )   (w3 = {w['w3_density']})
    </div>
  </div>
  <div style="display:grid; grid-template-columns: 1.25fr 1fr; gap: 16px;">
    <div class="card">
      <h2>2. Locked Ablation Variants (Weights Sum = 1.0)</h2>
      <table>
        <tr><th>Variant</th><th>Modification</th><th class="num">w1</th><th class="num">w2</th><th class="num">w3</th><th class="num">Sum</th></tr>
        <tr><td><code>H_VRS_Full</code></td><td>Full 3-pillar hierarchical model</td><td class="num">{w['w1_exploit']:.4f}</td><td class="num">{w['w2_patch_age']:.4f}</td><td class="num">{w['w3_density']:.4f}</td><td class="num">1.0000</td></tr>
        {ab_rows}
      </table>
    </div>
    <div class="card">
      <h2>3. Pre-Registered Success Criteria (Phase 4 Gate)</h2>
      <table>
        <tr><th>Criterion</th><th class="num">Locked Threshold</th></tr>
        <tr><td>Ranking Stability (Spearman &rho;)</td><td class="num">&ge; {crit['spearman_rho_min']} (5 seeds: {cfg['random_seeds']})</td></tr>
        <tr><td>Ranking Stability (Kendall &tau;)</td><td class="num">&ge; {crit['kendall_tau_min']} (&Delta;w = &plusmn;{cfg['sensitivity_perturbation']['weight_delta']})</td></tr>
        <tr><td>False Penalization Reduction</td><td class="num">p &lt; {crit['false_penalization_p_value_max']} vs. B0_CVSS_Sum</td></tr>
        <tr><td>Additive Explainability Error</td><td class="num">&lt; {crit['explainability_max_abs_err']}</td></tr>
        <tr><td>Runtime &amp; Peak Memory</td><td class="num">&lt; {crit['max_runtime_seconds']}s | &lt; {crit['max_peak_ram_mb']} MB RAM</td></tr>
      </table>
    </div>
  </div>
  <div class="footer">
    <span>Config: configs/scoring_config.json | Spec: docs/design_spec.md</span>
    <span>Evidence ID: P2_03_hvrs_design_and_criteria.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P2_03_hvrs_design_and_criteria.png")


def render_p2_04() -> None:
    console_html_path = PROJECT_ROOT / "evidence" / "qa_logs" / "phase2_qa_console.html"
    qa_json = json.loads((PROJECT_ROOT / "evidence" / "qa_logs" / "phase2_qa.json").read_text(encoding="utf-8"))
    raw_html = console_html_path.read_text(encoding="utf-8")
    body_match = re.search(r"<body[^>]*>(.*)</body>", raw_html, flags=re.DOTALL | re.IGNORECASE)
    inner_body = body_match.group(1) if body_match else raw_html
    style_match = re.search(r"<style[^>]*>(.*?)</style>", raw_html, flags=re.DOTALL | re.IGNORECASE)
    rich_style = style_match.group(1) if style_match else ""

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<style>
{rich_style}
{BASE_CSS}
.term-box {{
  background: #0b1120;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 20px 24px;
}}
.term-box pre {{
  font-size: 13px;
  line-height: 1.45;
  color: #e2e8f0;
  background: transparent;
}}
</style>
</head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 2: Automated QA Verification Output (scripts/qa_phase2.py)</h1>
    <span class="badge">{qa_json['overall_status']} • {qa_json['passed_count']}/{qa_json['total_checks']} CHECKS PASSED</span>
  </div>
  <div class="term-box">
    {inner_body}
  </div>
  <div class="footer">
    <span>QA Log: evidence/qa_logs/phase2_qa.json | Executed: {html.escape(qa_json['executed_at_utc'])}</span>
    <span>Evidence ID: P2_04_qa_phase2_pass.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P2_04_qa_phase2_pass.png")


def main() -> int:
    render_p2_01()
    render_p2_02()
    render_p2_03()
    render_p2_04()
    print("Rendered P2_01..P2_04 PNG screenshots successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
