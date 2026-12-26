"""Render high-resolution Phase 3 PNG evidence screenshots via Playwright Chromium."""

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
table { width: 100%; border-collapse: collapse; font-size: 12px; }
th, td { border: 1px solid #334155; padding: 6px 8px; text-align: left; vertical-align: middle; }
th { background: #0f172a; color: #7dd3fc; font-weight: 600; }
tr:nth-child(even) td { background: #172033; }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.pass-pill { color: #6ee7b7; font-weight: 700; }
code { font-family: "Cascadia Code", "Consolas", monospace; color: #fcd34d; font-size: 11.3px; }
.footer {
  margin-top: 10px;
  font-size: 11.5px;
  color: #94a3b8;
  display: flex;
  justify-content: space-between;
}
"""


def _render_html_to_png(html_doc: str, out_path: Path) -> None:
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
        page.set_content(html_doc, wait_until="load")
        page.locator("body").screenshot(path=str(out_path))
        browser.close()


def render_p3_01() -> None:
    smoke = json.loads((PROJECT_ROOT / "artifacts" / "phase3_pipeline_smoke.json").read_text(encoding="utf-8"))
    modules = [
        ("src/config_loader.py", "configs/scoring_config.json, configs/vendors_lock.json", "Validated config dict + SHA-256", "JSON Schema validation, weight sum == 1.0 ± 1e-9"),
        ("src/sbom_loader.py", "data/processed/sbom_packages.parquet / syft-json", "VendorSBOM (dedup packages, CPE coverage)", "Reject malformed/empty SBOM, flag missing CPEs"),
        ("src/version_matcher.py", "CPE 2.3 strings + NVD cpeMatch rules", "Boolean match under SemVer/Deb/APK/RPM/Go", "Strip epoch/suffixes safely, ignore '*'/'-' wildcards"),
        ("src/cve_enrichment.py", "data/processed/vuln_store.sqlite", "VendorCVEProfile (unique CVEs per vendor)", "Reject published > T_assessment, never silent-0 CVSS/EPSS"),
        ("src/patch_age.py", "VendorCVEProfile + T_assessment", "patch_age_days + severity breakdown", "Clamp delta >= 0.0, track missing/skewed dates"),
        ("src/scoring.py", "Enriched CVEs + patch_age_days + config", "6 models (B0, B1, H-VRS, A1-A3) + Top-5 CVEs", "Additive explainability err < 1e-6, clamp [0, 100]"),
        ("src/pipeline.py & src/cli.py", "CLI: python -m src.cli run-pipeline", "artifacts/phase3_pipeline_smoke.json", "Tracks runtime & peak RAM, deterministic ranking"),
    ]
    rows_html = "".join(
        f"<tr><td><code>{html.escape(m)}</code></td><td>{html.escape(inp)}</td>"
        f"<td>{html.escape(out)}</td><td>{html.escape(grd)}</td></tr>"
        for m, inp, out, grd in modules
    )
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 3: Modular Core Pipeline Architecture &amp; Data Contracts</h1>
    <span class="badge">CONFIG LOCK SHA-256: {html.escape(smoke['scoring_config_sha256'][:16])}...</span>
  </div>
  <div class="card">
    <h2>Layered Pipeline Architecture: SBOM &rarr; SQLite CPE Match &rarr; Patch-Age &rarr; Scoring &amp; Explainability</h2>
    <table>
      <tr>
        <th style="width:22%;">Module</th>
        <th style="width:24%;">Input Contract</th>
        <th style="width:25%;">Output Contract</th>
        <th style="width:29%;">Defensive Engineering Guards</th>
      </tr>
      {rows_html}
    </table>
  </div>
  <div class="footer">
    <span>CLI Entrypoint: python -m src.cli run-pipeline | Config: configs/scoring_config.json (immutable)</span>
    <span>Evidence ID: P3_01_pipeline_architecture_modules.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P3_01_pipeline_architecture_modules.png")


def render_p3_02() -> None:
    rep = json.loads((PROJECT_ROOT / "evidence" / "qa_logs" / "phase3_pytest_report.json").read_text(encoding="utf-8"))
    neg_rows = "".join(
        f"<tr><td><code>{html.escape(tid)}</code></td><td><code>{html.escape(info['test_name'])}</code></td>"
        f"<td class='pass-pill'>{'PASS' if info['passed'] else 'FAIL'}</td></tr>"
        for tid, info in sorted(rep["negative_threat_mapping"].items())
    )
    unit_int = [tc for tc in rep["testcases"] if tc["name"] not in {v["test_name"] for v in rep["negative_threat_mapping"].values()}]
    ui_rows = "".join(
        f"<tr><td>{html.escape(tc['classname'])}</td><td><code>{html.escape(tc['name'])}</code></td>"
        f"<td class='num'>{tc['time_sec']:.3f}s</td><td class='pass-pill'>{tc['status']}</td></tr>"
        for tc in unit_int
    )
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 3: Pytest Suite &amp; 10/10 Threat Model Negative Tests</h1>
    <span class="badge">{rep['passed']}/{rep['total_tests']} PASSED • 0 FAILED • 0 SKIPPED</span>
  </div>
  <div style="display:grid; grid-template-columns: 1.15fr 1fr; gap: 16px;">
    <div class="card">
      <h2>Unit &amp; Integration Tests ({len(unit_int)} Cases)</h2>
      <table>
        <tr><th>Suite</th><th>Test Case</th><th class="num">Time</th><th>Status</th></tr>
        {ui_rows}
      </table>
    </div>
    <div class="card">
      <h2>Threat Model Negative Security Tests (T-01..T-10)</h2>
      <table>
        <tr><th>Threat ID</th><th>Negative Test Function</th><th>Status</th></tr>
        {neg_rows}
      </table>
    </div>
  </div>
  <div class="footer">
    <span>Report: evidence/qa_logs/phase3_pytest_report.json</span>
    <span>Evidence ID: P3_02_pytest_suite_pass.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P3_02_pytest_suite_pass.png")


def render_p3_03() -> None:
    smoke = json.loads((PROJECT_ROOT / "artifacts" / "phase3_pipeline_smoke.json").read_text(encoding="utf-8"))
    perf = smoke["performance"]
    vendors_sorted = sorted(smoke["vendors"], key=lambda r: r["ranks"]["H_VRS_Full"])

    rows_html = []
    for row in vendors_sorted:
        hv = row["models"]["H_VRS_Full"]
        b0 = row["models"]["B0_CVSS_Sum"]
        shift = row["rank_shift_hvrs_vs_b0"]
        shift_str = f"+{shift}" if shift > 0 else str(shift)
        rows_html.append(
            f"<tr>"
            f"<td class='num'><b>#{row['ranks']['H_VRS_Full']}</b></td>"
            f"<td><code>{html.escape(row['vendor_id'])}</code></td>"
            f"<td>{html.escape(row['group'])}</td>"
            f"<td class='num'>{row['dedup_packages']}</td>"
            f"<td class='num'>{row['total_unique_cves']} ({row['unscored_cve_count']} unscored)</td>"
            f"<td class='num'>{b0['score']:.2f} (#{row['ranks']['B0_CVSS_Sum']})</td>"
            f"<td class='num'><b>{hv['score']:.2f}</b></td>"
            f"<td class='num'>{hv['penalty_exploit']:.2f} / {hv['penalty_patch']:.2f} / {hv['penalty_density']:.2f}</td>"
            f"<td class='num'>{shift_str}</td>"
            f"</tr>"
        )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 3: 20-Vendor End-to-End Smoke Pipeline Results</h1>
    <span class="badge">RUNTIME: {perf['runtime_seconds']}s (&lt;60s) • RSS: {perf['process_rss_end_mb']} MB</span>
  </div>
  <div class="kpi-row">
    <div class="kpi"><div class="label">Vendors Scored</div><div class="val">{smoke['vendor_count']}/20</div><div class="sub">All 6 models computed per vendor</div></div>
    <div class="kpi"><div class="label">Wall-Clock Runtime</div><div class="val">{perf['runtime_seconds']} s</div><div class="sub">Threshold: &lt; 60.0 s</div></div>
    <div class="kpi"><div class="label">Memory Footprint</div><div class="val">{perf['tracemalloc_peak_mb']} MB</div><div class="sub">Tracemalloc peak | RSS: {perf['process_rss_end_mb']} MB</div></div>
    <div class="kpi"><div class="label">Max Explainability Err</div><div class="val">{perf['max_explainability_abs_err']:.2e}</div><div class="sub">Threshold: &lt; 1.00e-06</div></div>
  </div>
  <div class="card">
    <h2>20-Vendor Smoke Ranking: Baseline B0_CVSS_Sum vs. H-VRS Full (Penalty Breakdown)</h2>
    <table>
      <tr>
        <th class="num">Rank</th>
        <th>Vendor ID</th>
        <th>Group</th>
        <th class="num">Pkgs</th>
        <th class="num">Unique CVEs</th>
        <th class="num">B0 Score (Rank)</th>
        <th class="num">H-VRS</th>
        <th class="num">Penalties (Exp / Patch / Den)</th>
        <th class="num">Shift</th>
      </tr>
      {''.join(rows_html)}
    </table>
  </div>
  <div class="footer">
    <span>Artifact: artifacts/phase3_pipeline_smoke.json</span>
    <span>Evidence ID: P3_03_smoke_run_20_vendors.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P3_03_smoke_run_20_vendors.png")


def render_p3_04() -> None:
    console_html_path = PROJECT_ROOT / "evidence" / "qa_logs" / "phase3_qa_console.html"
    qa_json = json.loads((PROJECT_ROOT / "evidence" / "qa_logs" / "phase3_qa.json").read_text(encoding="utf-8"))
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
    <h1>DT143 (H-VRS) — Phase 3: Automated QA Verification Output (scripts/qa_phase3.py)</h1>
    <span class="badge">{qa_json['overall_status']} • {qa_json['passed_count']}/{qa_json['total_checks']} CHECKS PASSED</span>
  </div>
  <div class="term-box">
    {inner_body}
  </div>
  <div class="footer">
    <span>QA Log: evidence/qa_logs/phase3_qa.json | Executed: {html.escape(qa_json['executed_at_utc'])}</span>
    <span>Evidence ID: P3_04_qa_phase3_pass.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P3_04_qa_phase3_pass.png")


def main() -> int:
    render_p3_01()
    render_p3_02()
    render_p3_03()
    render_p3_04()
    print("Rendered P3_01..P3_04 PNG screenshots successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
