"""Render high-resolution Phase 1 PNG evidence screenshots via Playwright Chromium."""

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
.header h1 {
  margin: 0;
  font-size: 21px;
  color: #38bdf8;
}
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
  margin-bottom: 18px;
}
.kpi {
  background: #1e293b;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 12px 16px;
}
.kpi .label { font-size: 12px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.5px; }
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
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12px;
}
th, td {
  border: 1px solid #334155;
  padding: 6px 8px;
  text-align: left;
  vertical-align: middle;
}
th {
  background: #0f172a;
  color: #7dd3fc;
  font-weight: 600;
}
tr:nth-child(even) td {
  background: #172033;
}
.num { text-align: right; font-variant-numeric: tabular-nums; }
code {
  font-family: "Cascadia Code", "Consolas", monospace;
  color: #fcd34d;
  font-size: 11.3px;
}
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


def render_p1_01() -> None:
    manifest = json.loads((PROJECT_ROOT / "data" / "manifest.json").read_text(encoding="utf-8"))
    sources = manifest["sources"]
    nvd_and_epss_and_store = [s for s in sources if s["category"] != "docker_sbom"]

    rows = []
    for s in nvd_and_epss_and_store:
        size_mb = f"{s['size_bytes'] / (1024*1024):.2f} MB"
        sha_short = s["sha256"][:20] + "..." + s["sha256"][-8:]
        rows.append(
            f"<tr>"
            f"<td><code>{html.escape(s['source_id'])}</code></td>"
            f"<td>{html.escape(s['category'])}</td>"
            f"<td>{html.escape(s['version_or_model'])}</td>"
            f"<td><code>{html.escape(s['file_path'])}</code></td>"
            f"<td class='num'>{size_mb}</td>"
            f"<td><code>{html.escape(sha_short)}</code></td>"
            f"</tr>"
        )

    sbom_count = sum(1 for s in sources if s["category"] == "docker_sbom")
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 1: Data Manifest, Licenses &amp; SHA-256 Integrity Registry</h1>
    <span class="badge">T_assessment: {html.escape(manifest['t_assessment_utc'][:19])}Z • {manifest['total_entries']} ARTIFACTS</span>
  </div>
  <div class="card">
    <h2>NIST NVD JSON 2.0 (2015–2026), FIRST EPSS &amp; Processed Data Store Checksums</h2>
    <table>
      <tr>
        <th>Source ID</th>
        <th>Category</th>
        <th>Version / Model</th>
        <th>Relative File Path</th>
        <th class="num">Size</th>
        <th>SHA-256 (Verified)</th>
      </tr>
      {''.join(rows)}
    </table>
  </div>
  <div class="card">
    <h2>Licensing &amp; Provenance Summary ({sbom_count} Docker SBOMs also catalogued in data/manifest.json)</h2>
    <table>
      <tr><th>Dataset</th><th>Official Source</th><th>License / Terms of Use</th></tr>
      <tr><td>NIST NVD JSON 2.0 (12 annual feeds)</td><td><code>https://nvd.nist.gov/vuln/data-feeds</code></td><td>U.S. Government Work / Public Domain (17 U.S.C. 105); verified against official <code>.meta</code> SHA-256</td></tr>
      <tr><td>FIRST EPSS Daily Scores</td><td><code>https://www.first.org/epss/data</code></td><td>Publicly accessible research/operational dataset under FIRST EPSS terms</td></tr>
      <tr><td>20 Public Container SBOMs</td><td>Docker Hub Official / Verified Repos</td><td>Local offline analysis of open-source images via pinned <code>anchore/syft:v1.57.2</code></td></tr>
    </table>
  </div>
  <div class="footer">
    <span>Manifest: data/manifest.json (Schema Validated via jsonschema)</span>
    <span>Evidence ID: P1_01_data_manifest_checksums.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P1_01_data_manifest_checksums.png")


def render_p1_02() -> None:
    vendors = json.loads((PROJECT_ROOT / "configs" / "vendors_lock.json").read_text(encoding="utf-8"))["vendors"]
    quality = json.loads((PROJECT_ROOT / "artifacts" / "data_quality_report.json").read_text(encoding="utf-8"))
    sbom_log = json.loads((PROJECT_ROOT / "data" / "sboms" / "sbom_collection_log.json").read_text(encoding="utf-8"))
    v_map = {v["vendor_id"]: v for v in vendors}
    l_map = {r["vendor_id"]: r for r in sbom_log["records"]}

    rows = []
    for pv in quality["sbom_stats"]["per_vendor"]:
        vid = pv["vendor_id"]
        v = v_map[vid]
        lg = l_map[vid]
        dig_short = v["digest"][:22] + "..."
        eco = ", ".join(f"{k}:{cnt}" for k, cnt in sorted(pv["package_types"].items(), key=lambda x: -x[1])[:3])
        rows.append(
            f"<tr>"
            f"<td><code>{html.escape(vid)}</code></td>"
            f"<td>{html.escape(pv['group'])}</td>"
            f"<td><code>{html.escape(pv['image_ref'])}</code></td>"
            f"<td><code>{html.escape(dig_short)}</code></td>"
            f"<td>{html.escape(lg['scan_method'])}</td>"
            f"<td class='num'>{pv['raw_packages']}</td>"
            f"<td class='num'>{pv['dedup_packages']}</td>"
            f"<td class='num'>{pv['packages_with_cpe']} ({pv['cpe_coverage_pct']}%)</td>"
            f"<td>{html.escape(eco)}</td>"
            f"</tr>"
        )

    sb = quality["sbom_stats"]
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 1: 20 Locked Docker Images &amp; Syft SBOM Inventory</h1>
    <span class="badge">20/20 DIGESTS LOCKED • {sb['dedup_packages_total']:,} DEDUP PACKAGES • {sb['cpe_coverage_pct']}% CPE COVERAGE</span>
  </div>
  <div class="card">
    <h2>Per-Vendor Digest Lock, Syft Scan Method, Package Counts &amp; CPE Coverage</h2>
    <table>
      <tr>
        <th>Vendor ID</th>
        <th>Group</th>
        <th>Image Tag</th>
        <th>SHA-256 Digest</th>
        <th>Syft Method</th>
        <th class="num">Raw Pkgs</th>
        <th class="num">Dedup Pkgs</th>
        <th class="num">With CPE (%)</th>
        <th>Top Ecosystems</th>
      </tr>
      {''.join(rows)}
    </table>
  </div>
  <div class="footer">
    <span>Config: configs/vendors_lock.json | SBOMs: data/sboms/*.syft.json (syft-json)</span>
    <span>Evidence ID: P1_02_sbom_20_vendors.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P1_02_sbom_20_vendors.png")


def render_p1_03() -> None:
    q = json.loads((PROJECT_ROOT / "artifacts" / "data_quality_report.json").read_text(encoding="utf-8"))
    nvd = q["nvd_stats"]
    epss = q["epss_stats"]
    sbom = q["sbom_stats"]

    eco_rows = "".join(
        f"<tr><td><code>{html.escape(k)}</code></td><td class='num'>{v:,}</td>"
        f"<td class='num'>{100.0 * v / sbom['dedup_packages_total']:.2f}%</td></tr>"
        for k, v in sorted(sbom["ecosystem_counts"].items(), key=lambda x: -x[1])
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 1: Data Quality, Deduplication &amp; Leakage Guard Audit</h1>
    <span class="badge">ANTI-LEAKAGE LOCK: T_assessment = {html.escape(q['t_assessment_utc'][:19])}Z</span>
  </div>
  <div class="kpi-row">
    <div class="kpi"><div class="label">Active Unique CVEs</div><div class="val">{nvd['active_unique_cves']:,}</div><div class="sub">From {nvd['raw_cve_records']:,} raw ({nvd['rejected_cve_count']:,} REJECTED removed)</div></div>
    <div class="kpi"><div class="label">CPE Vulnerable Matches</div><div class="val">{nvd['cpe_match_rows']:,}</div><div class="sub">Indexed on (vendor, product) &amp; cve_id</div></div>
    <div class="kpi"><div class="label">FIRST EPSS Scores</div><div class="val">{epss['unique_cves']:,}</div><div class="sub">Model {html.escape(epss['model_version'])} | {html.escape(epss['score_date'][:10])}</div></div>
    <div class="kpi"><div class="label">SBOM Packages (Dedup)</div><div class="val">{sbom['dedup_packages_total']:,}</div><div class="sub">{sbom['duplicates_removed']:,} duplicates removed | {sbom['cpe_coverage_pct']}% CPE</div></div>
  </div>
  <div style="display:grid; grid-template-columns: 1.25fr 1fr; gap: 16px;">
    <div class="card">
      <h2>NVD 2.0 &amp; EPSS Completeness Diagnostics</h2>
      <table>
        <tr><th>Metric</th><th class="num">Count / Value</th><th>Notes</th></tr>
        <tr><td>NVD Feeds Processed</td><td class="num">{nvd['feeds_processed']}</td><td>Annual JSON 2.0 feeds (2015–2026)</td></tr>
        <tr><td>Cross-feed Duplicate CVEs Resolved</td><td class="num">{nvd['duplicate_cves_resolved']:,}</td><td>Retained latest <code>lastModified</code></td></tr>
        <tr><td>Rejected CVEs Excluded</td><td class="num">{nvd['rejected_cve_count']:,}</td><td>Explicitly logged &amp; filtered out</td></tr>
        <tr><td>CVSS v3.1 / v3.0 / v2.0 Breakdown</td><td class="num">{nvd['cvss_v31_count']:,} / {nvd['cvss_v30_count']:,} / {nvd['cvss_v2_count']:,}</td><td>Priority cascade v3.1 &rarr; v3.0 &rarr; v2.0</td></tr>
        <tr><td>CVEs Missing CVSS</td><td class="num">{nvd['missing_cvss_count']:,} ({nvd['missing_cvss_pct']}%)</td><td>Tagged <code>missing</code> (no silent 0)</td></tr>
        <tr><td>Published Date Range</td><td class="num">{html.escape(nvd['published_min'][:10])} &rarr; {html.escape(nvd['published_max'][:10])}</td><td>Bounded by <code>T_assessment</code></td></tr>
        <tr><td>Active CVEs With / Without EPSS</td><td class="num">{epss['cves_with_epss_count']:,} / {epss['cves_missing_epss_count']:,} ({epss['cves_missing_epss_pct']}%)</td><td>Explicitly flagged when unmatched</td></tr>
      </table>
    </div>
    <div class="card">
      <h2>SBOM Package Ecosystem Distribution (20 Vendors)</h2>
      <table>
        <tr><th>Package Type (Syft)</th><th class="num">Count</th><th class="num">Share</th></tr>
        {eco_rows}
      </table>
    </div>
  </div>
  <div class="footer">
    <span>Report: artifacts/data_quality_report.json &amp; docs/data_quality_summary.md</span>
    <span>Evidence ID: P1_03_data_quality_stats.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P1_03_data_quality_stats.png")


def render_p1_04() -> None:
    console_html_path = PROJECT_ROOT / "evidence" / "qa_logs" / "phase1_qa_console.html"
    qa_json = json.loads((PROJECT_ROOT / "evidence" / "qa_logs" / "phase1_qa.json").read_text(encoding="utf-8"))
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
    <h1>DT143 (H-VRS) — Phase 1: Automated QA Verification Output (scripts/qa_phase1.py)</h1>
    <span class="badge">{qa_json['overall_status']} • {qa_json['passed_count']}/{qa_json['total_checks']} CHECKS PASSED</span>
  </div>
  <div class="term-box">
    {inner_body}
  </div>
  <div class="footer">
    <span>QA Log: evidence/qa_logs/phase1_qa.json | Executed: {html.escape(qa_json['executed_at_utc'])}</span>
    <span>Evidence ID: P1_04_qa_phase1_pass.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P1_04_qa_phase1_pass.png")


def main() -> int:
    render_p1_01()
    render_p1_02()
    render_p1_03()
    render_p1_04()
    print("Rendered P1_01..P1_04 PNG screenshots successfully.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
