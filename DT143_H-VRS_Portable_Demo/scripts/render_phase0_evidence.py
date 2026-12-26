"""Render high-resolution Phase 0 PNG evidence screenshots via Playwright Chromium."""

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
  padding: 28px 34px;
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
  padding-bottom: 14px;
  margin-bottom: 20px;
}
.header h1 {
  margin: 0;
  font-size: 22px;
  color: #38bdf8;
  letter-spacing: 0.2px;
}
.badge {
  background: #064e3b;
  color: #6ee7b7;
  border: 1px solid #10b981;
  padding: 5px 12px;
  border-radius: 999px;
  font-size: 13px;
  font-weight: 600;
}
.grid {
  display: grid;
  grid-template-columns: 1fr 1.35fr;
  gap: 20px;
}
.card {
  background: #1e293b;
  border: 1px solid #334155;
  border-radius: 10px;
  padding: 16px 18px;
}
.card h2 {
  margin: 0 0 12px 0;
  font-size: 15px;
  text-transform: uppercase;
  letter-spacing: 0.6px;
  color: #93c5fd;
  border-bottom: 1px solid #334155;
  padding-bottom: 6px;
}
pre {
  margin: 0;
  font-family: "Cascadia Code", "Consolas", monospace;
  font-size: 12.5px;
  line-height: 1.48;
  color: #cbd5e1;
  white-space: pre-wrap;
  word-break: break-word;
}
table {
  width: 100%;
  border-collapse: collapse;
  font-size: 12.8px;
}
th, td {
  border: 1px solid #334155;
  padding: 8px 10px;
  text-align: left;
  vertical-align: top;
}
th {
  background: #0f172a;
  color: #7dd3fc;
  font-weight: 600;
}
tr:nth-child(even) td {
  background: #172033;
}
.kv-table td:first-child {
  width: 34%;
  color: #94a3b8;
  font-weight: 600;
}
.footer {
  margin-top: 16px;
  font-size: 11.5px;
  color: #94a3b8;
  display: flex;
  justify-content: space-between;
}
code {
  font-family: "Cascadia Code", "Consolas", monospace;
  color: #fcd34d;
  font-size: 12px;
}
"""


def _build_repo_tree() -> str:
    lines = ["dt143-vendor-score/"]
    ignore = {".venv", "__pycache__", ".git", ".pytest_cache"}
    for item in sorted(PROJECT_ROOT.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        if item.name in ignore:
            continue
        if item.is_dir():
            lines.append(f"├── {item.name}/")
            children = sorted(item.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
            for idx, ch in enumerate(children):
                if ch.name in ignore:
                    continue
                branch = "└──" if idx == len(children) - 1 else "├──"
                suffix = "/" if ch.is_dir() else ""
                lines.append(f"│   {branch} {ch.name}{suffix}")
                if ch.is_dir():
                    grand = sorted(ch.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
                    for gidx, g in enumerate(grand):
                        gbranch = "└──" if gidx == len(grand) - 1 else "├──"
                        lines.append(f"│   │   {gbranch} {g.name}")
        else:
            lines.append(f"├── {item.name}")
    return "\n".join(lines)


def _render_html_to_png(html_doc: str, out_path: Path) -> None:
    SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
        page.set_content(html_doc, wait_until="load")
        page.locator("body").screenshot(path=str(out_path))
        browser.close()


def render_p0_01() -> None:
    env = json.loads((PROJECT_ROOT / "artifacts" / "env_snapshot.json").read_text(encoding="utf-8"))
    tools = json.loads((PROJECT_ROOT / "configs" / "tools_lock.json").read_text(encoding="utf-8"))
    vendors = json.loads((PROJECT_ROOT / "configs" / "vendors_lock.json").read_text(encoding="utf-8"))
    syft = env["syft"]
    host = env["host"]
    tree_str = html.escape(_build_repo_tree())

    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 0: Repository Structure, Environment Snapshot & Pinned Tooling</h1>
    <span class="badge">GATE 0 ARTIFACT • REPRODUCIBILITY LOCKED</span>
  </div>
  <div class="grid">
    <div class="card">
      <h2>Project Directory Tree</h2>
      <pre>{tree_str}</pre>
    </div>
    <div style="display:flex; flex-direction:column; gap:16px;">
      <div class="card">
        <h2>Hardware & Runtime Snapshot (artifacts/env_snapshot.json)</h2>
        <table class="kv-table">
          <tr><td>UTC Timestamp</td><td><code>{html.escape(env['captured_at_utc'])}</code></td></tr>
          <tr><td>Operating System</td><td>{html.escape(host['os_system'])} {html.escape(host['os_release'])} ({html.escape(host['os_version'])}) — {html.escape(host['architecture'])}</td></tr>
          <tr><td>CPU & Memory</td><td>{host['cpu_physical_cores']} physical / {host['cpu_logical_cores']} logical cores | {host['ram_total_gb']} GB RAM</td></tr>
          <tr><td>Python Environment</td><td>{html.escape(env['python']['implementation'])} {html.escape(env['python']['version'])} (venv={env['python']['in_virtualenv']})</td></tr>
          <tr><td>Docker Engine</td><td>Client {html.escape(env['docker']['client_version'])} / Server {html.escape(env['docker']['server_version'])} ({html.escape(env['docker']['server_os'])}/{html.escape(env['docker']['server_arch'])})</td></tr>
        </table>
      </div>
      <div class="card">
        <h2>Syft Tool Lock (configs/tools_lock.json)</h2>
        <table class="kv-table">
          <tr><td>Execution Mode</td><td>Docker container (no local binary required)</td></tr>
          <tr><td>Pinned Image & Tag</td><td><code>{html.escape(syft['image'])}:{html.escape(syft['tag'])}</code> (Syft v{html.escape(syft['syft_version'])})</td></tr>
          <tr><td>SHA-256 RepoDigest</td><td><code>{html.escape(syft['repo_digest'])}</code></td></tr>
          <tr><td>Build / Schema</td><td>Build {html.escape(syft['build_date'])} | Schema v{html.escape(tools['tools']['syft']['schema_version'])}</td></tr>
        </table>
      </div>
      <div class="card">
        <h2>Vendor Scope Lock (configs/vendors_lock.json)</h2>
        <table class="kv-table">
          <tr><td>Total Sample Images</td><td>{vendors['total_vendors']} public Docker images across {len(vendors['groups'])} functional groups (5/group)</td></tr>
          <tr><td>Functional Groups</td><td><code>web_proxy</code>, <code>databases</code>, <code>infra_observability</code>, <code>language_runtimes</code></td></tr>
        </table>
      </div>
    </div>
  </div>
  <div class="footer">
    <span>Project: DT143 — Multi-Metric Vendor Security Score (H-VRS)</span>
    <span>Evidence ID: P0_01_repo_and_env.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P0_01_repo_and_env.png")


def _md_inline_to_html(text: str) -> str:
    # Replace LaTeX snippets with clean Unicode before escaping HTML
    replacements = {
        r"$\Phi(\Delta t)$": "Φ(Δt)",
        r"$\max(N_{\text{pkg}}, 1)^{\gamma}$": "max(N_pkg, 1)^γ",
        r"$\rho$": "ρ",
        r"$\tau$": "τ",
    }
    for src, dst in replacements.items():
        text = text.replace(src, dst)
    escaped = html.escape(text)
    escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
    escaped = re.sub(r"\*(.+?)\*", r"<em>\1</em>", escaped)
    escaped = re.sub(r"`(.+?)`", r"<code>\1</code>", escaped)
    return escaped


def render_p0_02() -> None:
    rep_text = (PROJECT_ROOT / "docs" / "replication_sheet.md").read_text(encoding="utf-8")
    # Parse the 6 limitation rows directly from docs/replication_sheet.md
    rows = re.findall(
        r"^\|\s*\*\*(\d+)\*\*\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|\s*(.*?)\s*\|$",
        rep_text,
        flags=re.MULTILINE,
    )
    rows_html = "\n".join(
        f"<tr><td style='text-align:center;font-weight:700;color:#38bdf8;'>{html.escape(n)}</td>"
        f"<td>{_md_inline_to_html(lim)}</td><td>{_md_inline_to_html(cite)}</td><td>{_md_inline_to_html(fix)}</td></tr>"
        for n, lim, cite, fix in rows
    )

    html_doc = f"""<!DOCTYPE html>
<html lang="vi">
<head><meta charset="utf-8"><style>{BASE_CSS}</style></head>
<body>
  <div class="header">
    <h1>DT143 (H-VRS) — Phase 0: Reference Paper Replication Sheet (tyaf020)</h1>
    <span class="badge">DOI: 10.1093/cybsec/tyaf020 • 6 LIMITATIONS IDENTIFIED</span>
  </div>
  <div class="card" style="margin-bottom:18px;">
    <h2>Paper Synthesis Summary (Liu et al., Journal of Cybersecurity, 2025)</h2>
    <table>
      <tr>
        <th style="width:20%;">Paper Profile</th>
        <th style="width:26%;">Methodology & Hierarchy</th>
        <th style="width:27%;">CSMPA Dual-Measurement</th>
        <th style="width:27%;">DT143 Selective Replication Scope</th>
      </tr>
      <tr>
        <td><b>Authors:</b> Liu, Shore, Yeoh, Jiang, Zeadally (2025)<br><b>Length:</b> 10 pages<br><b>DOI:</b> <code>10.1093/cybsec/tyaf020</code></td>
        <td><b>Modified Delphi (3 rounds):</b> 12 senior experts (10 in R3), Likert 1–5, consensus IQR &le; 1 &amp; Median &ge; 4.<br><b>36 Processes:</b> 6 Strategic, 11 Tactical, 19 Operational (Baseline / Risk-informed / Enhanced).</td>
        <td><b>Maturity:</b> 6 levels (Non-existent to Optimized), weighted average.<br><b>Effectiveness:</b> SABSA security attributes aggregated bottom-up (Attributes &rarr; Control &rarr; Process).</td>
        <td>Retains hierarchical multi-tier aggregation; replaces manual questionnaires with automated <b>SBOM (Syft) + NVD 2.0 + EPSS + Patch-Age + Density</b> across 20 Docker vendors.</td>
      </tr>
    </table>
  </div>
  <div class="card">
    <h2>Critical Limitations Extracted from tyaf020.pdf &amp; DT143 Technical Mitigations ({len(rows)} Items)</h2>
    <table>
      <tr>
        <th style="width:4%;">#</th>
        <th style="width:32%;">Hạn chế trích từ bài báo gốc</th>
        <th style="width:22%;">Căn cứ PDF (Trang / Mục)</th>
        <th style="width:42%;">Hướng khắc phục trong Đồ án DT143 (H-VRS)</th>
      </tr>
      {rows_html}
    </table>
  </div>
  <div class="footer">
    <span>Source: docs/replication_sheet.md (verified against docs/references/tyaf020.pdf)</span>
    <span>Evidence ID: P0_02_replication_summary.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P0_02_replication_summary.png")


def render_p0_03() -> None:
    console_html_path = PROJECT_ROOT / "evidence" / "qa_logs" / "phase0_qa_console.html"
    qa_json = json.loads((PROJECT_ROOT / "evidence" / "qa_logs" / "phase0_qa.json").read_text(encoding="utf-8"))
    raw_html = console_html_path.read_text(encoding="utf-8")
    # Wrap Rich exported HTML in clean 1440px dark terminal container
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
    <h1>DT143 (H-VRS) — Phase 0: Automated QA Verification Output (scripts/qa_phase0.py)</h1>
    <span class="badge">{qa_json['overall_status']} • {qa_json['passed_count']}/{qa_json['total_checks']} CHECKS PASSED</span>
  </div>
  <div class="term-box">
    {inner_body}
  </div>
  <div class="footer">
    <span>QA Log: evidence/qa_logs/phase0_qa.json | Executed: {html.escape(qa_json['executed_at_utc'])}</span>
    <span>Evidence ID: P0_03_qa_phase0_pass.png</span>
  </div>
</body>
</html>"""
    _render_html_to_png(html_doc, SCREENSHOTS_DIR / "P0_03_qa_phase0_pass.png")


def main() -> int:
    render_p0_01()
    render_p0_02()
    render_p0_03()
    print("Rendered P0_01_repo_and_env.png, P0_02_replication_summary.png, P0_03_qa_phase0_pass.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
