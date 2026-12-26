"""Phase 6 Final QA Audit Script for DT143 (H-VRS).

Verifies all Phase 0-6 deliverables, immutable config lock, hygiene audit,
clean-room equivalence, full pytest suite, derived CSV schemas, submission zip
integrity (no .env/.venv/vuln_store.sqlite), and Phase 6 screenshot quality.
Renders P6_04_qa_phase6_final_pass.png and writes evidence/qa_logs/phase6_qa.json.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import html
import json
import subprocess
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from PIL import Image
from playwright.sync_api import sync_playwright


PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_SCORING_SHA256 = (
    "57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7"
)
PHASE6_SCREENSHOTS = [
    "evidence/screenshots/P6_01_demo_dashboard_overview.png",
    "evidence/screenshots/P6_02_demo_vendor_explainability.png",
    "evidence/screenshots/P6_03_clean_room_and_hygiene_audit.png",
    "evidence/screenshots/P6_04_qa_phase6_final_pass.png",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_prior_phases() -> tuple[bool, str]:
    failed = []
    for p in range(6):
        qa_path = PROJECT_ROOT / "evidence" / "qa_logs" / f"phase{p}_qa.json"
        if not qa_path.exists():
            failed.append(f"phase{p}_qa.json missing")
            continue
        data = json.loads(qa_path.read_text(encoding="utf-8"))
        st = data.get("status") or data.get("overall_status") or "UNKNOWN"
        if str(st).upper() != "PASS":
            failed.append(f"phase{p}_qa={st}")
    if failed:
        return False, "; ".join(failed)
    return True, "Phases 0-5 all status=PASS (6/6 QA logs verified)"


def check_config_lock() -> tuple[bool, str]:
    cfg_path = PROJECT_ROOT / "configs" / "scoring_config.json"
    actual = sha256_file(cfg_path)
    ok = actual == EXPECTED_SCORING_SHA256
    return ok, f"SHA-256={actual}"


def check_hygiene() -> tuple[bool, str]:
    p = PROJECT_ROOT / "evidence" / "qa_logs" / "phase6_hygiene_audit.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    ok = data.get("status") == "PASS" and data.get("violations_count") == 0
    return ok, f"scanned={data.get('scanned_files_count')}, violations={data.get('violations_count')}"


def check_clean_room() -> tuple[bool, str]:
    p = PROJECT_ROOT / "evidence" / "qa_logs" / "phase6_clean_room.json"
    data = json.loads(p.read_text(encoding="utf-8"))
    diff = data.get("determinism_comparison", {})
    ok = (
        data.get("status") == "PASS"
        and diff.get("max_abs_diff") == 0.0
        and diff.get("rank_mismatches") == 0
        and data.get("pytest_run", {}).get("returncode") == 0
    )
    return (
        ok,
        f"max_abs_diff={diff.get('max_abs_diff')}, rank_mismatches={diff.get('rank_mismatches')}, pytest='{data.get('pytest_run', {}).get('summary_line')}'",
    )


def check_full_pytest() -> tuple[bool, str]:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-v"],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    summary_line = ""
    for line in reversed(proc.stdout.splitlines()):
        if "passed" in line or "failed" in line or "error" in line:
            summary_line = line.strip()
            break
    ok = proc.returncode == 0 and "failed" not in summary_line.lower()
    return ok, summary_line or f"returncode={proc.returncode}"


def check_derived_and_docs() -> tuple[bool, str]:
    scores_p = PROJECT_ROOT / "data" / "derived" / "vendor_scores_20.csv"
    top5_p = PROJECT_ROOT / "data" / "derived" / "vendor_top5_cves.csv"
    ab_p = PROJECT_ROOT / "data" / "derived" / "ablation_and_wilcoxon_summary.csv"
    derived_readme = PROJECT_ROOT / "data" / "derived" / "DERIVED_DATA_README.md"
    docs = [
        PROJECT_ROOT / "README.md",
        PROJECT_ROOT / "docs" / "report_data_pack.md",
        PROJECT_ROOT / "docs" / "slide_outline_and_demo_script.md",
    ]
    missing = [str(x.relative_to(PROJECT_ROOT)) for x in [scores_p, top5_p, ab_p, derived_readme, *docs] if not x.exists()]
    if missing:
        return False, f"Missing: {missing}"
    with scores_p.open(encoding="utf-8") as f:
        scores_n = sum(1 for _ in csv.DictReader(f))
    with top5_p.open(encoding="utf-8") as f:
        top5_n = sum(1 for _ in csv.DictReader(f))
    with ab_p.open(encoding="utf-8") as f:
        ab_n = sum(1 for _ in csv.DictReader(f))
    ok = scores_n == 20 and top5_n >= 70 and ab_n >= 10 and all(x.stat().st_size > 200 for x in docs)
    return ok, f"scores={scores_n} rows, top5={top5_n} rows, ablation={ab_n} rows, 3 docs verified"


def check_submission_zip() -> tuple[bool, str]:
    zip_p = PROJECT_ROOT / "dist" / "DT143_H-VRS_Submission_Package.zip"
    man_p = PROJECT_ROOT / "dist" / "PACKAGE_MANIFEST.json"
    if not zip_p.exists() or not man_p.exists():
        return False, "Missing zip or PACKAGE_MANIFEST.json"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    with zipfile.ZipFile(zip_p, "r") as zf:
        bad = zf.testzip()
        names = zf.namelist()
    forbidden = [
        n
        for n in names
        if n == ".env"
        or n.endswith("/.env")
        or n.startswith(".venv/")
        or "vuln_store.sqlite" in n
        or n.startswith("data/raw/")
    ]
    ok = bad is None and len(forbidden) == 0 and len(names) == man.get("archived_file_count")
    return ok, f"zip_files={len(names)}, testzip={bad}, forbidden={len(forbidden)}, size_mb={zip_p.stat().st_size / (1024*1024):.2f}"


def check_live_demo_capture() -> tuple[bool, str]:
    p = PROJECT_ROOT / "evidence" / "qa_logs" / "phase6_evidence_render.json"
    if not p.exists():
        return False, "phase6_evidence_render.json missing"
    d = json.loads(p.read_text(encoding="utf-8"))
    ld = d.get("live_demo_capture", {})
    ok = (
        d.get("status") == "PASS"
        and ld.get("console_errors_count") == 0
        and ld.get("failed_requests_count") == 0
        and ld.get("http_errors_count") == 0
        and ld.get("mysql_selected_verified") is True
    )
    return (
        ok,
        f"console_errors={ld.get('console_errors_count')}, failed_req={ld.get('failed_requests_count')}, mysql_detail={ld.get('mysql_selected_verified')}",
    )


def check_screenshots(verify_all: bool) -> tuple[bool, str]:
    targets = PHASE6_SCREENSHOTS if verify_all else PHASE6_SCREENSHOTS[:3]
    details = []
    ok = True
    for rel in targets:
        p = PROJECT_ROOT / rel
        if not p.exists():
            ok = False
            details.append(f"{p.name}: MISSING")
            continue
        size_kb = p.stat().st_size / 1024.0
        with Image.open(p) as im:
            w, h = im.size
        if size_kb < 20.0 or w < 2000:
            ok = False
        details.append(f"{p.name}({w}x{h}, {size_kb:.0f}KB)")
    return ok, "; ".join(details)


def render_p6_04(checks: list[dict[str, Any]], overall_status: str) -> None:
    rows = "\n".join(
        f"<tr>"
        f"<td class='mono'>{html.escape(c['check_id'])}</td>"
        f"<td>{html.escape(c['name'])}</td>"
        f"<td class='{'ok' if c['passed'] else 'fail'}'>{'PASS' if c['passed'] else 'FAIL'}</td>"
        f"<td class='mono'>{html.escape(c['detail'])}</td>"
        f"</tr>"
        for c in checks
    )
    html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<style>
  body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0b1220; color: #e2e8f0; margin: 0; padding: 30px; }}
  .wrap {{ max-width: 1380px; margin: 0 auto; }}
  .hdr {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; }}
  h1 {{ font-size: 22px; margin: 0; color: #f8fafc; }}
  .sub {{ font-size: 13px; color: #94a3b8; margin-top: 4px; }}
  .pill {{ background: #064e3b; color: #34d399; border: 1px solid #10b981; padding: 6px 14px; border-radius: 999px; font-weight: 700; font-size: 14px; }}
  .pill.fail {{ background: #7f1d1d; color: #fca5a5; border-color: #ef4444; }}
  .card {{ background: #111b2e; border: 1px solid #24324d; border-radius: 10px; padding: 16px; }}
  table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
  th, td {{ text-align: left; padding: 10px 12px; border-bottom: 1px solid #1e293b; vertical-align: top; }}
  th {{ color: #94a3b8; background: #0f172a; font-weight: 600; }}
  .mono {{ font-family: Consolas, 'Courier New', monospace; font-size: 12px; }}
  .ok {{ color: #34d399; font-weight: 700; }}
  .fail {{ color: #f87171; font-weight: 700; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hdr">
    <div>
      <h1>DT143 Phase 6 Final Gate QA Audit Summary (H-VRS)</h1>
      <div class="sub">Final End-to-End Verification | Config Lock SHA-256: <span class="mono">{EXPECTED_SCORING_SHA256}</span></div>
    </div>
    <div class="pill {'fail' if overall_status != 'PASS' else ''}">OVERALL: {overall_status}</div>
  </div>
  <div class="card">
    <table>
      <thead>
        <tr><th>ID</th><th>Verification Gate Check</th><th>Status</th><th>Observed Evidence</th></tr>
      </thead>
      <tbody>{rows}</tbody>
    </table>
  </div>
</div>
</body>
</html>"""
    out_png = PROJECT_ROOT / "evidence" / "screenshots" / "P6_04_qa_phase6_final_pass.png"
    out_png.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=2)
        page.set_content(html_doc, wait_until="load")
        page.screenshot(path=str(out_png), full_page=True)
        browser.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 6 QA Audit.")
    parser.add_argument(
        "--verify-screenshots",
        action="store_true",
        help="Verify all 4 Phase 6 screenshots including P6_04 after rendering.",
    )
    args = parser.parse_args()

    check_specs = [
        ("QA6-01", "Prior Phase 0-5 QA Gates Passed", check_prior_phases),
        ("QA6-02", "Locked Scoring Config SHA-256 Unchanged", check_config_lock),
        ("QA6-03", "Secret, PII & Local Path Hygiene Audit", check_hygiene),
        ("QA6-04", "Clean-Room End-to-End Pipeline & Diff=0.0", check_clean_room),
        ("QA6-05", "Full Workspace Pytest Suite (Unit+API+Negative)", check_full_pytest),
        ("QA6-06", "Derived CSVs & Reproducibility Docs", check_derived_and_docs),
        ("QA6-07", "Submission Archive & Manifest Integrity", check_submission_zip),
        ("QA6-08", "Live FastAPI Demo Playwright Zero-Error Check", check_live_demo_capture),
        (
            "QA6-09",
            "Phase 6 High-Res Screenshots Verification",
            lambda: check_screenshots(args.verify_screenshots),
        ),
    ]

    results: list[dict[str, Any]] = []
    for cid, cname, fn in check_specs:
        passed, detail = fn()
        results.append(
            {
                "check_id": cid,
                "name": cname,
                "passed": passed,
                "detail": detail,
            }
        )

    overall = "PASS" if all(r["passed"] for r in results) else "FAIL"
    if not args.verify_screenshots:
        for _ in range(2):
            render_p6_04(results, overall)
            p9_ok, p9_detail = check_screenshots(True)
            changed = (results[-1]["detail"] != p9_detail) or (results[-1]["passed"] != p9_ok)
            results[-1]["passed"] = p9_ok
            results[-1]["detail"] = p9_detail
            overall = "PASS" if all(r["passed"] for r in results) else "FAIL"
            if not changed:
                break
        else:
            # Final re-render once after detail converged to include all 4 screenshots
            render_p6_04(results, overall)
            p9_ok, p9_detail = check_screenshots(True)
            results[-1]["passed"] = p9_ok
            results[-1]["detail"] = p9_detail
            overall = "PASS" if all(r["passed"] for r in results) else "FAIL"

    report = {
        "schema_version": "1.0.0",
        "phase": 6,
        "audited_at_utc": datetime.now(timezone.utc).isoformat(),
        "status": overall,
        "checks_passed": sum(1 for r in results if r["passed"]),
        "checks_total": len(results),
        "checks": results,
    }
    out_json = PROJECT_ROOT / "evidence" / "qa_logs" / "phase6_qa.json"
    out_json.parent.mkdir(parents=True, exist_ok=True)
    out_json.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"Phase 6 QA Audit: status={overall} "
        f"({report['checks_passed']}/{report['checks_total']} passed)"
    )
    for r in results:
        flag = "PASS" if r["passed"] else "FAIL"
        print(f"  [{flag}] {r['check_id']} {r['name']}: {r['detail']}")
    return 0 if overall == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
