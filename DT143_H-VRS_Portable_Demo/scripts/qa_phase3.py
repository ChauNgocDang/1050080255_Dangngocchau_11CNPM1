"""Automated Phase 3 QA self-audit for DT143 (H-VRS)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pymupdf
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

PROJECT_ROOT = Path(__file__).resolve().parent.parent
QA_LOG_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase3_qa.json"
PYTEST_JUNIT_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase3_pytest_junit.xml"
PYTEST_JSON_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase3_pytest_report.json"
HTML_EXPORT_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase3_qa_console.html"

EXPECTED_CONFIG_SHA256 = "57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7"

REQUIRED_SRC_MODULES = [
    "src/__init__.py",
    "src/config_loader.py",
    "src/sbom_loader.py",
    "src/version_matcher.py",
    "src/cve_enrichment.py",
    "src/patch_age.py",
    "src/scoring.py",
    "src/pipeline.py",
    "src/cli.py",
]

REQUIRED_TEST_FILES = [
    "tests/test_unit_scoring_and_matching.py",
    "tests/test_integration_pipeline.py",
    "tests/test_negative_security.py",
]

THREAT_TO_TEST = {
    "T-01": "test_malformed_or_empty_sbom_rejected",
    "T-02": "test_zero_cpe_package_flagged_explicitly",
    "T-03": "test_corrupted_feed_checksum_fails",
    "T-04": "test_missing_cvss_and_epss_not_silent_zero",
    "T-05": "test_cpe_version_range_boundary_enforcement",
    "T-06": "test_duplicate_packages_and_cves_deduplicated",
    "T-07": "test_boundary_zero_vuln_and_negative_age_guard",
    "T-08": "test_additive_explainability_and_config_lock",
    "T-09": "test_no_absolute_path_or_secret_in_outputs",
    "T-10": "test_future_cve_rejected_by_t_assessment_guard",
}

REQUIRED_SCREENSHOTS = [
    "evidence/screenshots/P3_01_pipeline_architecture_modules.png",
    "evidence/screenshots/P3_02_pytest_suite_pass.png",
    "evidence/screenshots/P3_03_smoke_run_20_vendors.png",
    "evidence/screenshots/P3_04_qa_phase3_pass.png",
]

ABS_PATH_PATTERN = re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:[/\\]|/Users/|/home/|\\\\[A-Za-z0-9_.-]+)")


def check_modules_and_tests() -> dict[str, Any]:
    missing = [f for f in REQUIRED_SRC_MODULES + REQUIRED_TEST_FILES if not (PROJECT_ROOT / f).is_file()]
    return {
        "check_id": "P3-CHK-01",
        "name": "Core Src Modules & Test Suite Files",
        "passed": len(missing) == 0,
        "details": f"{len(REQUIRED_SRC_MODULES)} src files + {len(REQUIRED_TEST_FILES)} test files present"
        if not missing
        else f"Missing: {missing}",
    }


def check_pytest_results() -> dict[str, Any]:
    if not PYTEST_JUNIT_PATH.is_file():
        return {
            "check_id": "P3-CHK-02",
            "name": "Pytest Suite & 10/10 Negative Tests",
            "passed": False,
            "details": "Missing phase3_pytest_junit.xml",
        }
    tree = ET.parse(PYTEST_JUNIT_PATH)
    root = tree.getroot()
    suite = root.find("testsuite") if root.tag == "testsuites" else root
    assert suite is not None
    total = int(suite.attrib.get("tests", 0))
    failures = int(suite.attrib.get("failures", 0))
    errors = int(suite.attrib.get("errors", 0))
    skipped = int(suite.attrib.get("skipped", 0))

    cases: list[dict[str, Any]] = []
    passed_names: set[str] = set()
    for tc in suite.findall("testcase"):
        name = tc.attrib.get("name", "")
        cls = tc.attrib.get("classname", "")
        has_fail = tc.find("failure") is not None or tc.find("error") is not None or tc.find("skipped") is not None
        status = "FAIL" if has_fail else "PASS"
        if status == "PASS":
            passed_names.add(name)
        cases.append(
            {
                "classname": cls,
                "name": name,
                "time_sec": float(tc.attrib.get("time", 0.0)),
                "status": status,
            }
        )

    missing_neg = [f"{tid}:{fn}" for tid, fn in THREAT_TO_TEST.items() if fn not in passed_names]
    report_payload = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_tests": total,
        "passed": total - failures - errors - skipped,
        "failures": failures,
        "errors": errors,
        "skipped": skipped,
        "negative_threat_mapping": {tid: {"test_name": fn, "passed": fn in passed_names} for tid, fn in THREAT_TO_TEST.items()},
        "testcases": cases,
    }
    PYTEST_JSON_PATH.write_text(json.dumps(report_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    passed = total >= 20 and failures == 0 and errors == 0 and skipped == 0 and len(missing_neg) == 0
    return {
        "check_id": "P3-CHK-02",
        "name": "Pytest Suite & 10/10 Negative Tests",
        "passed": passed,
        "details": f"{total}/{total} pytest cases PASSED (0 failed, 0 skipped); 10/10 threats T-01..T-10 covered"
        if passed
        else f"total={total}, fail={failures}, err={errors}, skip={skipped}, missing_neg={missing_neg}",
    }


def check_smoke_pipeline_output() -> dict[str, Any]:
    smoke_path = PROJECT_ROOT / "artifacts" / "phase3_pipeline_smoke.json"
    if not smoke_path.is_file():
        return {"check_id": "P3-CHK-03", "name": "20-Vendor Smoke Pipeline Output", "passed": False, "details": "Missing"}

    data = json.loads(smoke_path.read_text(encoding="utf-8"))
    vendors = data.get("vendors", [])
    perf = data.get("performance", {})
    required_models = {"B0_CVSS_Sum", "B1_CVSS_Mean", "H_VRS_Full", "A1_No_EPSS", "A2_No_PatchAge", "A3_No_Density"}
    bad_models = [v["vendor_id"] for v in vendors if not required_models.issubset(v.get("models", {}).keys())]
    bad_explain = [v["vendor_id"] for v in vendors if v["models"]["H_VRS_Full"]["explainability_abs_err"] >= 1e-6]
    bad_leak = [v["vendor_id"] for v in vendors if v.get("future_leakage_filtered_count", -1) != 0]

    rt = float(perf.get("runtime_seconds", 999))
    ram = float(perf.get("process_rss_end_mb", 9999))
    max_err = float(perf.get("max_explainability_abs_err", 1.0))

    passed = (
        len(vendors) == 20
        and not bad_models
        and not bad_explain
        and not bad_leak
        and rt < 60.0
        and ram < 1024.0
        and max_err < 1e-6
    )
    return {
        "check_id": "P3-CHK-03",
        "name": "20-Vendor Smoke Pipeline Output",
        "passed": passed,
        "details": (
            f"20/20 vendors, 6/6 models, max_explain_err={max_err:.2e} (<1e-6), "
            f"runtime={rt}s (<60s), RSS={ram} MB (<1024 MB)"
        )
        if passed
        else f"bad_models={bad_models}, bad_explain={bad_explain}, rt={rt}, ram={ram}",
    }


def check_config_sha256_unchanged() -> dict[str, Any]:
    cfg_path = PROJECT_ROOT / "configs" / "scoring_config.json"
    actual = hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    passed = actual == EXPECTED_CONFIG_SHA256
    return {
        "check_id": "P3-CHK-04",
        "name": "Locked Config SHA-256 Unchanged",
        "passed": passed,
        "details": f"sha256={actual[:20]}... matches Phase 2 lock" if passed else f"MODIFIED! actual={actual}",
    }


def check_path_hygiene() -> dict[str, Any]:
    targets = ["artifacts/phase3_pipeline_smoke.json", "evidence/qa_logs/phase3_pytest_report.json"]
    leaks = []
    for rel in targets:
        p = PROJECT_ROOT / rel
        if not p.is_file():
            leaks.append(f"{rel}:missing")
            continue
        if ABS_PATH_PATTERN.search(p.read_text(encoding="utf-8")):
            leaks.append(rel)
    return {
        "check_id": "P3-CHK-05",
        "name": "Path & Secret Hygiene (No Abs Paths)",
        "passed": len(leaks) == 0,
        "details": f"{len(targets)}/{len(targets)} Phase 3 JSON artifacts free of local absolute paths"
        if not leaks
        else f"Abs path matched in: {leaks}",
    }


def check_screenshots(strict: bool) -> dict[str, Any]:
    if not strict:
        present = [s for s in REQUIRED_SCREENSHOTS if (PROJECT_ROOT / s).is_file()]
        return {
            "check_id": "P3-CHK-06",
            "name": "Screenshot Evidence Check",
            "passed": True,
            "details": f"Pre-capture mode ({len(present)}/{len(REQUIRED_SCREENSHOTS)} present)",
        }

    bad: list[str] = []
    dims: list[str] = []
    for rel in REQUIRED_SCREENSHOTS:
        p = PROJECT_ROOT / rel
        if not p.is_file() or p.stat().st_size < 10_000:
            bad.append(f"{rel} (missing or too small)")
            continue
        pix = pymupdf.Pixmap(str(p))
        if pix.width < 1200 or pix.height < 600:
            bad.append(f"{rel} ({pix.width}x{pix.height} too small)")
        else:
            dims.append(f"{p.name}:{pix.width}x{pix.height}")
    return {
        "check_id": "P3-CHK-06",
        "name": "Screenshot Readability & Resolution",
        "passed": len(bad) == 0,
        "details": ", ".join(dims) if not bad else "; ".join(bad),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 3 QA audit for DT143.")
    parser.add_argument("--verify-screenshots", action="store_true")
    parser.add_argument("--export-html", action="store_true")
    args = parser.parse_args()

    checks = [
        check_modules_and_tests(),
        check_pytest_results(),
        check_smoke_pipeline_output(),
        check_config_sha256_unchanged(),
        check_path_hygiene(),
        check_screenshots(strict=args.verify_screenshots),
    ]
    all_passed = all(c["passed"] for c in checks)
    payload = {
        "schema_version": "1.0.0",
        "phase": "Phase 3",
        "project": "DT143-HVRS",
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "overall_status": "PASS" if all_passed else "FAIL",
        "passed_count": sum(1 for c in checks if c["passed"]),
        "total_checks": len(checks),
        "checks": checks,
    }

    QA_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    QA_LOG_PATH.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    console = Console(record=args.export_html, width=132)
    console.print(
        Panel.fit(
            f"[bold cyan]DT143 (H-VRS) — Phase 3 Automated QA Audit[/bold cyan]\n"
            f"Timestamp (UTC): [white]{payload['executed_at_utc']}[/white]   |   "
            f"Status: [{'bold green' if all_passed else 'bold red'}]{payload['overall_status']} "
            f"({payload['passed_count']}/{payload['total_checks']})[/]",
            border_style="cyan",
        )
    )

    table = Table(show_header=True, header_style="bold magenta", expand=True)
    table.add_column("ID", style="dim", width=10)
    table.add_column("Check Name", width=34)
    table.add_column("Status", width=8, justify="center")
    table.add_column("Verification Details")

    for c in checks:
        status_str = "[bold green]PASS[/bold green]" if c["passed"] else "[bold red]FAIL[/bold red]"
        table.add_row(c["check_id"], c["name"], status_str, c["details"])

    console.print(table)
    console.print(f"[dim]QA JSON log saved: {QA_LOG_PATH.relative_to(PROJECT_ROOT).as_posix()}[/dim]")

    if args.export_html:
        HTML_EXPORT_PATH.write_text(console.export_html(inline_styles=True), encoding="utf-8")

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
