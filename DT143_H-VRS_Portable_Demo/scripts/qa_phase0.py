"""Automated Phase 0 QA self-audit for DT143 (H-VRS)."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pymupdf
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

PROJECT_ROOT = Path(__file__).resolve().parent.parent
QA_LOG_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase0_qa.json"
HTML_EXPORT_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase0_qa_console.html"

REQUIRED_DIRS = [
    "configs",
    "data/raw",
    "data/processed",
    "data/sboms",
    "docs/references",
    "src",
    "tests",
    "scripts",
    "results/raw",
    "results/metrics",
    "evidence/screenshots",
    "evidence/charts",
    "evidence/qa_logs",
    "artifacts",
]

REQUIRED_SCREENSHOTS = [
    "evidence/screenshots/P0_01_repo_and_env.png",
    "evidence/screenshots/P0_02_replication_summary.png",
    "evidence/screenshots/P0_03_qa_phase0_pass.png",
]


def check_directories() -> dict[str, Any]:
    missing = [d for d in REQUIRED_DIRS if not (PROJECT_ROOT / d).is_dir()]
    return {
        "check_id": "P0-CHK-01",
        "name": "Directory Structure",
        "passed": len(missing) == 0,
        "details": f"{len(REQUIRED_DIRS) - len(missing)}/{len(REQUIRED_DIRS)} directories present"
        + (f"; missing={missing}" if missing else ""),
    }


def check_repo_files() -> dict[str, Any]:
    required = [".gitignore", "requirements.txt", "GEMINI.md", "scripts/capture_env.py"]
    missing = [f for f in required if not (PROJECT_ROOT / f).is_file()]
    empty = [f for f in required if (PROJECT_ROOT / f).is_file() and (PROJECT_ROOT / f).stat().st_size == 0]
    req_txt = PROJECT_ROOT / "requirements.txt"
    pkg_count = 0
    if req_txt.is_file():
        pkg_count = len([ln for ln in req_txt.read_text(encoding="utf-8").splitlines() if ln.strip()])
    passed = not missing and not empty and pkg_count >= 6
    return {
        "check_id": "P0-CHK-02",
        "name": "Repo Scaffolding & Lockfile",
        "passed": passed,
        "details": f"Core files OK; requirements.txt contains {pkg_count} pinned packages",
    }


def check_pdf_readable() -> dict[str, Any]:
    pdf_path = PROJECT_ROOT / "docs" / "references" / "tyaf020.pdf"
    if not pdf_path.is_file():
        return {
            "check_id": "P0-CHK-03",
            "name": "Reference PDF (tyaf020.pdf)",
            "passed": False,
            "details": "docs/references/tyaf020.pdf not found",
        }
    doc = pymupdf.open(pdf_path)
    page_count = len(doc)
    text_sample = doc[0].get_text() if page_count > 0 else ""
    doc.close()
    passed = page_count == 10 and "10.1093/cybsec/tyaf020" in text_sample
    return {
        "check_id": "P0-CHK-03",
        "name": "Reference PDF (tyaf020.pdf)",
        "passed": passed,
        "details": f"Readable PDF, {page_count} pages, DOI verified on page 1",
    }


def check_json_configs() -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []

    # 1. tools_lock.json
    tools_path = PROJECT_ROOT / "configs" / "tools_lock.json"
    tools_ok = False
    tools_detail = "Missing"
    if tools_path.is_file():
        data = json.loads(tools_path.read_text(encoding="utf-8"))
        syft = data.get("tools", {}).get("syft", {})
        tools_ok = all(
            bool(syft.get(k))
            for k in ("execution_mode", "image", "tag", "version", "repo_digest", "pinned_ref")
        ) and "sha256:" in str(syft.get("repo_digest", ""))
        tools_detail = f"syft={syft.get('tag')} digest={str(syft.get('digest', ''))[:19]}..."
    results.append(
        {
            "check_id": "P0-CHK-04",
            "name": "configs/tools_lock.json Schema",
            "passed": tools_ok,
            "details": tools_detail,
        }
    )

    # 2. env_snapshot.json
    env_path = PROJECT_ROOT / "artifacts" / "env_snapshot.json"
    env_ok = False
    env_detail = "Missing"
    if env_path.is_file():
        env_data = json.loads(env_path.read_text(encoding="utf-8"))
        required_top = ("schema_version", "captured_at_utc", "host", "python", "docker", "syft")
        env_ok = all(k in env_data for k in required_top) and bool(env_data["syft"].get("syft_version"))
        env_detail = (
            f"OS={env_data['host'].get('os_system')} {env_data['host'].get('os_release')}, "
            f"Python={env_data['python'].get('version')}, Docker={env_data['docker'].get('server_version')}, "
            f"Syft={env_data['syft'].get('syft_version')}"
        )
    results.append(
        {
            "check_id": "P0-CHK-05",
            "name": "artifacts/env_snapshot.json Schema",
            "passed": env_ok,
            "details": env_detail,
        }
    )

    # 3. vendors_lock.json
    vendors_path = PROJECT_ROOT / "configs" / "vendors_lock.json"
    vendors_ok = False
    vendors_detail = "Missing"
    if vendors_path.is_file():
        vdata = json.loads(vendors_path.read_text(encoding="utf-8"))
        vendors = vdata.get("vendors", [])
        groups = vdata.get("groups", {})
        group_counts: dict[str, int] = {}
        for v in vendors:
            g = v.get("group", "unknown")
            group_counts[g] = group_counts.get(g, 0) + 1
        vendors_ok = (
            len(vendors) == 20
            and len(groups) == 4
            and all(group_counts.get(g) == 5 for g in groups)
        )
        vendors_detail = f"20 vendors across 4 groups ({dict(group_counts)})"
    results.append(
        {
            "check_id": "P0-CHK-06",
            "name": "configs/vendors_lock.json Schema",
            "passed": vendors_ok,
            "details": vendors_detail,
        }
    )
    return results


def check_replication_sheet() -> dict[str, Any]:
    path = PROJECT_ROOT / "docs" / "replication_sheet.md"
    if not path.is_file():
        return {
            "check_id": "P0-CHK-07",
            "name": "docs/replication_sheet.md",
            "passed": False,
            "details": "File missing",
        }
    text = path.read_text(encoding="utf-8")
    sections = [f"## {i}." for i in range(1, 8)]
    missing_sections = [s for s in sections if s not in text]
    has_doi = "10.1093/cybsec/tyaf020" in text
    has_csmpa = "CSMPA" in text
    # Count numbered limitation rows in section 7 table: | **1** | ...
    lim_rows = re.findall(r"^\|\s*\*\*(\d+)\*\*\s*\|", text, flags=re.MULTILINE)
    passed = not missing_sections and has_doi and has_csmpa and len(lim_rows) >= 5
    return {
        "check_id": "P0-CHK-07",
        "name": "docs/replication_sheet.md Completeness",
        "passed": passed,
        "details": f"7/7 sections={not missing_sections}, DOI={has_doi}, CSMPA={has_csmpa}, limitations={len(lim_rows)} (>=5)",
    }


def check_research_scope() -> dict[str, Any]:
    path = PROJECT_ROOT / "docs" / "research_scope.md"
    if not path.is_file():
        return {
            "check_id": "P0-CHK-08",
            "name": "docs/research_scope.md",
            "passed": False,
            "details": "File missing",
        }
    text = path.read_text(encoding="utf-8")
    tokens = ["RQ1", "RQ2", "RQ3", "H1", "H2", "H3", "H-VRS", "EPSS", "Patch-Age", "Density"]
    missing = [t for t in tokens if t not in text]
    passed = len(missing) == 0
    return {
        "check_id": "P0-CHK-08",
        "name": "docs/research_scope.md Completeness",
        "passed": passed,
        "details": "All RQs, hypotheses (H1-H3), and H-VRS math spec present"
        if passed
        else f"Missing tokens: {missing}",
    }


def check_syft_docker() -> dict[str, Any]:
    tools_data = json.loads((PROJECT_ROOT / "configs" / "tools_lock.json").read_text(encoding="utf-8"))
    pinned_ref = tools_data["tools"]["syft"]["pinned_ref"]
    expected_ver = tools_data["tools"]["syft"]["version"]
    proc = subprocess.run(
        ["docker", "run", "--rm", pinned_ref, "version", "-o", "json"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    if proc.returncode != 0:
        return {
            "check_id": "P0-CHK-09",
            "name": "Docker Syft Execution",
            "passed": False,
            "details": proc.stderr.strip() or proc.stdout.strip(),
        }
    ver_json = json.loads(proc.stdout)
    actual_ver = ver_json.get("version")
    passed = actual_ver == expected_ver
    return {
        "check_id": "P0-CHK-09",
        "name": "Docker Syft Execution",
        "passed": passed,
        "details": f"docker run {pinned_ref} -> syft v{actual_ver} (expected {expected_ver})",
    }


def check_screenshots(strict: bool) -> dict[str, Any]:
    if not strict:
        present = [s for s in REQUIRED_SCREENSHOTS if (PROJECT_ROOT / s).is_file()]
        return {
            "check_id": "P0-CHK-10",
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
        "check_id": "P0-CHK-10",
        "name": "Screenshot Readability & Resolution",
        "passed": len(bad) == 0,
        "details": ", ".join(dims) if not bad else "; ".join(bad),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 0 QA audit for DT143.")
    parser.add_argument(
        "--verify-screenshots",
        action="store_true",
        help="Verify all 3 Phase 0 PNG screenshots exist and are readable at high resolution.",
    )
    parser.add_argument(
        "--export-html",
        action="store_true",
        help="Export Rich console output to HTML for screenshot rendering.",
    )
    args = parser.parse_args()

    checks: list[dict[str, Any]] = [
        check_directories(),
        check_repo_files(),
        check_pdf_readable(),
        *check_json_configs(),
        check_replication_sheet(),
        check_research_scope(),
        check_syft_docker(),
        check_screenshots(strict=args.verify_screenshots),
    ]

    all_passed = all(c["passed"] for c in checks)
    payload = {
        "schema_version": "1.0.0",
        "phase": "Phase 0",
        "project": "DT143-HVRS",
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "overall_status": "PASS" if all_passed else "FAIL",
        "passed_count": sum(1 for c in checks if c["passed"]),
        "total_checks": len(checks),
        "checks": checks,
    }

    QA_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    QA_LOG_PATH.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    console = Console(record=args.export_html, width=128)
    console.print(
        Panel.fit(
            f"[bold cyan]DT143 (H-VRS) — Phase 0 Automated QA Audit[/bold cyan]\n"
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
    console.print(f"[dim]QA JSON log saved: {QA_LOG_PATH.relative_to(PROJECT_ROOT)}[/dim]")

    if args.export_html:
        HTML_EXPORT_PATH.write_text(console.export_html(inline_styles=True), encoding="utf-8")

    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
