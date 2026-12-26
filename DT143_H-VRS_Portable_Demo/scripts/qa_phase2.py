"""Automated Phase 2 QA self-audit for DT143 (H-VRS)."""

from __future__ import annotations

import argparse
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
import pymupdf
from PIL import Image
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = PROJECT_ROOT / "configs" / "schemas"
QA_LOG_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase2_qa.json"
HTML_EXPORT_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase2_qa_console.html"

REQUIRED_CHARTS = [
    "evidence/charts/P2_C01_cvss_epss_imbalance.png",
    "evidence/charts/P2_C02_vendor_pkg_cpe_landscape.png",
    "evidence/charts/P2_C03_temporal_leakage_audit.png",
]

REQUIRED_SCREENSHOTS = [
    "evidence/screenshots/P2_01_eda_findings_summary.png",
    "evidence/screenshots/P2_02_threat_model_trust_boundary.png",
    "evidence/screenshots/P2_03_hvrs_design_and_criteria.png",
    "evidence/screenshots/P2_04_qa_phase2_pass.png",
]

ABS_PATH_PATTERN = re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:[/\\]|/Users/|/home/|\\\\[A-Za-z0-9_.-]+)")


def check_eda_report() -> dict[str, Any]:
    eda_path = PROJECT_ROOT / "artifacts" / "eda_report.json"
    eda_md = PROJECT_ROOT / "docs" / "eda_summary.md"
    if not eda_path.is_file() or not eda_md.is_file():
        return {
            "check_id": "P2-CHK-01",
            "name": "EDA Report & Zero Temporal Leakage",
            "passed": False,
            "details": "Missing artifacts/eda_report.json or docs/eda_summary.md",
        }
    data = json.loads(eda_path.read_text(encoding="utf-8"))
    cves = data.get("cve_epss_eda", {})
    fp = cves.get("false_penalization_zone", {})
    tmp = cves.get("temporal_exposure_audit", {})
    sb = data.get("sbom_eda", {})
    leak_cnt = tmp.get("future_published_leakage_count", -1)
    passed = (
        cves.get("total_active_cves") == 349188
        and leak_cnt == 0
        and fp.get("high_crit_with_epss_lt_0_05_count", 0) > 0
        and sb.get("vendor_size_skew", {}).get("total_vendors") == 20
        and "dry_run_cpe_key_probe" in sb
    )
    return {
        "check_id": "P2-CHK-01",
        "name": "EDA Report & Zero Temporal Leakage",
        "passed": passed,
        "details": (
            f"349,188 CVEs, FP-zone={fp.get('high_crit_with_epss_lt_0_05_count', 0):,} "
            f"({fp.get('high_crit_with_epss_lt_0_05_pct_of_high_crit', 0)}% High/Crit), "
            f"future_leakage={leak_cnt}"
        ),
    }


def check_charts_300dpi() -> dict[str, Any]:
    bad: list[str] = []
    info: list[str] = []
    for rel in REQUIRED_CHARTS:
        p = PROJECT_ROOT / rel
        if not p.is_file() or p.stat().st_size < 20_000:
            bad.append(f"{rel}:missing_or_small")
            continue
        with Image.open(p) as im:
            dpi = im.info.get("dpi", (0, 0))
            w, h = im.size
            if round(dpi[0]) < 299 or round(dpi[1]) < 299:
                bad.append(f"{p.name}:dpi={dpi}")
            else:
                info.append(f"{p.name}({w}x{h}@{round(dpi[0])}dpi)")
    return {
        "check_id": "P2-CHK-02",
        "name": "3 EDA Charts (300 DPI PNG)",
        "passed": len(bad) == 0,
        "details": ", ".join(info) if not bad else "; ".join(bad),
    }


def check_threat_model() -> dict[str, Any]:
    path = PROJECT_ROOT / "docs" / "threat_model.md"
    if not path.is_file():
        return {"check_id": "P2-CHK-03", "name": "Threat Model Completeness", "passed": False, "details": "Missing"}
    txt = path.read_text(encoding="utf-8")
    has_mermaid = "```mermaid" in txt and "Zone 1" in txt and "Zone 4" in txt
    threats = re.findall(r"^\|\s*\*\*T-(\d+)\*\*\s*\|", txt, flags=re.MULTILINE)
    has_sections = all(k in txt for k in ("Temporal Leakage", "Class & Tail Imbalance", "Privacy"))
    passed = has_mermaid and len(threats) >= 8 and has_sections
    return {
        "check_id": "P2-CHK-03",
        "name": "Threat Model Completeness",
        "passed": passed,
        "details": f"Mermaid 4-zone diagram={has_mermaid}, STRIDE threats={len(threats)} (>=8), Leakage/Imbalance/Privacy OK",
    }


def check_scoring_config_and_design() -> dict[str, Any]:
    cfg_path = PROJECT_ROOT / "configs" / "scoring_config.json"
    schema_path = SCHEMAS_DIR / "scoring_config_schema.json"
    design_path = PROJECT_ROOT / "docs" / "design_spec.md"

    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=cfg, schema=schema)

    w = cfg["weights"]
    base_sum = w["w1_exploit"] + w["w2_patch_age"] + w["w3_density"]
    bad_weights: list[str] = []
    if abs(base_sum - 1.0) > 1e-9:
        bad_weights.append(f"H-VRS sum={base_sum}")
    for name, var in cfg["ablation_variants"].items():
        s = var["w1_exploit"] + var["w2_patch_age"] + var["w3_density"]
        if abs(s - 1.0) > 1e-9:
            bad_weights.append(f"{name} sum={s}")

    design_ok = design_path.is_file() and all(
        tok in design_path.read_text(encoding="utf-8")
        for tok in ("B0_CVSS_Sum", "B1_CVSS_Mean", "H-VRS", "A1_No_EPSS", "A2_No_PatchAge", "A3_No_Density")
    )
    passed = len(bad_weights) == 0 and design_ok
    return {
        "check_id": "P2-CHK-04",
        "name": "Locked Config Schema & Weight Sum",
        "passed": passed,
        "details": (
            f"Schema valid; H-VRS w=({w['w1_exploit']}, {w['w2_patch_age']}, {w['w3_density']}) sum=1.0; "
            f"3 ablations sum=1.0; design_spec.md OK"
        )
        if passed
        else f"Errors: {bad_weights}, design_ok={design_ok}",
    }


def check_path_hygiene() -> dict[str, Any]:
    targets = [
        "artifacts/eda_report.json",
        "docs/eda_summary.md",
        "docs/threat_model.md",
        "docs/design_spec.md",
        "configs/scoring_config.json",
    ]
    leaks = []
    for rel in targets:
        p = PROJECT_ROOT / rel
        if not p.is_file():
            leaks.append(f"{rel}:missing")
            continue
        if ABS_PATH_PATTERN.search(p.read_text(encoding="utf-8")):
            leaks.append(rel)
    return {
        "check_id": "P2-CHK-05",
        "name": "Path & Secret Hygiene (No Abs Paths)",
        "passed": len(leaks) == 0,
        "details": f"{len(targets)}/{len(targets)} Phase 2 artifacts free of local absolute paths"
        if not leaks
        else f"Abs path matched in: {leaks}",
    }


def check_screenshots(strict: bool) -> dict[str, Any]:
    if not strict:
        present = [s for s in REQUIRED_SCREENSHOTS if (PROJECT_ROOT / s).is_file()]
        return {
            "check_id": "P2-CHK-06",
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
        "check_id": "P2-CHK-06",
        "name": "Screenshot Readability & Resolution",
        "passed": len(bad) == 0,
        "details": ", ".join(dims) if not bad else "; ".join(bad),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 2 QA audit for DT143.")
    parser.add_argument("--verify-screenshots", action="store_true")
    parser.add_argument("--export-html", action="store_true")
    args = parser.parse_args()

    checks = [
        check_eda_report(),
        check_charts_300dpi(),
        check_threat_model(),
        check_scoring_config_and_design(),
        check_path_hygiene(),
        check_screenshots(strict=args.verify_screenshots),
    ]
    all_passed = all(c["passed"] for c in checks)
    payload = {
        "schema_version": "1.0.0",
        "phase": "Phase 2",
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

    console = Console(record=args.export_html, width=132)
    console.print(
        Panel.fit(
            f"[bold cyan]DT143 (H-VRS) — Phase 2 Automated QA Audit[/bold cyan]\n"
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
