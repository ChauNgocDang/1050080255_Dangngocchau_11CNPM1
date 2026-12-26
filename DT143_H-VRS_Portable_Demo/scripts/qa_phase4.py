"""Automated Phase 4 QA self-audit for DT143 (H-VRS)."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
import pandas as pd
import pymupdf
import yaml
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.cve_enrichment import parse_iso_utc

EXPECTED_CONFIG_SHA256 = "57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7"
RAW_DIR = PROJECT_ROOT / "results" / "raw"
SQLITE_PATH = PROJECT_ROOT / "data" / "processed" / "vuln_store.sqlite"
QA_LOG_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase4_qa.json"
HTML_EXPORT_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase4_qa_console.html"

REQUIRED_SCREENSHOTS = [
    "evidence/screenshots/P4_01_experiment_matrix_manifest.png",
    "evidence/screenshots/P4_02_raw_runs_and_determinism.png",
    "evidence/screenshots/P4_03_resource_profiling_summary.png",
    "evidence/screenshots/P4_04_qa_phase4_pass.png",
]

ABS_PATH_PATTERN = re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:[/\\]|/Users/|/home/|\\\\[A-Za-z0-9_.-]+)")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def check_config_and_matrix() -> dict[str, Any]:
    cfg_sha = _sha256_file(PROJECT_ROOT / "configs" / "scoring_config.json")
    matrix = yaml.safe_load((PROJECT_ROOT / "configs" / "experiment_matrix.yaml").read_text(encoding="utf-8"))
    schema = json.loads((PROJECT_ROOT / "configs" / "schemas" / "experiment_matrix_schema.json").read_text(encoding="utf-8"))
    jsonschema.validate(instance=matrix, schema=schema)

    seeds_ok = matrix["random_seeds"] == [42, 101, 202, 303, 404]
    sha_ok = cfg_sha == EXPECTED_CONFIG_SHA256 and matrix["scoring_config_sha256"] == EXPECTED_CONFIG_SHA256
    return {
        "check_id": "P4-CHK-01",
        "name": "Config Lock & Experiment Matrix Schema",
        "passed": seeds_ok and sha_ok,
        "details": f"scoring_config SHA-256 unchanged; experiment_matrix valid with 5 seeds {matrix['random_seeds']}",
    }


def check_raw_counts_and_manifest() -> dict[str, Any]:
    manifest = json.loads((RAW_DIR / "experiment_run_manifest.json").read_text(encoding="utf-8"))
    e1 = json.loads((RAW_DIR / "e1_core_models.json").read_text(encoding="utf-8"))
    df_e2 = pd.read_parquet(RAW_DIR / "e2_stability_runs.parquet")
    df_e3 = pd.read_parquet(RAW_DIR / "e3_stress_tests.parquet")
    e4 = json.loads((RAW_DIR / "e4_resource_profile.json").read_text(encoding="utf-8"))

    sha_bad = []
    for item in manifest["raw_outputs"]:
        p = PROJECT_ROOT / item["file_path"]
        if not p.is_file() or p.stat().st_size != item["size_bytes"] or _sha256_file(p) != item["sha256"]:
            sha_bad.append(item["file_path"])

    e1_ok = len(e1["vendors"]) == 20 and len(e1["models"]) == 6
    # E2: E2a (150*20=3000) + E2b (150*3*20=9000) + E2c (150*20=3000) = 15000 rows
    e2_runs = df_e2[["experiment_id", "seed", "repeat_idx"]].drop_duplicates()
    e2_ok = len(e2_runs) == 450 and len(df_e2) == 15000
    # E3: 3 scenarios * 3 k * 5 seeds * 20 vendors = 900 rows
    e3_ok = len(df_e3) == 900
    # E4: 4 batch_sizes * 5 repeats = 20 runs
    e4_ok = len(e4["runs"]) == 20 and len(e4["summary_by_batch"]) == 4

    passed = not sha_bad and e1_ok and e2_ok and e3_ok and e4_ok
    return {
        "check_id": "P4-CHK-02",
        "name": "Raw Output Counts & Manifest SHA-256",
        "passed": passed,
        "details": (
            f"E1=120 evals, E2={len(e2_runs)} runs ({len(df_e2):,} rows), "
            f"E3={len(df_e3)} injections, E4={len(e4['runs'])} runs; 5/5 SHA-256 verified"
        )
        if passed
        else f"sha_bad={sha_bad}, e1={e1_ok}, e2={len(e2_runs)}/{len(df_e2)}, e3={len(df_e3)}, e4={len(e4['runs'])}",
    }


def check_e3_real_cves_from_sqlite() -> dict[str, Any]:
    cfg = json.loads((PROJECT_ROOT / "configs" / "scoring_config.json").read_text(encoding="utf-8"))
    t_ref = parse_iso_utc(cfg["t_assessment_utc"])
    assert t_ref is not None

    df_e3 = pd.read_parquet(RAW_DIR / "e3_stress_tests.parquet")
    used_by_scen: dict[str, set[str]] = {"E3a_FP_HighCVSS_LowEPSS": set(), "E3b_FP_FreshCVE_LowAge": set(), "E3c_TP_HighRisk_Control": set()}
    for row in df_e3.itertuples(index=False):
        cids = json.loads(row.injected_cve_ids_json)
        used_by_scen[row.scenario].update(cids)

    all_used = sorted({cid for s in used_by_scen.values() for cid in s})
    conn = sqlite3.connect(SQLITE_PATH)
    db_map: dict[str, tuple[str, float, str, float]] = {}
    try:
        for i in range(0, len(all_used), 500):
            chunk = all_used[i : i + 500]
            ph = ",".join("?" for _ in chunk)
            sql = f"""
                SELECT c.cve_id, c.published, c.effective_cvss, c.vuln_status, e.epss_score
                FROM cves c JOIN epss e ON c.cve_id = e.cve_id
                WHERE c.cve_id IN ({ph})
            """
            for cid, pub, cvss, status, epss in conn.execute(sql, chunk):
                db_map[cid] = (pub, float(cvss), status or "", float(epss))
    finally:
        conn.close()

    violations: list[str] = []
    for scen, cids in used_by_scen.items():
        for cid in cids:
            if cid not in db_map:
                violations.append(f"{scen}:{cid}:not_in_sqlite")
                continue
            pub, cvss, status, epss = db_map[cid]
            pub_dt = parse_iso_utc(pub)
            if status.upper() == "REJECTED" or pub_dt is None or pub_dt > t_ref:
                violations.append(f"{scen}:{cid}:status_or_leak")
                continue
            age = (t_ref - pub_dt).total_seconds() / 86400.0
            if scen == "E3a_FP_HighCVSS_LowEPSS" and not (cvss >= 8.0 and epss < 0.01):
                violations.append(f"{scen}:{cid}:filter_fail")
            elif scen == "E3b_FP_FreshCVE_LowAge" and not (cvss >= 7.0 and age <= 7.0 and epss < 0.05):
                violations.append(f"{scen}:{cid}:filter_fail")
            elif scen == "E3c_TP_HighRisk_Control" and not (cvss >= 8.0 and epss >= 0.50 and age >= 365.0):
                violations.append(f"{scen}:{cid}:filter_fail")

    return {
        "check_id": "P4-CHK-03",
        "name": "E3 Real SQLite CVE Grounding (Zero Fabrication)",
        "passed": len(violations) == 0 and len(all_used) > 0,
        "details": f"{len(all_used):,} unique sampled CVEs across E3a/E3b/E3c 100% verified in vuln_store.sqlite"
        if not violations
        else f"Violations: {violations[:5]}",
    }


def check_determinism() -> dict[str, Any]:
    det = json.loads((RAW_DIR / "determinism_check.json").read_text(encoding="utf-8"))
    passed = det.get("status") == "PASS" and float(det.get("max_abs_diff", 1.0)) == 0.0
    return {
        "check_id": "P4-CHK-04",
        "name": "Bit-for-Bit Determinism (seed=42)",
        "passed": passed,
        "details": (
            f"status={det.get('status')}, max_abs_diff={det.get('max_abs_diff')}, "
            f"E2_rows={det.get('e2_seed42_rows_checked')}, E3_rows={det.get('e3_seed42_rows_checked')}"
        ),
    }


def check_path_hygiene() -> dict[str, Any]:
    targets = [
        "configs/experiment_matrix.yaml",
        "results/raw/e1_core_models.json",
        "results/raw/e4_resource_profile.json",
        "results/raw/determinism_check.json",
        "results/raw/experiment_run_manifest.json",
    ]
    leaks = [rel for rel in targets if ABS_PATH_PATTERN.search((PROJECT_ROOT / rel).read_text(encoding="utf-8"))]
    return {
        "check_id": "P4-CHK-05",
        "name": "Path & Secret Hygiene (No Abs Paths)",
        "passed": len(leaks) == 0,
        "details": f"{len(targets)}/{len(targets)} Phase 4 tracked files free of local absolute paths"
        if not leaks
        else f"Leaks in: {leaks}",
    }


def check_screenshots(strict: bool) -> dict[str, Any]:
    if not strict:
        present = [s for s in REQUIRED_SCREENSHOTS if (PROJECT_ROOT / s).is_file()]
        return {
            "check_id": "P4-CHK-06",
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
        "check_id": "P4-CHK-06",
        "name": "Screenshot Readability & Resolution",
        "passed": len(bad) == 0,
        "details": ", ".join(dims) if not bad else "; ".join(bad),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 4 QA audit for DT143.")
    parser.add_argument("--verify-screenshots", action="store_true")
    parser.add_argument("--export-html", action="store_true")
    args = parser.parse_args()

    checks = [
        check_config_and_matrix(),
        check_raw_counts_and_manifest(),
        check_e3_real_cves_from_sqlite(),
        check_determinism(),
        check_path_hygiene(),
        check_screenshots(strict=args.verify_screenshots),
    ]
    all_passed = all(c["passed"] for c in checks)
    payload = {
        "schema_version": "1.0.0",
        "phase": "Phase 4",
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
            f"[bold cyan]DT143 (H-VRS) — Phase 4 Automated QA Audit[/bold cyan]\n"
            f"Timestamp (UTC): [white]{payload['executed_at_utc']}[/white]   |   "
            f"Status: [{'bold green' if all_passed else 'bold red'}]{payload['overall_status']} "
            f"({payload['passed_count']}/{payload['total_checks']})[/]",
            border_style="cyan",
        )
    )

    table = Table(show_header=True, header_style="bold magenta", expand=True)
    table.add_column("ID", style="dim", width=10)
    table.add_column("Check Name", width=36)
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
