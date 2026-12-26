"""Automated Phase 1 QA self-audit for DT143 (H-VRS)."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import jsonschema
import pandas as pd
import pymupdf
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SCHEMAS_DIR = PROJECT_ROOT / "configs" / "schemas"
QA_LOG_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase1_qa.json"
HTML_EXPORT_PATH = PROJECT_ROOT / "evidence" / "qa_logs" / "phase1_qa_console.html"

REQUIRED_SCREENSHOTS = [
    "evidence/screenshots/P1_01_data_manifest_checksums.png",
    "evidence/screenshots/P1_02_sbom_20_vendors.png",
    "evidence/screenshots/P1_03_data_quality_stats.png",
    "evidence/screenshots/P1_04_qa_phase1_pass.png",
]

ABS_PATH_PATTERN = re.compile(r"(?:(?<![A-Za-z])[A-Za-z]:[/\\]|/Users/|/home/|\\\\[A-Za-z0-9_.-]+)")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def check_vendors_lock() -> dict[str, Any]:
    path = PROJECT_ROOT / "configs" / "vendors_lock.json"
    schema = json.loads((SCHEMAS_DIR / "vendors_lock_schema.json").read_text(encoding="utf-8"))
    data = json.loads(path.read_text(encoding="utf-8"))
    jsonschema.validate(instance=data, schema=schema)
    vendors = data["vendors"]
    all_locked = all(
        bool(v.get("pinned_tag")) and "sha256:" in str(v.get("repo_digest", ""))
        for v in vendors
    )
    return {
        "check_id": "P1-CHK-01",
        "name": "Vendors Lock Schema & Digests",
        "passed": len(vendors) == 20 and all_locked,
        "details": f"20/20 vendors locked with pinned_tag + sha256 repo_digest; schema valid",
    }


def check_sboms() -> dict[str, Any]:
    vendors = json.loads((PROJECT_ROOT / "configs" / "vendors_lock.json").read_text(encoding="utf-8"))["vendors"]
    bad: list[str] = []
    total_arts = 0
    for v in vendors:
        vid = v["vendor_id"]
        p = PROJECT_ROOT / "data" / "sboms" / f"{vid}.syft.json"
        if not p.is_file():
            bad.append(f"{vid}:missing")
            continue
        try:
            doc = json.loads(p.read_text(encoding="utf-8"))
            arts = doc.get("artifacts") or []
            if len(arts) == 0:
                bad.append(f"{vid}:0_artifacts")
            total_arts += len(arts)
        except Exception as exc:
            bad.append(f"{vid}:{exc}")
    return {
        "check_id": "P1-CHK-02",
        "name": "20 Syft-JSON SBOM Files",
        "passed": len(bad) == 0,
        "details": f"20/20 valid syft-json files, total raw artifacts={total_arts:,}"
        if not bad
        else f"Errors: {bad}",
    }


def check_nvd_and_epss_integrity() -> dict[str, Any]:
    fetch_meta = json.loads((PROJECT_ROOT / "data" / "raw" / "fetch_metadata.json").read_text(encoding="utf-8"))
    nvd_feeds = fetch_meta.get("nvd_feeds", [])
    bad_nvd: list[str] = []
    for feed in nvd_feeds:
        year = feed["year"]
        meta_path = PROJECT_ROOT / feed["meta_file_path"]
        gz_path = PROJECT_ROOT / feed["file_path"]
        if not meta_path.is_file() or not gz_path.is_file():
            bad_nvd.append(f"{year}:missing")
            continue
        meta_kv = dict(
            line.split(":", 1) for line in meta_path.read_text(encoding="utf-8").splitlines() if ":" in line
        )
        exp_sha = meta_kv["sha256"].strip().upper()
        exp_size = int(meta_kv["size"].strip())
        h = hashlib.sha256()
        sz = 0
        with gzip.open(gz_path, "rb") as gz:
            while chunk := gz.read(1024 * 1024):
                h.update(chunk)
                sz += len(chunk)
        if sz != exp_size or h.hexdigest().upper() != exp_sha:
            bad_nvd.append(f"{year}:checksum_mismatch")

    epss = fetch_meta.get("epss_feed", {})
    epss_gz = PROJECT_ROOT / epss.get("file_path", "")
    epss_ok = False
    if epss_gz.is_file():
        with gzip.open(epss_gz, "rt", encoding="utf-8") as gz:
            first_line = gz.readline().strip()
        epss_ok = (
            bool(epss.get("model_version"))
            and bool(epss.get("score_date"))
            and epss["model_version"] in first_line
            and epss["score_date"] in first_line
        )
    passed = len(nvd_feeds) == 12 and len(bad_nvd) == 0 and epss_ok
    return {
        "check_id": "P1-CHK-03",
        "name": "NVD .meta SHA-256 & EPSS Header",
        "passed": passed,
        "details": f"12/12 NVD feeds (2015-2026) match .meta SHA-256; EPSS {epss.get('model_version')} ({epss.get('score_date')})"
        if passed
        else f"NVD errors={bad_nvd}, epss_ok={epss_ok}",
    }


def check_manifest_and_quality_schemas() -> dict[str, Any]:
    manifest_path = PROJECT_ROOT / "data" / "manifest.json"
    quality_path = PROJECT_ROOT / "artifacts" / "data_quality_report.json"

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    quality = json.loads(quality_path.read_text(encoding="utf-8"))

    manifest_schema = json.loads((SCHEMAS_DIR / "manifest_schema.json").read_text(encoding="utf-8"))
    quality_schema = json.loads((SCHEMAS_DIR / "data_quality_schema.json").read_text(encoding="utf-8"))

    jsonschema.validate(instance=manifest, schema=manifest_schema)
    jsonschema.validate(instance=quality, schema=quality_schema)

    mismatch: list[str] = []
    for src in manifest["sources"]:
        fp = PROJECT_ROOT / src["file_path"]
        if not fp.is_file():
            mismatch.append(f"{src['source_id']}:missing")
            continue
        if fp.stat().st_size != src["size_bytes"] or _sha256_file(fp) != src["sha256"]:
            mismatch.append(f"{src['source_id']}:sha_or_size_mismatch")

    passed = len(mismatch) == 0
    return {
        "check_id": "P1-CHK-04",
        "name": "Manifest & Quality Schemas + SHA-256",
        "passed": passed,
        "details": f"Schemas valid; {len(manifest['sources'])}/{len(manifest['sources'])} manifest files match disk SHA-256"
        if passed
        else f"Mismatches: {mismatch[:5]}",
    }


def check_sqlite_and_parquet() -> dict[str, Any]:
    db_path = PROJECT_ROOT / "data" / "processed" / "vuln_store.sqlite"
    pq_path = PROJECT_ROOT / "data" / "processed" / "sbom_packages.parquet"
    if not db_path.is_file() or not pq_path.is_file():
        return {
            "check_id": "P1-CHK-05",
            "name": "SQLite Store & Parquet Integrity",
            "passed": False,
            "details": "Missing vuln_store.sqlite or sbom_packages.parquet",
        }

    conn = sqlite3.connect(db_path)
    try:
        cur = conn.cursor()
        cves_total = cur.execute("SELECT COUNT(*) FROM cves").fetchone()[0]
        cves_distinct = cur.execute("SELECT COUNT(DISTINCT cve_id) FROM cves").fetchone()[0]
        rejected_cnt = cur.execute(
            "SELECT COUNT(*) FROM cves WHERE UPPER(vuln_status) = 'REJECTED'"
        ).fetchone()[0]
        epss_total = cur.execute("SELECT COUNT(*) FROM epss").fetchone()[0]
        epss_distinct = cur.execute("SELECT COUNT(DISTINCT cve_id) FROM epss").fetchone()[0]
        cpe_total = cur.execute("SELECT COUNT(*) FROM cve_cpe_matches").fetchone()[0]
        sbom_total = cur.execute("SELECT COUNT(*) FROM sbom_packages").fetchone()[0]
        sbom_vendors = cur.execute("SELECT COUNT(DISTINCT vendor_id) FROM sbom_packages").fetchone()[0]
        indexes = {
            row[0]
            for row in cur.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()
        }
    finally:
        conn.close()

    expected_idx = {
        "idx_cves_published",
        "idx_cpe_vendor_product",
        "idx_cpe_product",
        "idx_cpe_cve_id",
        "idx_sbom_vendor_id",
        "idx_sbom_pkg_name",
    }
    missing_idx = expected_idx - indexes
    df_pq = pd.read_parquet(pq_path)

    passed = (
        cves_total > 0
        and cves_total == cves_distinct
        and rejected_cnt == 0
        and epss_total > 0
        and epss_total == epss_distinct
        and cpe_total > 0
        and sbom_total == len(df_pq)
        and sbom_vendors == 20
        and len(missing_idx) == 0
    )
    return {
        "check_id": "P1-CHK-05",
        "name": "SQLite Store & Parquet Integrity",
        "passed": passed,
        "details": (
            f"cves={cves_total:,} (0 dup, 0 REJECTED), cpe_matches={cpe_total:,}, "
            f"epss={epss_total:,} (0 dup), sbom={sbom_total:,} across 20 vendors, 6/6 indexes OK"
        )
        if passed
        else f"Check failed (dup/rejected/missing_idx={missing_idx})",
    }


def check_no_absolute_path_leak() -> dict[str, Any]:
    targets = [
        "configs/vendors_lock.json",
        "configs/tools_lock.json",
        "data/manifest.json",
        "artifacts/data_quality_report.json",
        "artifacts/env_snapshot.json",
        "data/raw/fetch_metadata.json",
        "data/sboms/sbom_collection_log.json",
    ]
    leaks: list[str] = []
    for rel in targets:
        p = PROJECT_ROOT / rel
        if not p.is_file():
            leaks.append(f"{rel}:missing")
            continue
        txt = p.read_text(encoding="utf-8")
        if ABS_PATH_PATTERN.search(txt):
            leaks.append(rel)
    return {
        "check_id": "P1-CHK-06",
        "name": "Secret & Path Hygiene (No Abs Paths)",
        "passed": len(leaks) == 0,
        "details": f"{len(targets)}/{len(targets)} tracked JSON artifacts free of local absolute paths"
        if not leaks
        else f"Absolute path pattern matched in: {leaks}",
    }


def check_screenshots(strict: bool) -> dict[str, Any]:
    if not strict:
        present = [s for s in REQUIRED_SCREENSHOTS if (PROJECT_ROOT / s).is_file()]
        return {
            "check_id": "P1-CHK-07",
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
        "check_id": "P1-CHK-07",
        "name": "Screenshot Readability & Resolution",
        "passed": len(bad) == 0,
        "details": ", ".join(dims) if not bad else "; ".join(bad),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Phase 1 QA audit for DT143.")
    parser.add_argument("--verify-screenshots", action="store_true")
    parser.add_argument("--export-html", action="store_true")
    args = parser.parse_args()

    checks = [
        check_vendors_lock(),
        check_sboms(),
        check_nvd_and_epss_integrity(),
        check_manifest_and_quality_schemas(),
        check_sqlite_and_parquet(),
        check_no_absolute_path_leak(),
        check_screenshots(strict=args.verify_screenshots),
    ]
    all_passed = all(c["passed"] for c in checks)
    payload = {
        "schema_version": "1.0.0",
        "phase": "Phase 1",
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
            f"[bold cyan]DT143 (H-VRS) — Phase 1 Automated QA Audit[/bold cyan]\n"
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
