"""Command-line interface for DT143 H-VRS scoring pipeline, reproduction, and demo server."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from rich.console import Console
from rich.table import Table

from src.pipeline import DEFAULT_SMOKE_OUTPUT, PROJECT_ROOT, run_pipeline


def _resolve_repo_path(path_arg: str) -> Path:
    p = Path(path_arg)
    return p if p.is_absolute() else PROJECT_ROOT / p


def cmd_run_pipeline(args: argparse.Namespace) -> int:
    out_path = _resolve_repo_path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    result = run_pipeline()
    out_path.write_text(
        json.dumps(result, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    console = Console(width=132)
    perf = result["performance"]
    console.print(
        f"[bold cyan]DT143 Pipeline Run Complete[/bold cyan] | "
        f"Vendors: {result['vendor_count']} | Runtime: {perf['runtime_seconds']}s | "
        f"Tracemalloc Peak: {perf['tracemalloc_peak_mb']} MB | "
        f"RSS End: {perf['process_rss_end_mb']} MB | "
        f"Max Explain Err: {perf['max_explainability_abs_err']:.2e}"
    )

    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Vendor ID", width=19)
    table.add_column("Group", width=18)
    table.add_column("Pkgs", justify="right", width=5)
    table.add_column("Unique CVEs", justify="right", width=11)
    table.add_column("Unscored", justify="right", width=8)
    table.add_column("B0 Score", justify="right", width=9)
    table.add_column("H-VRS", justify="right", width=9)
    table.add_column("Rank B0->HVRS", justify="center", width=14)

    for row in sorted(result["vendors"], key=lambda r: r["ranks"]["H_VRS_Full"]):
        b0 = row["models"]["B0_CVSS_Sum"]["score"]
        hv = row["models"]["H_VRS_Full"]["score"]
        rb0 = row["ranks"]["B0_CVSS_Sum"]
        rhv = row["ranks"]["H_VRS_Full"]
        table.add_row(
            row["vendor_id"],
            row["group"],
            str(row["dedup_packages"]),
            str(row["total_unique_cves"]),
            str(row["unscored_cve_count"]),
            f"{b0:.2f}",
            f"{hv:.2f}",
            f"#{rb0} -> #{rhv}",
        )
    console.print(table)
    return 0


def cmd_serve_demo(args: argparse.Namespace) -> int:
    import uvicorn

    uvicorn.run("src.demo_app:app", host=args.host, port=args.port, reload=False, log_level="info")
    return 0


def _run_step(cmd: list[str], label: str) -> None:
    print(f"[reproduce-all] Running {label}: {' '.join(cmd)}", flush=True)
    rc = subprocess.run(cmd, cwd=str(PROJECT_ROOT)).returncode
    if rc != 0:
        raise RuntimeError(f"Step '{label}' failed with exit code {rc}")


def cmd_reproduce_all(args: argparse.Namespace) -> int:
    py = sys.executable
    if args.full_fetch:
        _run_step([py, "scripts/fetch_nvd_epss.py"], "fetch_nvd_epss")
        _run_step([py, "scripts/collect_sboms.py"], "collect_sboms")
        _run_step([py, "scripts/build_processed_store.py"], "build_processed_store")

    _run_step([py, "-m", "src.cli", "run-pipeline"], "run-pipeline")
    _run_step([py, "scripts/run_experiments.py"], "run_experiments")
    _run_step([py, "scripts/evaluate_metrics.py"], "evaluate_metrics")
    _run_step([py, "-m", "pytest", "-v", "--tb=short"], "pytest")
    print("[reproduce-all] Full reproduction pipeline completed successfully.", flush=True)
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="src.cli", description="DT143 H-VRS CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    run_p = sub.add_parser("run-pipeline", help="Run end-to-end 20-vendor H-VRS scoring pipeline")
    run_p.add_argument(
        "--output",
        default=str(DEFAULT_SMOKE_OUTPUT.relative_to(PROJECT_ROOT).as_posix()),
        help="Output JSON path (relative to repo root)",
    )
    run_p.set_defaults(func=cmd_run_pipeline)

    srv_p = sub.add_parser("serve-demo", help="Launch FastAPI interactive Web Demo dashboard")
    srv_p.add_argument("--host", default="127.0.0.1", help="Bind host (default 127.0.0.1)")
    srv_p.add_argument("--port", type=int, default=8000, help="Bind port (default 8000)")
    srv_p.set_defaults(func=cmd_serve_demo)

    rep_p = sub.add_parser("reproduce-all", help="Reproduce pipeline, experiments, metrics, and pytest suite")
    rep_p.add_argument(
        "--full-fetch",
        action="store_true",
        help="Also re-fetch NVD/EPSS feeds, re-scan 20 Docker images via Syft, and rebuild SQLite store",
    )
    rep_p.set_defaults(func=cmd_reproduce_all)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
