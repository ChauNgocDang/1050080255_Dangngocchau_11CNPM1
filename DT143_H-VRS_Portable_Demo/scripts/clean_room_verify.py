"""Clean-Room End-to-End Verification Script for DT143 (H-VRS).

Copies source code, configs, tests, and processed data into an isolated temporary
directory outside the workspace, executes `python -m src.cli run-pipeline` without
any pre-existing `results/`, verifies deterministic zero-diff equivalence against
`results/raw/e1_core_models.json`, then copies Phase 5 evaluation artifacts and
runs the full `pytest -v` test suite inside the clean-room directory.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PROJECT_ROOT = Path(__file__).resolve().parent.parent
MODELS = [
    "H_VRS_Full",
    "B0_CVSS_Sum",
    "B1_CVSS_Mean",
    "A1_No_EPSS",
    "A2_No_PatchAge",
    "A3_No_Density",
]


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def copy_clean_inputs(temp_root: Path) -> list[str]:
    copied: list[str] = []
    ignore_fn = shutil.ignore_patterns("__pycache__", "*.pyc", ".pytest_cache")

    for dir_name in ("src", "scripts", "tests", "configs"):
        shutil.copytree(PROJECT_ROOT / dir_name, temp_root / dir_name, ignore=ignore_fn)
        copied.append(f"{dir_name}/")

    for file_name in ("pyproject.toml", "requirements.txt"):
        src_file = PROJECT_ROOT / file_name
        if src_file.exists():
            shutil.copy2(src_file, temp_root / file_name)
            copied.append(file_name)

    data_dest = temp_root / "data"
    data_dest.mkdir(parents=True, exist_ok=True)
    shutil.copy2(PROJECT_ROOT / "data" / "manifest.json", data_dest / "manifest.json")
    copied.append("data/manifest.json")

    shutil.copytree(PROJECT_ROOT / "data" / "sboms", data_dest / "sboms", ignore=ignore_fn)
    copied.append("data/sboms/")

    shutil.copytree(
        PROJECT_ROOT / "data" / "processed", data_dest / "processed", ignore=ignore_fn
    )
    copied.append("data/processed/")
    return copied


def compare_outputs(ref_path: Path, clean_path: Path) -> dict[str, Any]:
    ref_data = json.loads(ref_path.read_text(encoding="utf-8"))
    clean_data = json.loads(clean_path.read_text(encoding="utf-8"))

    ref_vendors = {v["vendor_id"]: v for v in ref_data["vendors"]}
    clean_vendors = {v["vendor_id"]: v for v in clean_data["vendors"]}

    assert set(ref_vendors.keys()) == set(clean_vendors.keys()), "Vendor ID sets differ!"

    max_abs_diff = 0.0
    rank_mismatches = 0
    per_model_max_diff: dict[str, float] = {m: 0.0 for m in MODELS}

    for vid, ref_v in ref_vendors.items():
        cln_v = clean_vendors[vid]
        for m in MODELS:
            diff = abs(float(ref_v["models"][m]["score"]) - float(cln_v["models"][m]["score"]))
            if diff > max_abs_diff:
                max_abs_diff = diff
            if diff > per_model_max_diff[m]:
                per_model_max_diff[m] = diff
            if int(ref_v["ranks"][m]) != int(cln_v["ranks"][m]):
                rank_mismatches += 1

    return {
        "vendor_count_ref": len(ref_vendors),
        "vendor_count_clean": len(clean_vendors),
        "max_abs_diff": max_abs_diff,
        "rank_mismatches": rank_mismatches,
        "per_model_max_diff": per_model_max_diff,
        "t_assessment_match": ref_data["t_assessment_utc"] == clean_data["t_assessment_utc"],
    }


def main() -> int:
    ref_e1 = PROJECT_ROOT / "results" / "raw" / "e1_core_models.json"
    ref_eval = PROJECT_ROOT / "results" / "metrics" / "phase5_evaluation_summary.json"
    if not ref_e1.exists() or not ref_eval.exists():
        raise FileNotFoundError("Missing reference results files for clean-room comparison.")

    t_total_start = time.perf_counter()
    report: dict[str, Any] = {
        "schema_version": "1.0.0",
        "executed_at_utc": datetime.now(timezone.utc).isoformat(),
        "python_executable": "venv_python",
        "reference_e1_path": "results/raw/e1_core_models.json",
    }

    with tempfile.TemporaryDirectory(prefix="dt143_clean_room_") as tmp_str:
        temp_root = Path(tmp_str)
        t_copy_start = time.perf_counter()
        copied_items = copy_clean_inputs(temp_root)
        copy_elapsed = time.perf_counter() - t_copy_start

        clean_env = os.environ.copy()
        clean_env["PYTHONIOENCODING"] = "utf-8"

        # Step 1: Run pipeline in clean-room with NO pre-existing results/
        clean_e1_rel = Path("results") / "raw" / "e1_core_models.json"
        t_pipe_start = time.perf_counter()
        pipe_proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "src.cli",
                "run-pipeline",
                "--output",
                str(clean_e1_rel),
            ],
            cwd=str(temp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        pipe_elapsed = time.perf_counter() - t_pipe_start

        if pipe_proc.returncode != 0:
            raise RuntimeError(
                f"Clean-room pipeline failed (exit={pipe_proc.returncode}):\n"
                f"{pipe_proc.stdout}\n{pipe_proc.stderr}"
            )

        diff_metrics = compare_outputs(ref_e1, temp_root / clean_e1_rel)

        # Step 2: Copy evaluation summary so FastAPI test_demo_api.py can verify the fresh clean-room e1_core_models.json
        (temp_root / "results" / "metrics").mkdir(parents=True, exist_ok=True)
        shutil.copy2(ref_eval, temp_root / "results" / "metrics" / "phase5_evaluation_summary.json")

        t_pytest_start = time.perf_counter()
        pytest_proc = subprocess.run(
            [sys.executable, "-m", "pytest", "-v"],
            cwd=str(temp_root),
            env=clean_env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        pytest_elapsed = time.perf_counter() - t_pytest_start

        # Sanitize any accidental temp path strings from captured output
        tmp_norm = str(temp_root).replace("\\", "/")
        clean_pytest_stdout = (
            pytest_proc.stdout.replace(str(temp_root), "<CLEAN_ROOM_ROOT>")
            .replace(tmp_norm, "<CLEAN_ROOM_ROOT>")
            .replace(str(PROJECT_ROOT), "<WORKSPACE_ROOT>")
        )
        clean_pipe_stdout = (
            pipe_proc.stdout.replace(str(temp_root), "<CLEAN_ROOM_ROOT>")
            .replace(tmp_norm, "<CLEAN_ROOM_ROOT>")
        )

        # Parse summary line (e.g., "29 passed in ...")
        summary_line = ""
        for line in reversed(clean_pytest_stdout.splitlines()):
            if "passed" in line or "failed" in line or "error" in line:
                summary_line = line.strip()
                break

        report.update(
            {
                "copied_clean_items": copied_items,
                "copy_elapsed_s": round(copy_elapsed, 3),
                "pipeline_run": {
                    "returncode": pipe_proc.returncode,
                    "elapsed_s": round(pipe_elapsed, 3),
                    "stdout_tail": clean_pipe_stdout.strip().splitlines()[-5:],
                },
                "determinism_comparison": diff_metrics,
                "pytest_run": {
                    "returncode": pytest_proc.returncode,
                    "elapsed_s": round(pytest_elapsed, 3),
                    "summary_line": summary_line,
                    "test_lines": [
                        ln.strip()
                        for ln in clean_pytest_stdout.splitlines()
                        if "::test_" in ln
                    ],
                },
                "scoring_config_sha256": sha256_file(temp_root / "configs" / "scoring_config.json"),
                "isolated_temp_dir_cleaned": True,
            }
        )

    total_elapsed = time.perf_counter() - t_total_start
    report["total_elapsed_s"] = round(total_elapsed, 3)

    expected_cfg_sha = sha256_file(PROJECT_ROOT / "configs" / "scoring_config.json")
    passed = (
        report["pipeline_run"]["returncode"] == 0
        and report["determinism_comparison"]["max_abs_diff"] == 0.0
        and report["determinism_comparison"]["rank_mismatches"] == 0
        and report["determinism_comparison"]["t_assessment_match"] is True
        and report["scoring_config_sha256"] == expected_cfg_sha
        and report["pytest_run"]["returncode"] == 0
    )
    report["status"] = "PASS" if passed else "FAIL"

    out_path = PROJECT_ROOT / "evidence" / "qa_logs" / "phase6_clean_room.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"Clean-Room Verify: status={report['status']} | "
        f"max_abs_diff={report['determinism_comparison']['max_abs_diff']} | "
        f"rank_mismatches={report['determinism_comparison']['rank_mismatches']} | "
        f"pytest='{report['pytest_run']['summary_line']}' | "
        f"elapsed={report['total_elapsed_s']}s"
    )
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
