"""Capture hardware, OS, Python, Docker, and Syft environment snapshot for DT143."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOLS_LOCK_PATH = PROJECT_ROOT / "configs" / "tools_lock.json"
OUTPUT_PATH = PROJECT_ROOT / "artifacts" / "env_snapshot.json"


def _run_cmd(args: list[str]) -> tuple[int, str, str]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def get_docker_info() -> dict[str, Any]:
    rc_ver, out_ver, err_ver = _run_cmd(["docker", "version", "--format", "{{json .}}"])
    if rc_ver != 0:
        raise RuntimeError(f"Docker version check failed: {err_ver or out_ver}")
    parsed = json.loads(out_ver)
    client_ver = parsed.get("Client", {}).get("Version")
    server_ver = parsed.get("Server", {}).get("Version")
    server_os = parsed.get("Server", {}).get("Os")
    server_arch = parsed.get("Server", {}).get("Arch")
    return {
        "client_version": client_ver,
        "server_version": server_ver,
        "server_os": server_os,
        "server_arch": server_arch,
        "api_version": parsed.get("Server", {}).get("ApiVersion"),
    }


def get_syft_info() -> dict[str, Any]:
    if not TOOLS_LOCK_PATH.exists():
        raise FileNotFoundError(f"Missing tools lock file: {TOOLS_LOCK_PATH.name}")
    tools_lock = json.loads(TOOLS_LOCK_PATH.read_text(encoding="utf-8"))
    syft_cfg = tools_lock.get("tools", {}).get("syft", {})
    image_ref = syft_cfg.get("pinned_ref") or f"{syft_cfg.get('image')}:{syft_cfg.get('tag')}"
    if not image_ref:
        raise ValueError("Syft pinned reference missing in configs/tools_lock.json")

    rc, out, err = _run_cmd(["docker", "run", "--rm", image_ref, "version", "-o", "json"])
    if rc != 0:
        raise RuntimeError(f"Syft version execution failed: {err or out}")
    ver_json = json.loads(out)
    return {
        "execution_mode": "docker",
        "image": syft_cfg.get("image"),
        "tag": syft_cfg.get("tag"),
        "repo_digest": syft_cfg.get("repo_digest"),
        "pinned_ref": image_ref,
        "syft_version": ver_json.get("version"),
        "build_date": ver_json.get("buildDate"),
        "platform": ver_json.get("platform"),
    }


def capture_snapshot() -> dict[str, Any]:
    vm = psutil.virtual_memory()
    cpu_freq = psutil.cpu_freq()
    docker_info = get_docker_info()
    syft_info = get_syft_info()

    snapshot = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "captured_at_utc": datetime.now(timezone.utc).isoformat(),
        "host": {
            "os_system": platform.system(),
            "os_release": platform.release(),
            "os_version": platform.version(),
            "architecture": platform.machine(),
            "processor": platform.processor(),
            "cpu_physical_cores": psutil.cpu_count(logical=False),
            "cpu_logical_cores": psutil.cpu_count(logical=True),
            "cpu_max_freq_mhz": round(cpu_freq.max, 2) if cpu_freq else None,
            "ram_total_bytes": vm.total,
            "ram_total_gb": round(vm.total / (1024**3), 2),
        },
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
            "in_virtualenv": sys.prefix != sys.base_prefix,
        },
        "docker": docker_info,
        "syft": syft_info,
    }
    return snapshot


def main() -> int:
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    snapshot = capture_snapshot()
    OUTPUT_PATH.write_text(
        json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Environment snapshot saved to {OUTPUT_PATH.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
