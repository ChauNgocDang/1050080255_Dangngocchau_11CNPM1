"""Lock 20 public Docker images with SHA-256 digests and generate syft-json SBOMs via pinned Syft Docker."""

from __future__ import annotations

import hashlib
import json
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
TOOLS_LOCK_PATH = PROJECT_ROOT / "configs" / "tools_lock.json"
VENDORS_LOCK_PATH = PROJECT_ROOT / "configs" / "vendors_lock.json"
SBOMS_DIR = PROJECT_ROOT / "data" / "sboms"
SBOM_LOG_PATH = SBOMS_DIR / "sbom_collection_log.json"

IMAGE_LICENSE_NOTE = (
    "Public Docker Hub Official / Verified Open-Source Container Image — "
    "analyzed locally offline for academic vulnerability research under respective upstream OSS licenses."
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _run(args: list[str], timeout: int = 300) -> tuple[int, str, str]:
    proc = subprocess.run(
        args,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _docker_pull_with_retry(image_ref: str, retries: int = 20) -> str:
    rc, _, _ = _run(["docker", "image", "inspect", image_ref], timeout=30)
    if rc == 0:
        return "cached_local"

    last_err = ""
    for attempt in range(1, retries + 1):
        print(f"  [docker pull {attempt}/{retries}] {image_ref}...", flush=True)
        rc, out, err = _run(["docker", "pull", image_ref], timeout=300)
        if rc == 0:
            return "pulled_from_registry"
        last_err = err or out
        if attempt < retries:
            wait_s = min(attempt, 5)
            print(f"  pull failed ({last_err[:120]}); retrying in {wait_s}s...", flush=True)
            time.sleep(wait_s)
    raise RuntimeError(f"Failed to pull Docker image {image_ref}: {last_err}")


def _inspect_image(image_ref: str, image_repo: str) -> dict[str, Any]:
    rc, out, err = _run(["docker", "image", "inspect", image_ref], timeout=30)
    if rc != 0:
        raise RuntimeError(f"docker image inspect failed for {image_ref}: {err}")
    data = json.loads(out)[0]
    repo_digests: list[str] = data.get("RepoDigests") or []
    chosen_rd = ""
    for rd in repo_digests:
        if rd.startswith(f"{image_repo}@sha256:") or rd.startswith(f"docker.io/{image_repo}@sha256:"):
            chosen_rd = rd
            break
    if not chosen_rd and repo_digests:
        chosen_rd = repo_digests[0]
    if "@sha256:" not in chosen_rd:
        raise RuntimeError(f"No RepoDigest found for {image_ref}: {repo_digests}")

    digest = "sha256:" + chosen_rd.split("@sha256:", 1)[1]
    return {
        "repo_digest": f"{image_repo}@{digest}",
        "digest": digest,
        "image_created_utc": data.get("Created") or "",
        "architecture": data.get("Architecture") or "",
        "os": data.get("Os") or "",
        "size_bytes": int(data.get("Size") or 0),
    }


def _scan_with_syft(
    syft_ref: str,
    vendor_id: str,
    local_ref: str,
    repo_digest: str,
) -> tuple[Path, str]:
    SBOMS_DIR.mkdir(parents=True, exist_ok=True)
    out_file = SBOMS_DIR / f"{vendor_id}.syft.json"

    # Attempt 1: scan local Docker daemon via /var/run/docker.sock
    cmd_sock = [
        "docker",
        "run",
        "--rm",
        "-v",
        "/var/run/docker.sock:/var/run/docker.sock",
        "-v",
        f"{SBOMS_DIR}:/out",
        syft_ref,
        "scan",
        f"docker:{local_ref}",
        "-o",
        f"syft-json=/out/{vendor_id}.syft.json",
    ]
    rc, out, err = _run(cmd_sock, timeout=300)
    if rc == 0 and out_file.is_file() and out_file.stat().st_size > 100:
        return out_file, "docker_socket_local"

    # Attempt 2: fallback to docker save -> docker-archive inside container
    tar_name = f".tmp_{vendor_id}.tar"
    tar_path = SBOMS_DIR / tar_name
    try:
        rc_save, _, err_save = _run(["docker", "save", "-o", str(tar_path), local_ref], timeout=300)
        if rc_save == 0 and tar_path.is_file():
            cmd_archive = [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{SBOMS_DIR}:/out",
                syft_ref,
                "scan",
                f"docker-archive:/out/{tar_name}",
                "-o",
                f"syft-json=/out/{vendor_id}.syft.json",
            ]
            rc_arc, _, err_arc = _run(cmd_archive, timeout=300)
            if rc_arc == 0 and out_file.is_file() and out_file.stat().st_size > 100:
                return out_file, "docker_archive_fallback"
    finally:
        tar_path.unlink(missing_ok=True)

    # Attempt 3: fallback to registry:<repo_digest>
    cmd_reg = [
        "docker",
        "run",
        "--rm",
        "-v",
        f"{SBOMS_DIR}:/out",
        syft_ref,
        "scan",
        f"registry:{repo_digest}",
        "-o",
        f"syft-json=/out/{vendor_id}.syft.json",
    ]
    rc_reg, out_reg, err_reg = _run(cmd_reg, timeout=300)
    if rc_reg == 0 and out_file.is_file() and out_file.stat().st_size > 100:
        return out_file, "registry_digest_fallback"

    raise RuntimeError(
        f"All Syft scan methods failed for {vendor_id} ({local_ref}). "
        f"Socket err: {err or out}; Registry err: {err_reg or out_reg}"
    )


def main() -> int:
    tools_lock = json.loads(TOOLS_LOCK_PATH.read_text(encoding="utf-8"))
    syft_ref = tools_lock["tools"]["syft"]["pinned_ref"]
    syft_ver = tools_lock["tools"]["syft"]["version"]

    vendors_data = json.loads(VENDORS_LOCK_PATH.read_text(encoding="utf-8"))
    vendors = vendors_data["vendors"]

    logs: list[dict[str, Any]] = []
    for idx, v in enumerate(vendors, start=1):
        vid = v["vendor_id"]
        repo = v["image_repo"]
        req_tag = v["requested_tag"]
        local_ref = f"{repo}:{req_tag}"
        print(f"[{idx}/20] Processing {vid} ({local_ref})...", flush=True)

        pull_mode = _docker_pull_with_retry(local_ref)
        meta = _inspect_image(local_ref, repo)

        v["pinned_tag"] = req_tag
        v["digest"] = meta["digest"]
        v["repo_digest"] = meta["repo_digest"]
        v["image_created_utc"] = meta["image_created_utc"]
        v["architecture"] = meta["architecture"]
        v["os"] = meta["os"]
        v["size_bytes"] = meta["size_bytes"]

        sbom_path = SBOMS_DIR / f"{vid}.syft.json"
        reuse_sbom = False
        if sbom_path.is_file() and sbom_path.stat().st_size > 100:
            try:
                existing = json.loads(sbom_path.read_text(encoding="utf-8"))
                src_digest = existing.get("source", {}).get("metadata", {}).get("imageDigest")
                if src_digest == meta["digest"] and len(existing.get("artifacts", [])) > 0:
                    reuse_sbom = True
            except Exception:
                reuse_sbom = False

        if reuse_sbom:
            scan_method = "cached_matching_digest"
        else:
            sbom_path, scan_method = _scan_with_syft(syft_ref, vid, local_ref, meta["repo_digest"])

        VENDORS_LOCK_PATH.write_text(
            json.dumps(vendors_data, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

        sbom_json = json.loads(sbom_path.read_text(encoding="utf-8"))
        artifact_count = len(sbom_json.get("artifacts", []))
        if artifact_count == 0:
            raise RuntimeError(f"Generated SBOM for {vid} contains 0 artifacts!")

        sbom_sha = _sha256_file(sbom_path)
        logs.append(
            {
                "vendor_id": vid,
                "group": v["group"],
                "image_ref": local_ref,
                "repo_digest": meta["repo_digest"],
                "pull_mode": pull_mode,
                "scan_method": scan_method,
                "syft_pinned_ref": syft_ref,
                "syft_version": syft_ver,
                "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
                "source_url": f"https://hub.docker.com/r/{repo}" if "/" in repo else f"https://hub.docker.com/_/{repo}",
                "license_and_terms": IMAGE_LICENSE_NOTE,
                "sbom_file_path": sbom_path.relative_to(PROJECT_ROOT).as_posix(),
                "sbom_size_bytes": sbom_path.stat().st_size,
                "sbom_sha256": sbom_sha,
                "raw_artifact_count": artifact_count,
            }
        )
        print(f"  -> {meta['digest'][:19]}... | method={scan_method} | artifacts={artifact_count}", flush=True)

    vendors_data["lock_status"] = "locked"
    vendors_data["locked_at_utc"] = datetime.now(timezone.utc).isoformat()
    VENDORS_LOCK_PATH.write_text(
        json.dumps(vendors_data, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    log_payload = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_vendors": len(logs),
        "records": logs,
    }
    SBOM_LOG_PATH.write_text(
        json.dumps(log_payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Locked 20 vendors in {VENDORS_LOCK_PATH.relative_to(PROJECT_ROOT)} and wrote {SBOM_LOG_PATH.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
