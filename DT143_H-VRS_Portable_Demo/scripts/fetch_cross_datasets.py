"""Fetch real cross-dataset inputs (DS01-DS10) cleanly without pulling heavy Docker images.

- Uses pinned Syft Docker (`configs/tools_lock.json`) in `registry:<image>` mode for DS01-DS06.
- Downloads public OSS lockfiles and scans them via Syft `dir:` mode for DS07.
- Downloads CISA KEV (DS08), queries OSV.dev batch API by PURL for Original 20 vendors (DS09),
  and downloads historical FIRST EPSS snapshots for 2024-12-06 and 2025-12-06 (DS10).
- Records SHA-256 digests and relative paths in `data/cross_dataset/manifest_cross.json`.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
import yaml

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CROSS_CFG_PATH = PROJECT_ROOT / "configs" / "cross_datasets.yaml"
TOOLS_LOCK_PATH = PROJECT_ROOT / "configs" / "tools_lock.json"
VENDORS_LOCK_PATH = PROJECT_ROOT / "configs" / "vendors_lock.json"
ORIG_SBOMS_DIR = PROJECT_ROOT / "data" / "sboms"

CROSS_ROOT = PROJECT_ROOT / "data" / "cross_dataset"
SBOMS_DIR = CROSS_ROOT / "sboms"
LOCKFILES_DIR = CROSS_ROOT / "lockfiles"
EXTERNAL_DIR = CROSS_ROOT / "external"
MANIFEST_PATH = CROSS_ROOT / "manifest_cross.json"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _syft_scan_registry(
    syft_ref: str,
    dataset_id: str,
    sample: dict[str, Any],
) -> dict[str, Any]:
    sid = sample["id"]
    out_file = SBOMS_DIR / f"{sid}.syft.json"
    candidates = [sample["image_ref"]] + list(sample.get("fallback_refs") or [])

    if out_file.is_file() and out_file.stat().st_size > 100:
        try:
            doc = json.loads(out_file.read_text(encoding="utf-8"))
            if len(doc.get("artifacts", [])) > 0:
                src_meta = doc.get("source", {}).get("metadata", {})
                return {
                    "dataset_id": dataset_id,
                    "sample_id": sid,
                    "requested_ref": sample["image_ref"],
                    "resolved_ref": sample.get("resolved_ref", sample["image_ref"]),
                    "image_digest": src_meta.get("imageDigest") or src_meta.get("manifestDigest") or "cached",
                    "scan_method": "cached_syft_json",
                    "artifact_count": len(doc["artifacts"]),
                    "file_path": out_file.relative_to(PROJECT_ROOT).as_posix(),
                    "size_bytes": out_file.stat().st_size,
                    "sha256": sha256_file(out_file),
                }
        except Exception:
            pass

    last_err = ""
    for ref in candidates:
        cmd = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{SBOMS_DIR}:/out",
            syft_ref,
            "scan",
            f"registry:{ref}",
            "-o",
            f"syft-json=/out/{sid}.syft.json",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=480,
            )
            if proc.returncode == 0 and out_file.is_file() and out_file.stat().st_size > 50:
                doc = json.loads(out_file.read_text(encoding="utf-8"))
                arts = doc.get("artifacts", [])
                if len(arts) > 0:
                    src_meta = doc.get("source", {}).get("metadata", {})
                    return {
                        "dataset_id": dataset_id,
                        "sample_id": sid,
                        "requested_ref": sample["image_ref"],
                        "resolved_ref": ref,
                        "image_digest": src_meta.get("imageDigest") or src_meta.get("manifestDigest") or "",
                        "scan_method": "syft_registry_no_pull",
                        "artifact_count": len(arts),
                        "file_path": out_file.relative_to(PROJECT_ROOT).as_posix(),
                        "size_bytes": out_file.stat().st_size,
                        "sha256": sha256_file(out_file),
                    }
                last_err = f"0 artifacts returned for {ref}"
            else:
                last_err = (proc.stderr or proc.stdout).strip()[-240:]
        except subprocess.TimeoutExpired:
            last_err = f"Timeout 480s scanning registry:{ref}"

    raise RuntimeError(f"Failed Syft registry scan for {sid} ({candidates}): {last_err}")


def fetch_ds01_to_ds06(cfg: dict[str, Any], syft_ref: str) -> list[dict[str, Any]]:
    SBOMS_DIR.mkdir(parents=True, exist_ok=True)
    tasks: list[tuple[str, dict[str, Any]]] = []
    for ds_id, ds_cfg in cfg["container_datasets"].items():
        for sample in ds_cfg["samples"]:
            tasks.append((ds_id, sample))

    print(f"[DS01-DS06] Scanning {len(tasks)} container images via Syft registry mode (workers=4)...", flush=True)
    results: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        fut_map = {
            pool.submit(_syft_scan_registry, syft_ref, ds_id, sample): (ds_id, sample["id"])
            for ds_id, sample in tasks
        }
        for fut in as_completed(fut_map):
            res = fut.result()
            results.append(res)
            print(
                f"  [OK] {res['dataset_id']} :: {res['sample_id']} ({res['resolved_ref']}) "
                f"-> {res['artifact_count']} artifacts ({res['scan_method']})",
                flush=True,
            )

    results.sort(key=lambda r: (r["dataset_id"], r["sample_id"]))
    return results


def fetch_ds07_lockfiles(cfg: dict[str, Any], syft_ref: str, session: requests.Session) -> list[dict[str, Any]]:
    SBOMS_DIR.mkdir(parents=True, exist_ok=True)
    LOCKFILES_DIR.mkdir(parents=True, exist_ok=True)
    ds_cfg = cfg["DS07_source_repo_sbom"]
    entries: list[dict[str, Any]] = []

    for sample in ds_cfg["samples"]:
        sid = sample["id"]
        proj_dir = LOCKFILES_DIR / sid
        proj_dir.mkdir(parents=True, exist_ok=True)
        lock_path = proj_dir / sample["filename"]

        resp = session.get(sample["url"], timeout=60)
        resp.raise_for_status()
        lock_path.write_bytes(resp.content)

        out_file = SBOMS_DIR / f"{sid}.syft.json"
        cmd = [
            "docker",
            "run",
            "--rm",
            "-v",
            f"{proj_dir}:/src:ro",
            "-v",
            f"{SBOMS_DIR}:/out",
            syft_ref,
            "scan",
            "dir:/src",
            "-o",
            f"syft-json=/out/{sid}.syft.json",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180)
        if proc.returncode != 0 or not out_file.is_file():
            raise RuntimeError(f"Syft dir scan failed for {sid}: {proc.stderr or proc.stdout}")
        doc = json.loads(out_file.read_text(encoding="utf-8"))
        arts = doc.get("artifacts", [])
        print(f"  [OK] DS07 :: {sid} ({sample['project_name']}) -> {len(arts)} packages", flush=True)

        entries.append(
            {
                "dataset_id": "DS07_source_repo_sbom",
                "sample_id": sid,
                "project_name": sample["project_name"],
                "ecosystem": sample["ecosystem"],
                "source_url": sample["url"],
                "lockfile_path": lock_path.relative_to(PROJECT_ROOT).as_posix(),
                "lockfile_sha256": sha256_file(lock_path),
                "sbom_path": out_file.relative_to(PROJECT_ROOT).as_posix(),
                "sbom_sha256": sha256_file(out_file),
                "artifact_count": len(arts),
            }
        )
    return entries


def fetch_ds08_kev(cfg: dict[str, Any], session: requests.Session) -> dict[str, Any]:
    EXTERNAL_DIR.mkdir(parents=True, exist_ok=True)
    kev_cfg = cfg["external_datasets"]["DS08_cisa_kev"]
    out_path = PROJECT_ROOT / kev_cfg["local_path"]

    resp = session.get(kev_cfg["url"], timeout=60)
    resp.raise_for_status()
    out_path.write_bytes(resp.content)
    data = json.loads(resp.content.decode("utf-8"))
    vulns = data.get("vulnerabilities", [])
    print(f"[DS08 KEV] Downloaded version={data.get('catalogVersion')} count={len(vulns)}", flush=True)
    return {
        "dataset_id": "DS08_cisa_kev",
        "source_url": kev_cfg["url"],
        "catalog_version": data.get("catalogVersion", ""),
        "date_released": data.get("dateReleased", ""),
        "vulnerability_count": len(vulns),
        "file_path": out_path.relative_to(PROJECT_ROOT).as_posix(),
        "size_bytes": out_path.stat().st_size,
        "sha256": sha256_file(out_path),
    }


def _fetch_osv_vuln_detail(vuln_id: str, session: requests.Session) -> dict[str, Any]:
    resp = session.get(f"https://api.osv.dev/v1/vulns/{vuln_id}", timeout=30)
    resp.raise_for_status()
    raw = resp.json()
    return {
        "id": raw.get("id"),
        "aliases": raw.get("aliases", []),
        "published": raw.get("published", ""),
        "modified": raw.get("modified", ""),
        "severity": raw.get("severity", []),
        "summary": (raw.get("summary") or "")[:200],
    }


def fetch_ds09_osv(cfg: dict[str, Any], session: requests.Session) -> dict[str, Any]:
    EXTERNAL_DIR.mkdir(parents=True, exist_ok=True)
    osv_cfg = cfg["external_datasets"]["DS09_osv_purl"]
    cache_path = PROJECT_ROOT / osv_cfg["cache_path"]
    vendors_lock = json.loads(VENDORS_LOCK_PATH.read_text(encoding="utf-8"))

    # Collect unique PURLs across Original 20 SBOMs
    vendor_purls: dict[str, list[dict[str, str]]] = {}
    unique_purls: list[str] = []
    seen_purls: set[str] = set()

    for v in vendors_lock["vendors"]:
        vid = v["vendor_id"]
        sbom_doc = json.loads((ORIG_SBOMS_DIR / f"{vid}.syft.json").read_text(encoding="utf-8"))
        items: list[dict[str, str]] = []
        seen_pkg: set[tuple[str, str, str]] = set()
        for art in sbom_doc.get("artifacts", []):
            purl = str(art.get("purl") or "").strip()
            name = str(art.get("name") or "").strip()
            ver = str(art.get("version") or "").strip()
            ptype = str(art.get("type") or "").strip()
            key = (name, ver, purl)
            if key in seen_pkg or not purl:
                continue
            seen_pkg.add(key)
            # Strip query qualifiers from PURL cleanly when needed; keep exact and clean forms
            clean_purl = purl.split("?", 1)[0]
            items.append({"name": name, "version": ver, "type": ptype, "purl": clean_purl})
            if clean_purl not in seen_purls:
                seen_purls.add(clean_purl)
                unique_purls.append(clean_purl)
        vendor_purls[vid] = items

    print(f"[DS09 OSV] Querying OSV.dev batch API for {len(unique_purls)} unique PURLs...", flush=True)
    purl_to_vuln_ids: dict[str, list[str]] = {}
    all_vuln_ids: set[str] = set()

    batch_size = 500
    for i in range(0, len(unique_purls), batch_size):
        chunk = unique_purls[i : i + batch_size]
        payload = {"queries": [{"package": {"purl": p}} for p in chunk]}
        resp = session.post(osv_cfg["batch_api"], json=payload, timeout=60)
        resp.raise_for_status()
        results = resp.json().get("results", [])
        for purl_str, res in zip(chunk, results):
            vids = [v["id"] for v in (res.get("vulns") or []) if "id" in v]
            if vids:
                purl_to_vuln_ids[purl_str] = vids
                all_vuln_ids.update(vids)
        time.sleep(0.15)

    # Load existing cached vuln details if present
    vuln_details: dict[str, Any] = {}
    if cache_path.is_file():
        try:
            old_cache = json.loads(cache_path.read_text(encoding="utf-8"))
            vuln_details = old_cache.get("vuln_details", {})
        except Exception:
            vuln_details = {}

    missing_ids = sorted(vid for vid in all_vuln_ids if vid not in vuln_details)
    if missing_ids:
        print(f"[DS09 OSV] Fetching details for {len(missing_ids)} unique OSV vuln records...", flush=True)
        with ThreadPoolExecutor(max_workers=12) as pool:
            fut_map = {pool.submit(_fetch_osv_vuln_detail, vid, session): vid for vid in missing_ids}
            for fut in as_completed(fut_map):
                vid = fut_map[fut]
                vuln_details[vid] = fut.result()

    out_doc = {
        "schema_version": "1.0.0",
        "dataset_id": "DS09_osv_purl",
        "queried_at_utc": datetime.now(timezone.utc).isoformat(),
        "unique_purls_queried": len(unique_purls),
        "purls_with_vulns": len(purl_to_vuln_ids),
        "unique_osv_vulns": len(all_vuln_ids),
        "vendor_purls": vendor_purls,
        "purl_to_vuln_ids": purl_to_vuln_ids,
        "vuln_details": vuln_details,
    }
    cache_path.write_text(json.dumps(out_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"[DS09 OSV] Cached {len(all_vuln_ids)} OSV vulns across {len(purl_to_vuln_ids)}/{len(unique_purls)} PURLs",
        flush=True,
    )
    return {
        "dataset_id": "DS09_osv_purl",
        "batch_api": osv_cfg["batch_api"],
        "unique_purls_queried": len(unique_purls),
        "purls_with_vulns": len(purl_to_vuln_ids),
        "unique_osv_vulns": len(all_vuln_ids),
        "file_path": cache_path.relative_to(PROJECT_ROOT).as_posix(),
        "size_bytes": cache_path.stat().st_size,
        "sha256": sha256_file(cache_path),
    }


def fetch_ds10_temporal_epss(cfg: dict[str, Any], session: requests.Session) -> list[dict[str, Any]]:
    EXTERNAL_DIR.mkdir(parents=True, exist_ok=True)
    snaps = cfg["external_datasets"]["DS10_temporal_snapshots"]["snapshots"]
    records: list[dict[str, Any]] = []

    for snap in snaps:
        path = PROJECT_ROOT / snap["local_path"]
        if snap["epss_url"] == "local_current_snapshot":
            if not path.is_file():
                raise FileNotFoundError(f"Expected existing EPSS snapshot at {snap['local_path']}")
        else:
            if not path.is_file() or path.stat().st_size < 1000:
                print(f"[DS10 EPSS] Downloading {snap['epss_url']}...", flush=True)
                resp = session.get(snap["epss_url"], timeout=120)
                resp.raise_for_status()
                path.write_bytes(resp.content)

        with gzip.open(path, "rt", encoding="utf-8") as gz:
            first_line = gz.readline().strip()
        records.append(
            {
                "snapshot_id": snap["id"],
                "cutoff_utc": snap["cutoff_utc"],
                "source_url": snap["epss_url"],
                "header_comment": first_line,
                "file_path": path.relative_to(PROJECT_ROOT).as_posix(),
                "size_bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }
        )
        print(f"[DS10 EPSS] Verified {snap['id']} -> {first_line}", flush=True)
    return records


def main() -> int:
    cfg = yaml.safe_load(CROSS_CFG_PATH.read_text(encoding="utf-8"))
    tools_lock = json.loads(TOOLS_LOCK_PATH.read_text(encoding="utf-8"))
    syft_ref = tools_lock["tools"]["syft"]["pinned_ref"]

    session = requests.Session()
    session.headers.update({"User-Agent": "DT143-HVRS-Research-Pipeline/1.0"})

    container_entries = fetch_ds01_to_ds06(cfg, syft_ref)
    ds07_entries = fetch_ds07_lockfiles(cfg, syft_ref, session)
    kev_entry = fetch_ds08_kev(cfg, session)
    osv_entry = fetch_ds09_osv(cfg, session)
    ds10_entries = fetch_ds10_temporal_epss(cfg, session)

    manifest = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS-CrossDataset",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "syft_pinned_ref": syft_ref,
        "container_datasets_sboms": container_entries,
        "ds07_source_lockfiles": ds07_entries,
        "ds08_cisa_kev": kev_entry,
        "ds09_osv_purl": osv_entry,
        "ds10_temporal_snapshots": ds10_entries,
    }
    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        f"Cross-dataset fetch complete: {len(container_entries)} container SBOMs, "
        f"{len(ds07_entries)} lockfile SBOMs, KEV, OSV, and {len(ds10_entries)} EPSS snapshots saved."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
