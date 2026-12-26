"""Download and cryptographically verify NIST NVD JSON 2.0 feeds (2015-2026) and FIRST EPSS."""

from __future__ import annotations

import gzip
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
NVD_DIR = PROJECT_ROOT / "data" / "raw" / "nvd"
EPSS_DIR = PROJECT_ROOT / "data" / "raw" / "epss"
FETCH_META_PATH = PROJECT_ROOT / "data" / "raw" / "fetch_metadata.json"

NVD_LANDING_URL = "https://nvd.nist.gov/vuln/data-feeds"
NVD_BASE_URL = "https://nvd.nist.gov/feeds/json/cve/2.0"
EPSS_LANDING_URL = "https://www.first.org/epss/data"
YEARS = list(range(2015, 2027))

NVD_LICENSE = (
    "NIST NVD Data Feeds — U.S. Government Work / Public Domain (17 U.S.C. 105); "
    "see https://nvd.nist.gov/general/legal-notices"
)
EPSS_LICENSE = (
    "FIRST EPSS Data — Publicly accessible research/operational use under FIRST EPSS terms; "
    "see https://www.first.org/epss/"
)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _verify_gzip_against_meta(gz_path: Path, expected_size: int, expected_sha256: str) -> tuple[bool, int, str]:
    h = hashlib.sha256()
    total_bytes = 0
    with gzip.open(gz_path, "rb") as gz:
        while chunk := gz.read(1024 * 1024):
            h.update(chunk)
            total_bytes += len(chunk)
    actual_sha = h.hexdigest().upper()
    return (total_bytes == expected_size and actual_sha == expected_sha256.upper()), total_bytes, actual_sha


def _request_with_retry(session: requests.Session, url: str, stream: bool = False, retries: int = 4) -> requests.Response:
    last_exc: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            resp = session.get(url, stream=stream, timeout=120)
            resp.raise_for_status()
            return resp
        except Exception as exc:
            last_exc = exc
            if attempt < retries:
                wait_s = min(2 ** attempt, 16)
                print(f"[retry {attempt}/{retries}] {url} failed ({exc}); sleeping {wait_s}s...")
                time.sleep(wait_s)
    raise RuntimeError(f"Failed to download {url} after {retries} attempts: {last_exc}")


def _parse_nvd_meta(meta_text: str) -> dict[str, Any]:
    kv: dict[str, str] = {}
    for line in meta_text.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kv[k.strip()] = v.strip()
    required = ("lastModifiedDate", "size", "gzSize", "sha256")
    for k in required:
        if k not in kv:
            raise ValueError(f"Malformed NVD .meta file; missing key '{k}'")
    return {
        "last_modified_date": kv["lastModifiedDate"],
        "uncompressed_size": int(kv["size"]),
        "gz_size": int(kv["gzSize"]),
        "uncompressed_sha256": kv["sha256"].upper(),
    }


def fetch_nvd_feeds(session: requests.Session) -> list[dict[str, Any]]:
    NVD_DIR.mkdir(parents=True, exist_ok=True)
    # Probe official NVD landing page to confirm reachability (SPA page loads feed list dynamically)
    landing_resp = _request_with_retry(session, NVD_LANDING_URL)
    if "NVD" not in landing_resp.text and "app-root" not in landing_resp.text:
        raise RuntimeError(f"Unexpected response from {NVD_LANDING_URL}")

    records: list[dict[str, Any]] = []
    for year in YEARS:
        meta_url = f"{NVD_BASE_URL}/nvdcve-2.0-{year}.meta"
        gz_url = f"{NVD_BASE_URL}/nvdcve-2.0-{year}.json.gz"
        meta_path = NVD_DIR / f"nvdcve-2.0-{year}.meta"
        gz_path = NVD_DIR / f"nvdcve-2.0-{year}.json.gz"

        meta_resp = _request_with_retry(session, meta_url)
        meta_path.write_text(meta_resp.text, encoding="utf-8")
        meta = _parse_nvd_meta(meta_resp.text)

        need_download = True
        if gz_path.is_file() and gz_path.stat().st_size == meta["gz_size"]:
            ok, _, _ = _verify_gzip_against_meta(
                gz_path, meta["uncompressed_size"], meta["uncompressed_sha256"]
            )
            if ok:
                need_download = False
                print(f"[NVD {year}] Verified cached file matches .meta SHA-256")

        if need_download:
            print(f"[NVD {year}] Downloading {gz_url} ({meta['gz_size'] / (1024*1024):.2f} MB)...")
            resp = _request_with_retry(session, gz_url, stream=True)
            tmp_path = gz_path.with_suffix(".gz.part")
            with tmp_path.open("wb") as f:
                for chunk in resp.iter_content(chunk_size=1024 * 256):
                    if chunk:
                        f.write(chunk)
            if tmp_path.stat().st_size != meta["gz_size"]:
                tmp_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"NVD {year} compressed size mismatch: expected {meta['gz_size']}, got {tmp_path.stat().st_size}"
                )
            ok, actual_size, actual_sha = _verify_gzip_against_meta(
                tmp_path, meta["uncompressed_size"], meta["uncompressed_sha256"]
            )
            if not ok:
                tmp_path.unlink(missing_ok=True)
                raise RuntimeError(
                    f"NVD {year} SHA-256/size verification FAILED! "
                    f"expected=({meta['uncompressed_size']}, {meta['uncompressed_sha256']}), "
                    f"actual=({actual_size}, {actual_sha})"
                )
            tmp_path.replace(gz_path)
            print(f"[NVD {year}] Downloaded & SHA-256 verified OK")

        records.append(
            {
                "year": year,
                "source_id": f"nvd_cve_2_0_{year}",
                "source_url": gz_url,
                "meta_url": meta_url,
                "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
                "version_or_model": f"NVD JSON 2.0 ({meta['last_modified_date']})",
                "license_and_terms": NVD_LICENSE,
                "file_path": gz_path.relative_to(PROJECT_ROOT).as_posix(),
                "meta_file_path": meta_path.relative_to(PROJECT_ROOT).as_posix(),
                "size_bytes": gz_path.stat().st_size,
                "sha256": _sha256_file(gz_path),
                "uncompressed_size_bytes": meta["uncompressed_size"],
                "uncompressed_sha256": meta["uncompressed_sha256"].lower(),
                "last_modified_date": meta["last_modified_date"],
            }
        )
        time.sleep(0.3)
    return records


def fetch_epss_feed(session: requests.Session) -> dict[str, Any]:
    EPSS_DIR.mkdir(parents=True, exist_ok=True)
    landing_resp = _request_with_retry(session, EPSS_LANDING_URL)
    matches = re.findall(r'https?://[^"\'\s<>]*epss_scores-current\.csv\.gz', landing_resp.text)
    if not matches:
        raise RuntimeError(f"Could not locate epss_scores-current.csv.gz link on {EPSS_LANDING_URL}")
    epss_url = matches[0]
    epss_path = EPSS_DIR / "epss_scores-current.csv.gz"

    print(f"[EPSS] Downloading {epss_url}...")
    resp = _request_with_retry(session, epss_url, stream=True)
    tmp_path = epss_path.with_suffix(".gz.part")
    with tmp_path.open("wb") as f:
        for chunk in resp.iter_content(chunk_size=1024 * 256):
            if chunk:
                f.write(chunk)
    tmp_path.replace(epss_path)

    with gzip.open(epss_path, "rt", encoding="utf-8") as gz:
        first_line = gz.readline().strip()
        header_line = gz.readline().strip()

    if not first_line.startswith("#") or "model_version" not in first_line or "score_date" not in first_line:
        raise RuntimeError(f"Unexpected EPSS comment header: {first_line!r}")

    m_ver = re.search(r"model_version:([^,\s]+)", first_line)
    m_date = re.search(r"score_date:([^,\s]+)", first_line)
    if not m_ver or not m_date:
        raise RuntimeError(f"Failed to parse model_version/score_date from {first_line!r}")

    model_version = m_ver.group(1)
    score_date = m_date.group(1)
    print(f"[EPSS] Verified model_version={model_version}, score_date={score_date}, header={header_line}")

    return {
        "source_id": "first_epss_current",
        "source_url": epss_url,
        "landing_url": EPSS_LANDING_URL,
        "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
        "version_or_model": f"{model_version} (score_date={score_date})",
        "model_version": model_version,
        "score_date": score_date,
        "license_and_terms": EPSS_LICENSE,
        "file_path": epss_path.relative_to(PROJECT_ROOT).as_posix(),
        "size_bytes": epss_path.stat().st_size,
        "sha256": _sha256_file(epss_path),
    }


def main() -> int:
    session = requests.Session()
    session.headers.update({"User-Agent": "DT143-HVRS-Research-Pipeline/1.0"})

    nvd_records = fetch_nvd_feeds(session)
    epss_record = fetch_epss_feed(session)
    t_assessment_utc = datetime.now(timezone.utc).isoformat()

    payload = {
        "schema_version": "1.0.0",
        "project": "DT143-HVRS",
        "t_assessment_utc": t_assessment_utc,
        "nvd_feeds": nvd_records,
        "epss_feed": epss_record,
    }
    FETCH_META_PATH.parent.mkdir(parents=True, exist_ok=True)
    FETCH_META_PATH.write_text(
        json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"Saved fetch metadata with T_assessment={t_assessment_utc} to {FETCH_META_PATH.relative_to(PROJECT_ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
