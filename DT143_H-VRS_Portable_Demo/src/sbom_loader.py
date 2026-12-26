"""Defensive SBOM loader and deduplicator for syft-json files and Parquet store."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_PARQUET_PATH = PROJECT_ROOT / "data" / "processed" / "sbom_packages.parquet"
DEFAULT_SBOMS_DIR = PROJECT_ROOT / "data" / "sboms"


@dataclass(frozen=True)
class PackageRecord:
    """Normalized, deduplicated SBOM package record."""

    vendor_id: str
    vendor_group: str
    package_name: str
    package_version: str
    package_type: str
    purl: str
    cpes: tuple[str, ...]


@dataclass
class VendorSBOM:
    """Validated SBOM inventory and coverage metadata for a single vendor."""

    vendor_id: str
    vendor_group: str
    raw_packages: int
    dedup_packages: int
    duplicates_removed: int
    packages_with_cpe: int
    packages_without_cpe: int
    cpe_coverage_pct: float
    packages: list[PackageRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _extract_cpes(raw_cpes: Any) -> tuple[str, ...]:
    if raw_cpes is None:
        return ()
    if not isinstance(raw_cpes, list):
        raise ValueError("Invalid SBOM artifact 'cpes' field: expected list.")
    out: list[str] = []
    for entry in raw_cpes:
        if isinstance(entry, dict):
            val = entry.get("cpe")
        elif isinstance(entry, str):
            val = entry
        else:
            raise ValueError(f"Unsupported CPE entry type in SBOM: {type(entry).__name__}")
        if val and isinstance(val, str) and val not in out:
            out.append(val)
    return tuple(sorted(out))


def load_syft_json(
    sbom_path: Path,
    vendor_id: str,
    vendor_group: str,
) -> VendorSBOM:
    """Load, validate, and deduplicate a single syft-json SBOM file.

    Raises ValueError on malformed JSON, missing required fields, or empty artifact sets.
    """
    if not sbom_path.is_file():
        raise FileNotFoundError(f"SBOM file not found: {sbom_path}")
    try:
        doc = json.loads(sbom_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed JSON in SBOM '{sbom_path.name}': {exc}") from exc

    if not isinstance(doc, dict) or "artifacts" not in doc or not isinstance(doc["artifacts"], list):
        raise ValueError(f"Invalid syft-json schema in '{sbom_path.name}': missing 'artifacts' list.")

    artifacts = doc["artifacts"]
    if len(artifacts) == 0:
        raise ValueError(f"Empty SBOM rejected for vendor '{vendor_id}': 0 artifacts.")

    seen: set[tuple[str, str, str, str, tuple[str, ...]]] = set()
    packages: list[PackageRecord] = []

    for idx, art in enumerate(artifacts):
        if not isinstance(art, dict):
            raise ValueError(f"Malformed artifact at index {idx} in '{sbom_path.name}'.")
        name = art.get("name")
        version = art.get("version")
        ptype = art.get("type")
        if not isinstance(name, str) or not name.strip():
            raise ValueError(f"Artifact {idx} missing valid 'name' in '{sbom_path.name}'.")
        if not isinstance(ptype, str) or not ptype.strip():
            raise ValueError(f"Artifact {idx} missing valid 'type' in '{sbom_path.name}'.")
        if version is None or not isinstance(version, str):
            raise ValueError(f"Artifact {idx} missing valid 'version' string in '{sbom_path.name}'.")

        cpes = _extract_cpes(art.get("cpes"))
        purl = str(art.get("purl") or "").strip()
        key = (name.strip(), version.strip(), ptype.strip(), purl, cpes)
        if key in seen:
            continue
        seen.add(key)
        packages.append(
            PackageRecord(
                vendor_id=vendor_id,
                vendor_group=vendor_group,
                package_name=key[0],
                package_version=key[1],
                package_type=key[2],
                purl=purl,
                cpes=cpes,
            )
        )

    if len(packages) == 0:
        raise ValueError(f"Empty SBOM after deduplication for vendor '{vendor_id}'.")

    with_cpe = sum(1 for p in packages if len(p.cpes) > 0)
    without_cpe = len(packages) - with_cpe
    cov_pct = round(100.0 * with_cpe / len(packages), 2)
    warnings: list[str] = []
    if without_cpe > 0:
        warnings.append(
            f"{vendor_id}: {without_cpe}/{len(packages)} packages lack CPE metadata (cpe_coverage={cov_pct}%)."
        )

    return VendorSBOM(
        vendor_id=vendor_id,
        vendor_group=vendor_group,
        raw_packages=len(artifacts),
        dedup_packages=len(packages),
        duplicates_removed=len(artifacts) - len(packages),
        packages_with_cpe=with_cpe,
        packages_without_cpe=without_cpe,
        cpe_coverage_pct=cov_pct,
        packages=packages,
        warnings=warnings,
    )


def load_vendor_sboms_from_parquet(
    vendors_lock: dict[str, Any],
    parquet_path: Path | None = None,
) -> dict[str, VendorSBOM]:
    """Load pre-deduplicated SBOM packages from sbom_packages.parquet for locked vendors."""
    pq_p = parquet_path or DEFAULT_PARQUET_PATH
    if not pq_p.is_file():
        raise FileNotFoundError(f"SBOM Parquet store not found: {pq_p}")

    df = pd.read_parquet(pq_p)
    required_cols = {
        "vendor_id",
        "vendor_group",
        "package_name",
        "package_version",
        "package_type",
        "purl",
        "cpes_json",
    }
    missing_cols = required_cols - set(df.columns)
    if missing_cols:
        raise ValueError(f"Parquet missing required columns: {sorted(missing_cols)}")

    result: dict[str, VendorSBOM] = {}
    for v in vendors_lock["vendors"]:
        vid = v["vendor_id"]
        vgroup = v["group"]
        sub = df[df["vendor_id"] == vid]
        if sub.empty:
            raise ValueError(f"No SBOM packages found in Parquet for vendor '{vid}'.")

        seen: set[tuple[str, str, str, str, tuple[str, ...]]] = set()
        packages: list[PackageRecord] = []
        raw_cnt = len(sub)
        for row in sub.itertuples(index=False):
            cpes_raw = json.loads(row.cpes_json) if row.cpes_json else []
            cpes = tuple(sorted(str(c) for c in cpes_raw if c))
            key = (
                str(row.package_name).strip(),
                str(row.package_version).strip(),
                str(row.package_type).strip(),
                str(row.purl or "").strip(),
                cpes,
            )
            if key in seen:
                continue
            seen.add(key)
            packages.append(
                PackageRecord(
                    vendor_id=vid,
                    vendor_group=vgroup,
                    package_name=key[0],
                    package_version=key[1],
                    package_type=key[2],
                    purl=key[3],
                    cpes=cpes,
                )
            )

        with_cpe = sum(1 for p in packages if len(p.cpes) > 0)
        without_cpe = len(packages) - with_cpe
        cov_pct = round(100.0 * with_cpe / len(packages), 2)
        warnings = []
        if without_cpe > 0:
            warnings.append(
                f"{vid}: {without_cpe}/{len(packages)} packages lack CPE metadata (cpe_coverage={cov_pct}%)."
            )
        result[vid] = VendorSBOM(
            vendor_id=vid,
            vendor_group=vgroup,
            raw_packages=raw_cnt,
            dedup_packages=len(packages),
            duplicates_removed=raw_cnt - len(packages),
            packages_with_cpe=with_cpe,
            packages_without_cpe=without_cpe,
            cpe_coverage_pct=cov_pct,
            packages=packages,
            warnings=warnings,
        )
    return result
