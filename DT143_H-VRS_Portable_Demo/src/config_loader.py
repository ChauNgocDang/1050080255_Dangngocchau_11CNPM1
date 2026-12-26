"""Configuration loader and JSON-schema validator for DT143 (H-VRS)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_SCORING_CONFIG = PROJECT_ROOT / "configs" / "scoring_config.json"
DEFAULT_VENDORS_LOCK = PROJECT_ROOT / "configs" / "vendors_lock.json"
DEFAULT_SCHEMAS_DIR = PROJECT_ROOT / "configs" / "schemas"


def sha256_file(path: Path) -> str:
    """Compute hex SHA-256 digest of a file."""
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
    return h.hexdigest()


def _validate_weight_sum(weights: dict[str, Any], label: str) -> None:
    total = float(weights["w1_exploit"]) + float(weights["w2_patch_age"]) + float(weights["w3_density"])
    if abs(total - 1.0) > 1e-9:
        raise ValueError(f"Weights for '{label}' must sum to 1.0 (+/-1e-9), got {total:.12f}")


def load_scoring_config(
    config_path: Path | None = None,
    schemas_dir: Path | None = None,
) -> tuple[dict[str, Any], str]:
    """Load, schema-validate, and weight-check scoring_config.json.

    Returns:
        Tuple of (parsed config dict, hex sha256 of the config file).
    """
    cfg_p = config_path or DEFAULT_SCORING_CONFIG
    sch_p = (schemas_dir or DEFAULT_SCHEMAS_DIR) / "scoring_config_schema.json"
    if not cfg_p.is_file():
        raise FileNotFoundError(f"Scoring config not found: {cfg_p}")
    if not sch_p.is_file():
        raise FileNotFoundError(f"Scoring config schema not found: {sch_p}")

    cfg = json.loads(cfg_p.read_text(encoding="utf-8"))
    schema = json.loads(sch_p.read_text(encoding="utf-8"))
    jsonschema.validate(instance=cfg, schema=schema)

    _validate_weight_sum(cfg["weights"], "H_VRS_Full")
    for var_name, var_cfg in cfg.get("ablation_variants", {}).items():
        _validate_weight_sum(var_cfg, var_name)

    return cfg, sha256_file(cfg_p)


def load_vendors_lock(
    vendors_path: Path | None = None,
    schemas_dir: Path | None = None,
) -> dict[str, Any]:
    """Load and schema-validate configs/vendors_lock.json."""
    v_p = vendors_path or DEFAULT_VENDORS_LOCK
    sch_p = (schemas_dir or DEFAULT_SCHEMAS_DIR) / "vendors_lock_schema.json"
    if not v_p.is_file():
        raise FileNotFoundError(f"Vendors lock not found: {v_p}")
    if not sch_p.is_file():
        raise FileNotFoundError(f"Vendors lock schema not found: {sch_p}")

    data = json.loads(v_p.read_text(encoding="utf-8"))
    schema = json.loads(sch_p.read_text(encoding="utf-8"))
    jsonschema.validate(instance=data, schema=schema)
    return data
