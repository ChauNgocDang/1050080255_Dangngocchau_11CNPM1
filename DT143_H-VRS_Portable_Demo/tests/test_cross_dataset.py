"""Phase 7 Cross-Dataset Generalization API, chart security, and config lock tests."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from src.demo_app import app

PROJECT_ROOT = Path(__file__).resolve().parent.parent
EXPECTED_SCORING_SHA256 = (
    "57b818a9d88418796057571abbd418bb5e69b8cdefca0768fbdf227dc8a383f7"
)
PHASE7_CHARTS = [
    "P7_C01_cross_dataset_dr_and_stability.png",
    "P7_C02_size_bias_and_score_distribution.png",
    "P7_C03_pillar_attribution_and_legacy_shift.png",
    "P7_C04_ground_truth_kev_and_osv_validation.png",
    "P7_C05_temporal_drift_and_scalability.png",
]

client = TestClient(app)


def test_scoring_config_lock_unchanged() -> None:
    cfg_path = PROJECT_ROOT / "configs" / "scoring_config.json"
    assert hashlib.sha256(cfg_path.read_bytes()).hexdigest() == EXPECTED_SCORING_SHA256


def test_cross_dataset_api_endpoint() -> None:
    resp = client.get("/api/cross-dataset")
    assert resp.status_code == 200
    data = resp.json()
    assert data["available"] is True
    assert len(data["datasets"]) == 8
    assert data["scoring_config_sha256"] == EXPECTED_SCORING_SHA256
    assert data["combined_57_sample_benchmark"]["sample_count"] == 57
    assert "ds08_cisa_kev" in data
    assert "ds09_osv_purl" in data
    assert "ds10_temporal_snapshots" in data
    assert len(data["charts"]) == 5


def test_phase7_charts_exist_and_serve_safely() -> None:
    charts_dir = PROJECT_ROOT / "evidence" / "charts"
    for fname in PHASE7_CHARTS:
        p = charts_dir / fname
        assert p.is_file(), f"Missing Phase 7 chart: {fname}"
        assert p.stat().st_size > 20_000, f"Chart unexpectedly small: {fname}"

        resp = client.get(f"/api/charts/{fname}")
        assert resp.status_code == 200
        assert resp.headers["content-type"] == "image/png"
        assert resp.content[:8] == b"\x89PNG\r\n\x1a\n"


def test_charts_endpoint_blocks_path_traversal_and_unknown_files() -> None:
    bad_requests = [
        "/api/charts/..%2F..%2Fconfigs%2Fscoring_config.json",
        "/api/charts/..%5C..%5Cconfigs%5Cscoring_config.json",
        "/api/charts/nonexistent_chart.png",
        "/api/charts/scoring_config.json",
    ]
    for url in bad_requests:
        resp = client.get(url)
        assert resp.status_code in (400, 404), f"Unexpected status {resp.status_code} for {url}"
