"""API tests for FastAPI Web Demo (src/demo_app.py) including 404/422 negative checks."""

from __future__ import annotations

import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from src.demo_app import app

client = TestClient(app)


def test_overview_endpoint() -> None:
    resp = client.get("/api/overview")
    assert resp.status_code == 200
    data = resp.json()
    assert data["total_vendors"] == 20
    assert data["kpis"]["dr_a_hvrs"] > 5.0
    assert data["kpis"]["max_explainability_err"] < 1e-6
    assert all(data["criteria_passed"].values())


def test_vendors_list_and_filtering() -> None:
    resp_all = client.get("/api/vendors")
    assert resp_all.status_code == 200
    assert resp_all.json()["count"] == 20

    resp_db = client.get("/api/vendors?group=databases&sort_by=B0_CVSS_Sum")
    assert resp_db.status_code == 200
    body = resp_db.json()
    assert body["count"] == 5
    assert all(v["group"] == "databases" for v in body["vendors"])

    resp_bad_grp = client.get("/api/vendors?group=nonexistent_group")
    assert resp_bad_grp.status_code == 422


def test_vendor_detail_and_404() -> None:
    resp_ok = client.get("/api/vendors/v07_mysql")
    assert resp_ok.status_code == 200
    detail = resp_ok.json()
    assert detail["vendor_id"] == "v07_mysql"
    assert len(detail["hvrs_explainability"]["top5_cves"]) == 5

    resp_go = client.get("/api/vendors/v18_golang_alpine")
    assert resp_go.status_code == 200
    assert resp_go.json()["low_cpe_coverage_flag"] is True

    resp_404 = client.get("/api/vendors/v99_missing_vendor")
    assert resp_404.status_code == 404


def test_evaluation_endpoint() -> None:
    resp = client.get("/api/evaluation")
    assert resp.status_code == 200
    data = resp.json()
    assert "M1_ranking_stability" in data
    assert "M2_false_penalization_and_true_risk" in data
    assert "M4_ablation_study" in data
    assert "M5_scalability_and_cost" in data


def test_what_if_simulator_and_validation() -> None:
    cfg_path = Path(__file__).resolve().parent.parent / "configs" / "scoring_config.json"
    sha_before = hashlib.sha256(cfg_path.read_bytes()).hexdigest()

    resp_ok = client.post(
        "/api/what-if",
        json={"w1_exploit": 0.6, "w2_patch_age": 0.3, "w3_density": 0.1},
    )
    assert resp_ok.status_code == 200
    body = resp_ok.json()
    assert body["read_only_simulation"] is True
    assert len(body["vendors"]) == 20
    assert abs(sum(body["normalized_weights"].values()) - 1.0) < 1e-5

    # Verify locked config file remained strictly untouched
    sha_after = hashlib.sha256(cfg_path.read_bytes()).hexdigest()
    assert sha_before == sha_after

    # Negative 422 checks: negative weight and all-zero weights
    resp_neg = client.post(
        "/api/what-if",
        json={"w1_exploit": -0.1, "w2_patch_age": 0.5, "w3_density": 0.5},
    )
    assert resp_neg.status_code == 422

    resp_zero = client.post(
        "/api/what-if",
        json={"w1_exploit": 0.0, "w2_patch_age": 0.0, "w3_density": 0.0},
    )
    assert resp_zero.status_code == 422
