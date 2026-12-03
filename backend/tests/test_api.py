import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(BACKEND_DIR))

from main import app


@pytest.fixture
def client():
    from database import session_scope
    from models import ExperimentRow
    with session_scope() as db:
        db.query(ExperimentRow).delete()
    with TestClient(app) as test_client:
        yield test_client


def test_status(client):
    response = client.get("/api/status")
    assert response.status_code == 200
    body = response.json()
    assert set(("monitoring", "interface", "capture_started_at", "uptime_seconds",
                "backend_version", "isolated_test_network", "websocket_available")) <= set(body)


@pytest.mark.parametrize("path", [
    "/api/metrics",
    "/api/traffic",
    "/api/alerts",
    "/api/devices",
    "/api/detections",
    "/api/mitigations",
    "/api/experiments",
])
def test_empty_contract_endpoints(client, path):
    response = client.get(path)
    assert response.status_code == 200


def test_traffic_limit(client):
    response = client.get("/api/traffic?limit=1")
    assert response.status_code == 200
    assert isinstance(response.json(), list)


def test_detection_config_update(client):
    response = client.put("/api/detections/mac_flooding/config", json={
        "window_seconds": 15,
        "threshold_unique_macs": 25,
        "per_port_limit": 12,
    })
    assert response.status_code == 200

    unknown = client.put("/api/detections/unknown/config", json={"x": 1})
    assert unknown.status_code == 404


def test_mitigation_is_not_executed_by_default(client):
    response = client.post("/api/mitigations", json={
        "target_mac": "08:00:27:ab:cd:66",
        "target_ip": "192.0.2.10",
        "attack_type": "arp_spoofing",
        "action": "block_mac",
        "evidence": "Synthetic conflict",
    })
    assert response.status_code == 200
    body = response.json()
    assert body["executed_by_backend"] is False
    assert body["status"] == "not_executed"


def test_experiment_contract(client):
    start = client.post("/api/experiments/start", json={
        "name": "Synthetic baseline",
        "category": "arp_spoofing",
        "phase": "baseline",
        "duration_seconds": 10,
        "isolated_network_confirmed": True,
    })
    assert start.status_code == 200
    experiment = start.json()
    assert experiment["status"] == "running"

    stop = client.post("/api/experiments/stop", json={"id": experiment["id"]})
    assert stop.status_code == 200
    assert stop.json()["status"] == "stopped"
