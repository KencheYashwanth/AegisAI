"""Tests for real-world production ops routes: Model Registry, Threat-Intel, Alert Triage & CSV Batch."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.core.constants import Collections
from app.main import app
from tests.test_phase2_auth import FakeDatabase


@pytest.fixture()
def ops_client():
    fake_db = FakeDatabase()

    async def _override_get_db():
        return fake_db

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        client.post(
            "/api/v1/auth/register",
            json={"full_name": "SOC Operator", "email": "ops@example.com", "password": "OpsPassword!1"},
        )
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": "ops@example.com", "password": "OpsPassword!1"},
        ).json()["access_token"]
        yield client, {"Authorization": f"Bearer {tok}"}, fake_db
    app.dependency_overrides.clear()


def test_models_status_and_threat_intel_not_configured(ops_client):
    client, headers, _db = ops_client
    m = client.get("/api/v1/models/status", headers=headers)
    assert m.status_code == 200
    assert len(m.json()["models"]) == 5

    ti = client.get("/api/v1/threat-intel/status", headers=headers)
    assert ti.status_code == 200
    assert "api_key" not in str(ti.json()).lower()

    enrich = client.post(
        "/api/v1/threat-intel/enrich",
        headers=headers,
        json={"ips": ["10.0.0.1"], "sha256_hashes": ["a" * 64], "urls": ["https://example.com"]},
    )
    assert enrich.status_code == 200
    body = enrich.json()
    assert body["ips"][0]["status"] in ("not_configured", "skipped_non_public_ip")
    assert body["hashes"][0]["status"] == "not_configured"


def test_network_and_uba_csv_batch_ingestion_and_alert_triage(ops_client):
    client, headers, db = ops_client

    net_csv = (
        "src_ip,dst_ip,src_port,dst_port,protocol,bytes_sent,bytes_received,distinct_dst_ports\n"
        "10.0.1.10,142.250.190.46,51200,443,TCP,1200,9000,1\n"
        "10.0.1.22,203.0.113.99,54000,4444,TCP,8000000,50000,20\n"
    ).encode("utf-8")

    n_res = client.post(
        "/api/v1/analyze/network/batch-csv",
        headers=headers,
        files={"file": ("flows.csv", net_csv, "text/csv")},
    )
    assert n_res.status_code == 201, n_res.text
    nb = n_res.json()
    assert nb["processed_rows"] == 2
    assert nb["suspicious_rows"] == 1
    assert nb["benign_rows"] == 1

    # Triage the created alert
    assert len(db[Collections.ALERTS].docs) == 1
    alert_id = db[Collections.ALERTS].docs[0]["alert_id"]
    tr = client.patch(
        f"/api/v1/alerts/{alert_id}/status",
        headers=headers,
        json={"status": "triaged"},
    )
    assert tr.status_code == 200
    assert tr.json()["status"] == "triaged"

    # UBA CSV batch
    uba_csv = (
        "account_id,timestamp,source_ip,location,success,failed_attempts_last_hour,bytes_transferred\n"
        "alice,2026-12-20T09:00:00Z,10.0.1.5,Office,true,0,5000\n"
        "mallory,2026-12-20T02:00:00Z,198.51.100.77,Unknown,false,8,20000000\n"
    ).encode("utf-8")

    u_res = client.post(
        "/api/v1/analyze/user-behavior/batch-csv",
        headers=headers,
        files={"file": ("auth.csv", uba_csv, "text/csv")},
    )
    assert u_res.status_code == 201, u_res.text
    ub = u_res.json()
    assert ub["accounts_analyzed"] == 2
    assert ub["suspicious_accounts"] == 1
