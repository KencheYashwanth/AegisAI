"""Phase 3 tests for all 4 specialized detection agents and API endpoints.

Covers benign and suspicious cases for:
- Agent 1: Network Threat Detection Agent
- Agent 2: Phishing URL & Email Detection Agent (strictly passive)
- Agent 3: Malware Static Indicator Analysis Agent (never executes, quarantine verified)
- Agent 4: User Behaviour Analysis Agent
- FastAPI persistence, alerts creation, and evaluation helper correctness
"""

from __future__ import annotations

import numpy as np
import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.core.config import get_settings
from app.core.constants import Collections
from app.main import app
from app.ml.evaluation import evaluate_binary_classifier
from tests.test_phase2_auth import FakeDatabase


@pytest.fixture()
def authed_client():
    fake_db = FakeDatabase()

    async def _override_get_db():
        return fake_db

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={
                "full_name": "SOC Tester",
                "email": "tester@example.com",
                "password": "Password123!",
            },
        )
        assert reg.status_code == 201, reg.text
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": "tester@example.com", "password": "Password123!"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}
        yield client, headers, fake_db
    app.dependency_overrides.clear()


def test_network_agent_benign_and_suspicious(authed_client):
    client, headers, db = authed_client

    benign = client.post(
        "/api/v1/analyze/network",
        headers=headers,
        json={
            "src_ip": "10.0.1.15",
            "dst_ip": "142.250.190.46",
            "src_port": 51234,
            "dst_port": 443,
            "protocol": "TCP",
            "duration_seconds": 3.5,
            "packets_sent": 20,
            "packets_received": 35,
            "bytes_sent": 4500,
            "bytes_received": 42000,
            "tcp_flags": "SYN,ACK",
        },
    )
    assert benign.status_code == 201
    b = benign.json()
    assert b["is_suspicious"] is False
    assert b["verdict"] == "benign"
    assert b["detection_mode"] == "rule_based_baseline"

    suspicious = client.post(
        "/api/v1/analyze/network",
        headers=headers,
        json={
            "src_ip": "10.0.1.22",
            "dst_ip": "203.0.113.99",
            "src_port": 54321,
            "dst_port": 4444,
            "protocol": "TCP",
            "duration_seconds": 2.0,
            "packets_sent": 1500,
            "packets_received": 50,
            "bytes_sent": 8_000_000,
            "bytes_received": 120_000,
            "connection_count_window": 80,
            "distinct_dst_ports": 20,
            "tcp_flags": "SYN",
            "account_id": "jdoe",
            "hostname": "WKSTN-22",
        },
    )
    assert suspicious.status_code == 201
    s = suspicious.json()
    assert s["is_suspicious"] is True
    assert s["verdict"] == "high_risk_indicator"
    assert s["evidence_strength"] == "strong"
    codes = {i["code"] for i in s["indicators"]}
    assert "NET_SUSPICIOUS_C2_PORT" in codes
    assert "NET_PORT_SCAN_PATTERN" in codes
    assert "NET_EXFILTRATION_VOLUME_ANOMALY" in codes
    assert len(db[Collections.NETWORK_RESULTS].docs) == 2
    assert len(db[Collections.ALERTS].docs) == 1


def test_phishing_url_and_email_agents(authed_client):
    client, headers, db = authed_client

    clean_url = client.post(
        "/api/v1/analyze/url",
        headers=headers,
        json={"url": "https://www.python.org/downloads/"},
    )
    assert clean_url.status_code == 201
    assert clean_url.json()["is_suspicious"] is False

    phish_url = client.post(
        "/api/v1/analyze/url",
        headers=headers,
        json={"url": "http://192.0.2.55@verify-account-login.secure-update.xyz/wallet/confirm"},
    )
    assert phish_url.status_code == 201
    p = phish_url.json()
    assert p["is_suspicious"] is True
    codes = {i["code"] for i in p["indicators"]}
    assert "PHISH_AT_SYMBOL_TRICK" in codes
    assert "PHISH_SUSPICIOUS_TLD" in codes
    assert "PHISH_INSECURE_HTTP_LOGIN" in codes

    phish_email = client.post(
        "/api/v1/analyze/email",
        headers=headers,
        json={
            "sender": "it-support@corp-example.com",
            "reply_to": "collector@evil-domain.xyz",
            "recipient": "jdoe@corp-example.com",
            "subject": "URGENT: Account Suspended - Reset Your Password",
            "body": (
                "Your account has been locked! Verify your password immediately within 2 hours: "
                "http://login-verify.support-check.xyz/auth"
            ),
            "attachments": ["invoice_details.docm"],
            "headers": {"Authentication-Results": "spf=fail; dkim=fail"},
        },
    )
    assert phish_email.status_code == 201
    em = phish_email.json()
    assert em["is_suspicious"] is True
    assert em["evidence_strength"] == "strong"
    em_codes = {i["code"] for i in em["indicators"]}
    assert "EMAIL_REPLY_TO_MISMATCH" in em_codes
    assert "EMAIL_RISKY_ATTACHMENT" in em_codes
    assert "EMAIL_AUTH_HEADER_FAIL" in em_codes
    assert len(db[Collections.PHISHING_RESULTS].docs) == 3


def test_malware_static_agent_and_quarantine(authed_client):
    client, headers, db = authed_client

    # Benign text file
    benign_resp = client.post(
        "/api/v1/analyze/malware",
        headers=headers,
        files={"file": ("notes.txt", b"Quarterly meeting agenda for team review.", "text/plain")},
    )
    assert benign_resp.status_code == 201
    assert benign_resp.json()["is_suspicious"] is False
    benign_quar = benign_resp.json()["extracted_features"]["quarantine_ref"]

    # Safe synthetic indicator sample (MZ header + deceptive double extension + marker string)
    synthetic_bytes = b"MZ" + b"A" * 128 + b" VirtualAllocEx CreateRemoteThread WScript.Shell"
    sus_resp = client.post(
        "/api/v1/analyze/malware",
        headers=headers,
        files={"file": ("invoice.pdf.exe", synthetic_bytes, "application/octet-stream")},
        data={"account_id": "jdoe"},
    )
    assert sus_resp.status_code == 201
    sus = sus_resp.json()
    assert sus["is_suspicious"] is True
    codes = {i["code"] for i in sus["indicators"]}
    assert "MAL_DOUBLE_EXTENSION" in codes
    assert "MAL_SUSPICIOUS_STATIC_STRINGS" in codes
    assert any("do NOT represent confirmed malware" in lim for lim in sus["limitations"])

    sus_quar = sus["extracted_features"]["quarantine_ref"]
    q_dir = get_settings().quarantine_path
    assert (q_dir / sus_quar).exists()
    assert sus_quar.endswith(".quar")

    # Clean up test quarantine files
    for ref in (benign_quar, sus_quar):
        path = q_dir / ref
        if path.exists():
            path.unlink()

    # Unsupported extension rejected
    bad_ext = client.post(
        "/api/v1/analyze/malware",
        headers=headers,
        files={"file": ("payload.unknownext", b"abc", "application/octet-stream")},
    )
    assert bad_ext.status_code == 400
    assert len(db[Collections.MALWARE_RESULTS].docs) == 2


def test_user_behavior_agent_and_alerts(authed_client):
    client, headers, db = authed_client

    resp = client.post(
        "/api/v1/analyze/user-behavior",
        headers=headers,
        json={
            "account_id": "jdoe",
            "baseline": {
                "typical_locations": ["Hyderabad, IN"],
                "known_ips": ["10.0.1.15"],
                "known_devices": ["LAPTOP-01"],
                "typical_hours_utc": [4, 5, 6, 7, 8, 9, 10, 11, 12],
                "avg_events_per_hour": 5,
                "avg_bytes_transferred": 500000,
            },
            "events": [
                {
                    "account_id": "jdoe",
                    "event_type": "login",
                    "timestamp": "2026-12-20T01:15:00Z",
                    "source_ip": "198.51.100.77",
                    "location": "Unknown-External",
                    "device_id": "NEW-DEV-9",
                    "success": False,
                    "failed_attempts_last_hour": 8,
                },
                {
                    "account_id": "jdoe",
                    "event_type": "admin_privilege_change",
                    "timestamp": "2026-12-20T01:18:00Z",
                    "source_ip": "198.51.100.77",
                    "location": "Unknown-External",
                    "device_id": "NEW-DEV-9",
                    "success": True,
                    "privilege_level": "admin",
                    "resource_accessed": "finance/payroll_db_dump",
                    "bytes_transferred": 15_000_000,
                },
            ],
        },
    )
    assert resp.status_code == 201
    body = resp.json()
    assert body["is_suspicious"] is True
    assert body["evidence_strength"] == "strong"
    codes = {i["code"] for i in body["indicators"]}
    assert "UBA_FAILED_LOGIN_BURST" in codes
    assert "UBA_UNUSUAL_LOCATION" in codes
    assert "UBA_PRIVILEGE_ESCALATION_SIGNAL" in codes
    assert "UBA_SENSITIVE_RESOURCE_ACCESS" in codes
    assert "UBA_DATA_VOLUME_SPIKE" in codes

    alerts = client.get("/api/v1/alerts", headers=headers)
    assert alerts.status_code == 200
    assert alerts.json()["total"] == 1


def test_ml_evaluation_metrics_helper():
    y_true = np.array([0, 0, 0, 1, 1, 1])
    y_pred = np.array([0, 0, 1, 1, 1, 0])
    y_prob = np.array([0.1, 0.2, 0.6, 0.9, 0.85, 0.4])
    metrics = evaluate_binary_classifier(y_true, y_pred, y_prob)
    assert metrics["confusion_matrix"] == {"tn": 2, "fp": 1, "fn": 1, "tp": 2}
    assert metrics["false_positive_rate"] == round(1 / 3, 4)
    assert metrics["roc_auc"] is not None
