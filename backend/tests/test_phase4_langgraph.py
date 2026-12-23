"""Phase 4 tests: LangGraph routing, cross-domain correlation, severity, fault isolation & approvals."""

from __future__ import annotations

import base64

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.core.config import get_settings
from app.core.constants import Collections, UserRole
from app.main import app
from app.orchestration.workflow import AegisOrchestrator
from app.schemas.orchestration import CombinedInvestigationInput
from tests.test_phase2_auth import FakeDatabase


@pytest.fixture()
def admin_and_user_clients():
    fake_db = FakeDatabase()

    async def _override_get_db():
        return fake_db

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        # Standard user
        u_reg = client.post(
            "/api/v1/auth/register",
            json={"full_name": "Analyst", "email": "analyst@example.com", "password": "Password123!"},
        )
        assert u_reg.status_code == 201
        u_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "analyst@example.com", "password": "Password123!"},
        ).json()["access_token"]

        # Admin user (promoted inside fake DB)
        a_reg = client.post(
            "/api/v1/auth/register",
            json={"full_name": "SOC Admin", "email": "socadmin@example.com", "password": "Password123!"},
        )
        assert a_reg.status_code == 201
        for doc in fake_db[Collections.USERS].docs:
            if doc["email"] == "socadmin@example.com":
                doc["role"] = UserRole.ADMIN.value
        a_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "socadmin@example.com", "password": "Password123!"},
        ).json()["access_token"]

        yield (
            client,
            {"Authorization": f"Bearer {u_tok}"},
            {"Authorization": f"Bearer {a_tok}"},
            fake_db,
        )
    app.dependency_overrides.clear()


def test_langgraph_conditional_routing_url_only(admin_and_user_clients):
    client, user_headers, _admin_headers, _db = admin_and_user_clients

    resp = client.post(
        "/api/v1/investigate",
        headers=user_headers,
        json={
            "url_input": {
                "url": "https://www.python.org/",
                "account_id": "alice",
            }
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["input_category"] == "url"
    assert body["status"] == "benign"
    assert body["incident_id"] is None
    assert body["active_agents"] == ["phishing_agent"]
    exec_status = body["agent_execution_status"]
    assert exec_status["phishing_agent"]["status"] == "completed"
    assert exec_status["malware_agent"]["status"] == "skipped"
    assert exec_status["network_agent"]["status"] == "skipped"
    assert exec_status["user_behavior_agent"]["status"] == "skipped"
    assert body["severity"]["level"] == "Informational"


def test_langgraph_multi_vector_correlation_and_admin_approval(admin_and_user_clients):
    client, user_headers, admin_headers, db = admin_and_user_clients

    sample_b64 = base64.b64encode(
        b"MZ" + b"B" * 120 + b" VirtualAllocEx CreateRemoteThread powershell -enc AAAAAAAAAAAAAAAAAAAA"
    ).decode("ascii")

    resp = client.post(
        "/api/v1/investigate",
        headers=user_headers,
        json={
            "title": "Suspected Multi-Vector Phishing-to-Exfil Campaign",
            "email_input": {
                "sender": "helpdesk@corp-example.com",
                "reply_to": "attacker@evil-check.xyz",
                "recipient": "jdoe@corp-example.com",
                "subject": "URGENT: Verify Account Immediately",
                "body": "Verify your password within 2 hours at http://login-verify.evil-check.xyz/auth",
                "attachments": ["invoice.pdf.exe"],
                "account_id": "jdoe",
                "timestamp": "2026-12-20T01:10:00Z",
            },
            "malware_input": {
                "filename": "invoice.pdf.exe",
                "content_base64": sample_b64,
                "account_id": "jdoe",
                "timestamp": "2026-12-20T01:12:00Z",
            },
            "network_flow": {
                "src_ip": "10.0.1.22",
                "dst_ip": "203.0.113.99",
                "src_port": 54321,
                "dst_port": 4444,
                "protocol": "TCP",
                "duration_seconds": 2.0,
                "packets_sent": 1500,
                "packets_received": 40,
                "bytes_sent": 8_000_000,
                "bytes_received": 100_000,
                "connection_count_window": 60,
                "distinct_dst_ports": 16,
                "tcp_flags": "SYN",
                "account_id": "jdoe",
                "hostname": "WKSTN-22",
                "timestamp": "2026-12-20T01:15:00Z",
            },
            "user_behavior": {
                "account_id": "jdoe",
                "events": [
                    {
                        "account_id": "jdoe",
                        "event_type": "admin_privilege_change",
                        "timestamp": "2026-12-20T01:16:00Z",
                        "source_ip": "10.0.1.22",
                        "hostname": "WKSTN-22",
                        "location": "Unknown-External",
                        "success": False,
                        "failed_attempts_last_hour": 7,
                        "privilege_level": "admin",
                        "resource_accessed": "finance/payroll_db_dump",
                        "bytes_transferred": 12_000_000,
                    }
                ],
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    assert body["input_category"] == "combined"
    assert body["incident_id"] is not None
    assert body["status"] == "escalated"
    assert len(body["findings"]) == 4

    # Cross-domain correlation must link via explicit shared observables
    corr = body["correlation"]
    assert corr["correlated"] is True
    rule_ids = {m["rule_id"] for m in corr["matches"]}
    assert "CORR_SHARED_ACCOUNT_ID" in rule_ids
    assert "CORR_SHARED_IP" in rule_ids
    assert "CORR_SHARED_HOSTNAME" in rule_ids
    assert "CORR_TEMPORAL_PROXIMITY" in rule_ids

    # Consolidated severity must be Critical or High with transparent reasons
    sev = body["severity"]
    assert sev["level"] in ("Critical", "High")
    assert sev["correlation_bonus"] > 0
    assert len(sev["reasons"]) >= 3
    assert len(sev["agent_confidences"]) == 4

    # Human-in-the-loop approvals created as pending (never auto-executed)
    assert len(body["approval_ids"]) >= 2
    first_app_id = body["approval_ids"][0]
    second_app_id = body["approval_ids"][1]

    # Non-admin forbidden
    assert client.get("/api/v1/admin/approvals", headers=user_headers).status_code == 403
    assert (
        client.post(f"/api/v1/admin/approvals/{first_app_id}/approve", headers=user_headers, json={}).status_code
        == 403
    )

    # Admin approves first action (safe simulated handler)
    app_resp = client.post(
        f"/api/v1/admin/approvals/{first_app_id}/approve",
        headers=admin_headers,
        json={"review_note": "Approved containment simulation after reviewing dossier."},
    )
    assert app_resp.status_code == 200
    assert app_resp.json()["status"] == "executed_simulated"
    assert app_resp.json()["execution_result"]["simulated"] is True

    # Double decision blocked
    dup = client.post(
        f"/api/v1/admin/approvals/{first_app_id}/approve",
        headers=admin_headers,
        json={},
    )
    assert dup.status_code == 409

    # Admin rejects second action
    rej = client.post(
        f"/api/v1/admin/approvals/{second_app_id}/reject",
        headers=admin_headers,
        json={"review_note": "False positive for this control."},
    )
    assert rej.status_code == 200
    assert rej.json()["status"] == "rejected"

    # Incident dossier retrieval & status update
    inc = client.get(f"/api/v1/incidents/{body['incident_id']}", headers=user_headers)
    assert inc.status_code == 200
    assert len(inc.json()["approvals"]) == len(body["approval_ids"])

    # Clean up quarantine file created by test malware sample
    mal_finding = [f for f in body["findings"] if f["agent_name"] == "malware_agent"][0]
    q_ref = mal_finding["extracted_features"]["quarantine_ref"]
    q_path = get_settings().quarantine_path / q_ref
    if q_path.exists():
        q_path.unlink()

    # Check agent activity endpoint
    act = client.get("/api/v1/agents/activity", headers=user_headers)
    assert act.status_code == 200
    assert len(act.json()["agents"]) == 4


def test_uncorrelated_suspicious_findings_stay_separate():
    orch = AegisOrchestrator()
    state = orch.run(
        CombinedInvestigationInput(
            url_input={"url": "http://192.0.2.5@login-verify.support.xyz/auth"},
            network_flow={
                "src_ip": "10.9.9.9",
                "dst_ip": "203.0.113.200",
                "src_port": 50000,
                "dst_port": 4444,
                "protocol": "TCP",
            },
        )
    )
    corr = state["final_result"]["correlation"]
    assert corr["suspicious_domain_count"] == 2
    assert corr["correlated"] is False
    assert corr["unrelated_reason"] is not None


def test_fault_isolation_when_one_agent_fails():
    class FailingNetworkAgent:
        def analyze(self, flow, submission_id):
            raise RuntimeError("Simulated sensor timeout")

    orch = AegisOrchestrator(network_agent=FailingNetworkAgent())
    state = orch.run(
        CombinedInvestigationInput(
            network_flow={
                "src_ip": "10.0.0.1",
                "dst_ip": "203.0.113.1",
                "src_port": 12345,
                "dst_port": 4444,
            },
            url_input={"url": "http://192.0.2.9@verify-login.xyz/reset"},
        )
    )
    final = state["final_result"]
    assert final["agent_execution_status"]["network_agent"]["status"] == "failed"
    assert "Simulated sensor timeout" in final["agent_execution_status"]["network_agent"]["error"]
    assert final["agent_execution_status"]["phishing_agent"]["status"] == "completed"
    assert len(final["findings"]) == 1
    assert any("network_agent failed" in e for e in final["errors"])


def test_graph_architecture_endpoint(admin_and_user_clients):
    client, user_headers, _admin_headers, _db = admin_and_user_clients
    resp = client.get("/api/v1/orchestration/graph", headers=user_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert "validate_and_classify" in body["nodes"]
    assert "correlate_evidence" in body["nodes"]
    assert "consolidate_incident" in body["nodes"]
    assert "llm_analyst_node" in body["nodes"]
    assert "finalize_result" in body["nodes"]
    assert "graph" in body["mermaid"] or "flowchart" in body["mermaid"]


def test_pairwise_temporal_proximity_survives_outlier_timestamp():
    from app.correlation.engine import correlate_findings
    from app.schemas.agents import AgentFinding, CorrelationEntities

    def _mk(agent: str, cat: str, ts: str, acct: str = "alice"):
        return AgentFinding(
            result_id=f"R-{agent}",
            submission_id="SUB-PAIR",
            agent_name=agent,
            category=cat,
            is_suspicious=True,
            verdict="suspicious",
            confidence=0.7,
            evidence_strength="moderate",
            detection_mode="rule_based_baseline",
            entities=CorrelationEntities(account_ids=[acct], timestamps=[ts]),
            summary="Synthetic test finding.",
        )

    findings = [
        _mk("phishing_agent", "email", "2026-12-20T10:00:00Z"),
        _mk("network_agent", "network", "2026-12-20T10:05:00Z"),
        _mk("user_behavior_agent", "user_behavior", "2026-12-20T03:00:00Z"),  # 7h outlier
    ]
    corr = correlate_findings(findings, time_window_minutes=60, threshold=0.55)
    rule_ids = {m.rule_id for m in corr.matches}
    assert "CORR_SHARED_ACCOUNT_ID" in rule_ids
    assert "CORR_WIDE_ACCOUNT_BLAST_RADIUS" in rule_ids
    assert "CORR_TEMPORAL_PROXIMITY" in rule_ids
    assert corr.correlated is True
