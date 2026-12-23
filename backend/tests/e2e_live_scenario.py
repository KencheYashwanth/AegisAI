"""Phase 7 End-to-End Live Integration Verification for AegisAI.

Tests the complete multi-vector attack scenario against:
  - Live MongoDB Server (all collections + indexes)
  - FastAPI Auth & RBAC (user + admin)
  - All 4 Specialized Detection Agents (Network, Phishing, Malware Static, User Behaviour)
  - Real LangGraph 9-node conditional workflow & cross-domain correlation
  - Real Google Gemini API (`gemini-3.5-flash-lite`) structured JSON analyst (or fallback if offline)
  - Human-in-the-loop admin approval & rejection with safe simulation
  - Live Dashboard Stats & Agent Activity endpoints
  - Downloadable Markdown & JSON Security Reports
  - Clean automatic teardown of all synthetic test records & quarantine artifacts

Usage (from AegisAI/backend with .venv active):
    python -m tests.e2e_live_scenario
"""

from __future__ import annotations

import asyncio
import base64
import uuid

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.constants import Collections, UserRole
from app.database.mongodb import mongo_manager
from app.main import app


def main() -> None:
    tag = uuid.uuid4().hex[:8]
    user_email = f"e2e_user_{tag}@example.com"
    admin_email = f"e2e_admin_{tag}@example.com"
    created_users: list[str] = []
    created_sub_ids: list[str] = []
    incident_id: str | None = None
    report_ids: list[str] = []
    quar_ref: str | None = None

    with TestClient(app) as client:
        # 1. Health & LLM status
        health = client.get("/api/v1/health")
        assert health.status_code == 200 and health.json()["mongodb_connected"] is True
        llm_status = client.get("/api/v1/auth/me")
        assert llm_status.status_code == 401
        print("[PASS] 1. Health check OK (MongoDB connected) & unauthenticated /me rejected")

        # 2. Register standard user & admin user
        u_reg = client.post(
            "/api/v1/auth/register",
            json={"full_name": "E2E Analyst", "email": user_email, "password": "E2ePassword!123"},
        )
        assert u_reg.status_code == 201, u_reg.text
        created_users.append(u_reg.json()["user_id"])

        a_reg = client.post(
            "/api/v1/auth/register",
            json={"full_name": "E2E Admin", "email": admin_email, "password": "E2ePassword!123"},
        )
        assert a_reg.status_code == 201, a_reg.text
        created_users.append(a_reg.json()["user_id"])

        # Promote admin account directly in MongoDB (matching CLI bootstrap trust boundary)
        async def _promote() -> None:
            await mongo_manager.db[Collections.USERS].update_one(
                {"email": admin_email},
                {"$set": {"role": UserRole.ADMIN.value}},
            )

        client.portal.call(_promote)

        u_tok = client.post(
            "/api/v1/auth/login",
            json={"email": user_email, "password": "E2ePassword!123"},
        ).json()["access_token"]
        a_tok = client.post(
            "/api/v1/auth/login",
            json={"email": admin_email, "password": "E2ePassword!123"},
        ).json()["access_token"]
        u_headers = {"Authorization": f"Bearer {u_tok}"}
        a_headers = {"Authorization": f"Bearer {a_tok}"}
        print("[PASS] 2. User & Admin registration, Argon2 login & JWT issuance OK")

        # 3. Verify LLM status never leaks secret
        st = client.get("/api/v1/llm/status", headers=u_headers).json()
        assert "api_key" not in st
        print(f"[PASS] 3. LLM status OK (provider={st['configured_provider']}, model={st['configured_model']}, live_ready={st['live_mode_ready']})")

        # 4. Run full 4-domain correlated multi-vector LangGraph investigation
        sample_b64 = base64.b64encode(
            b"MZ" + b"X" * 128 + b" VirtualAllocEx CreateRemoteThread powershell -enc AAAAAAAAAAAAAAAAAAAA"
        ).decode("ascii")

        inv = client.post(
            "/api/v1/investigate",
            headers=u_headers,
            json={
                "title": f"E2E Multi-Vector Campaign {tag}",
                "email_input": {
                    "sender": "it-helpdesk@corp-example.com",
                    "reply_to": "harvest@evil-check.xyz",
                    "recipient": f"jdoe_{tag}@corp-example.com",
                    "subject": "URGENT: Account Suspended - Reset Password",
                    "body": "Verify your password within 2 hours at http://192.0.2.5@login-verify.evil-check.xyz/auth",
                    "attachments": ["invoice.pdf.exe"],
                    "headers": {"Authentication-Results": "spf=fail; dkim=fail"},
                    "account_id": f"jdoe_{tag}",
                    "timestamp": "2026-12-20T01:10:00Z",
                },
                "malware_input": {
                    "filename": "invoice.pdf.exe",
                    "content_base64": sample_b64,
                    "account_id": f"jdoe_{tag}",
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
                    "packets_received": 50,
                    "bytes_sent": 8_000_000,
                    "bytes_received": 100_000,
                    "connection_count_window": 80,
                    "distinct_dst_ports": 18,
                    "tcp_flags": "SYN",
                    "account_id": f"jdoe_{tag}",
                    "hostname": f"WKSTN-{tag}",
                    "timestamp": "2026-12-20T01:15:00Z",
                },
                "user_behavior": {
                    "account_id": f"jdoe_{tag}",
                    "events": [
                        {
                            "account_id": f"jdoe_{tag}",
                            "event_type": "admin_privilege_change",
                            "timestamp": "2026-12-20T01:16:00Z",
                            "source_ip": "10.0.1.22",
                            "hostname": f"WKSTN-{tag}",
                            "location": "Unknown-External",
                            "success": False,
                            "failed_attempts_last_hour": 8,
                            "privilege_level": "admin",
                            "resource_accessed": "finance/payroll_db_dump",
                            "bytes_transferred": 12_000_000,
                        }
                    ],
                },
            },
        )
        assert inv.status_code == 201, inv.text
        body = inv.json()
        created_sub_ids.append(body["submission_id"])
        incident_id = body["incident_id"]
        assert incident_id is not None
        assert len(body["findings"]) == 4
        assert body["correlation"]["correlated"] is True
        assert body["severity"]["level"] in ("Critical", "High")
        assert body["llm_analysis"] is not None
        mal_f = [f for f in body["findings"] if f["agent_name"] == "malware_agent"][0]
        quar_ref = mal_f["extracted_features"]["quarantine_ref"]
        print(
            f"[PASS] 4. Multi-vector LangGraph investigation OK -> {incident_id} | "
            f"severity={body['severity']['level']} ({body['severity']['numeric_score']}/100) | "
            f"corr={body['correlation']['correlation_score']} | "
            f"llm={body['llm_analysis']['provider_mode']} ({body['llm_analysis']['model_name']})"
        )

        # 5. Human-in-the-loop approvals RBAC + Approve + Reject
        approval_ids = body["approval_ids"]
        assert len(approval_ids) >= 2
        assert client.post(f"/api/v1/admin/approvals/{approval_ids[0]}/approve", headers=u_headers, json={}).status_code == 403

        app_res = client.post(
            f"/api/v1/admin/approvals/{approval_ids[0]}/approve",
            headers=a_headers,
            json={"review_note": "E2E approved simulated containment"},
        )
        assert app_res.status_code == 200 and app_res.json()["status"] == "executed_simulated"

        rej_res = client.post(
            f"/api/v1/admin/approvals/{approval_ids[1]}/reject",
            headers=a_headers,
            json={"review_note": "E2E rejected action"},
        )
        assert rej_res.status_code == 200 and rej_res.json()["status"] == "rejected"
        print("[PASS] 5. Admin RBAC, approve (simulated), reject & audit trail OK")

        # 6. Reports generation & download (Markdown + JSON)
        md_rep = client.post("/api/v1/reports", headers=u_headers, json={"incident_id": incident_id, "format": "markdown"})
        assert md_rep.status_code == 201
        md_id = md_rep.json()["report_id"]
        report_ids.append(md_id)
        md_dl = client.get(f"/api/v1/reports/{md_id}/download", headers=u_headers)
        assert md_dl.status_code == 200 and "# AegisAI Security Incident Report" in md_dl.text

        js_rep = client.post("/api/v1/reports", headers=u_headers, json={"incident_id": incident_id, "format": "json"})
        assert js_rep.status_code == 201
        js_id = js_rep.json()["report_id"]
        report_ids.append(js_id)
        js_dl = client.get(f"/api/v1/reports/{js_id}/download", headers=u_headers)
        assert js_dl.status_code == 200 and js_dl.json()["report_metadata"]["incident_id"] == incident_id
        print("[PASS] 6. Markdown & JSON security reports generated & downloaded OK")

        # 7. Dashboard stats, agent activity & graph export
        stats = client.get("/api/v1/dashboard/stats", headers=u_headers).json()
        assert stats["total_incidents"] >= 1
        assert stats["total_reports"] >= 2
        activity = client.get("/api/v1/agents/activity", headers=u_headers).json()
        assert len(activity["agents"]) == 4
        graph = client.get("/api/v1/orchestration/graph", headers=u_headers).json()
        assert len(graph["nodes"]) == 9
        print("[PASS] 7. Live dashboard stats, agent activity & 9-node LangGraph metadata OK")

        # 8. Cleanup synthetic E2E records inside live portal loop
        async def _cleanup() -> None:
            db = mongo_manager.db
            assert db is not None
            await db[Collections.USERS].delete_many({"user_id": {"$in": created_users}})
            await db[Collections.AUDIT_LOGS].delete_many({"actor_id": {"$in": created_users}})
            if created_sub_ids:
                sf = {"submission_id": {"$in": created_sub_ids}}
                for col in (
                    Collections.SECURITY_SUBMISSIONS,
                    Collections.NETWORK_RESULTS,
                    Collections.PHISHING_RESULTS,
                    Collections.MALWARE_RESULTS,
                    Collections.USER_ACTIVITY_RESULTS,
                    Collections.AGENT_EXECUTION_LOGS,
                    Collections.ALERTS,
                ):
                    await db[col].delete_many(sf)
            if incident_id:
                await db[Collections.CONSOLIDATED_INCIDENTS].delete_one({"incident_id": incident_id})
                await db[Collections.ADMINISTRATOR_APPROVALS].delete_many({"incident_id": incident_id})
            if report_ids:
                await db[Collections.SECURITY_REPORTS].delete_many({"report_id": {"$in": report_ids}})

        client.portal.call(_cleanup)

    if quar_ref:
        q_path = get_settings().quarantine_path / quar_ref
        if q_path.exists():
            q_path.unlink()
    print("[PASS] 8. Clean teardown of all synthetic E2E MongoDB records & quarantine file")


if __name__ == "__main__":
    main()
