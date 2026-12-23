"""Real-MongoDB integration tests for per-user analysis isolation.

Runs against live MongoDB (`MONGODB_URI`, defaulting to mongodb://127.0.0.1:27017)
using a temporary database that is dropped cleanly on exit.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import httpx
import pytest
from motor.motor_asyncio import AsyncIOMotorClient
from pymongo.errors import PyMongoError

from app.api.deps import get_db
from app.core.config import get_settings
from app.core.constants import Collections, UserRole
from app.core.security import create_access_token, hash_password
from app.main import app
from app.services.incident_service import persist_orchestrated_investigation


def _sample_investigation_state(tag: str) -> dict:
    sub_id = f"SUB-ISO-{tag}"
    inc_id = f"INC-ISO-{tag}"
    return {
        "consolidated_incident": {
            "incident_id": inc_id,
            "title": f"Isolation Test Incident {tag}",
            "submission_ids": [sub_id],
            "categories": ["url"],
            "severity": "High",
            "severity_breakdown": {"level": "High", "numeric_score": 68, "reasons": ["test"]},
            "correlation_details": {"correlated": False, "summary": "Single domain"},
            "status": "open",
        },
        "final_result": {
            "submission_id": sub_id,
            "incident_id": inc_id,
            "input_category": "url",
            "status": "escalated",
            "active_agents": ["phishing_agent"],
            "agent_execution_status": {
                "phishing_agent": {
                    "status": "completed",
                    "duration_ms": 1.2,
                    "finding_count": 1,
                    "is_suspicious": True,
                    "error": None,
                }
            },
            "findings": [
                {
                    "result_id": f"PHI-ISO-{tag}",
                    "submission_id": sub_id,
                    "agent_name": "phishing_agent",
                    "category": "url",
                    "is_suspicious": True,
                    "verdict": "high_risk_indicator",
                    "confidence": 0.85,
                    "evidence_strength": "strong",
                    "detection_mode": "rule_based_baseline",
                    "indicators": [
                        {
                            "code": "PHISH_AT_SYMBOL_TRICK",
                            "description": "Contains @",
                            "severity_hint": "High",
                            "source": "rule",
                            "weight": 0.5,
                        }
                    ],
                    "extracted_features": {},
                    "entities": {"urls": ["http://a@b.xyz/login"]},
                    "summary": f"Suspicious URL for {tag}",
                    "recommended_actions": ["Do not visit URL."],
                    "limitations": ["Passive check only."],
                    "duration_ms": 1.2,
                }
            ],
            "correlation": {"correlated": False, "summary": "Single domain"},
            "severity": {"level": "High", "numeric_score": 68, "reasons": ["test"]},
            "llm_analysis": {"executive_summary": f"Summary {tag}", "provider_mode": "offline_evidence_fallback"},
            "recommended_actions": [
                {
                    "action_id": f"ACT-{tag}",
                    "title": "Block suspicious domain",
                    "description": "Block suspicious domain pending review.",
                    "priority": "High",
                    "source": "phishing_agent",
                    "requires_admin_approval": True,
                    "simulation_handler": "simulate_block_control",
                }
            ],
            "errors": [],
        },
    }


@pytest.mark.asyncio
async def test_per_user_isolation_real_mongodb():
    settings = get_settings()
    client_motor = AsyncIOMotorClient(settings.MONGODB_URI, serverSelectionTimeoutMS=2000)
    try:
        await client_motor.admin.command("ping")
    except PyMongoError:
        client_motor.close()
        pytest.skip("MongoDB is not reachable in this environment.")

    db_name = f"aegisai_iso_test_{uuid.uuid4().hex[:8]}"
    db = client_motor[db_name]

    async def _override_get_db():
        return db

    now = datetime.now(timezone.utc)
    user_a = {
        "user_id": "USR-ISO-A",
        "full_name": "Analyst A",
        "email": "analyst_a@example.com",
        "password_hash": hash_password("PassA!123"),
        "role": UserRole.USER.value,
        "is_active": True,
        "created_at": now,
    }
    user_b = {
        "user_id": "USR-ISO-B",
        "full_name": "Analyst B",
        "email": "analyst_b@example.com",
        "password_hash": hash_password("PassB!123"),
        "role": UserRole.USER.value,
        "is_active": True,
        "created_at": now,
    }
    admin = {
        "user_id": "USR-ISO-ADM",
        "full_name": "Admin User",
        "email": "admin_iso@example.com",
        "password_hash": hash_password("PassAdm!123"),
        "role": UserRole.ADMIN.value,
        "is_active": True,
        "created_at": now,
    }

    try:
        await db[Collections.USERS].insert_many([user_a, user_b, admin])

        state_a = _sample_investigation_state("AAA")
        state_b = _sample_investigation_state("BBB")
        await persist_orchestrated_investigation(
            db, current_user=user_a, result_state=state_a, input_summary="Analyst A URL"
        )
        await persist_orchestrated_investigation(
            db, current_user=user_b, result_state=state_b, input_summary="Analyst B URL"
        )

        tok_a, _ = create_access_token(user_a["user_id"], user_a["role"], user_a["email"])
        tok_b, _ = create_access_token(user_b["user_id"], user_b["role"], user_b["email"])
        tok_adm, _ = create_access_token(admin["user_id"], admin["role"], admin["email"])
        h_a = {"Authorization": f"Bearer {tok_a}"}
        h_b = {"Authorization": f"Bearer {tok_b}"}
        h_adm = {"Authorization": f"Bearer {tok_adm}"}

        app.dependency_overrides[get_db] = _override_get_db
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as http:
            # Incidents list & dossier isolation
            inc_a = (await http.get("/api/v1/incidents", headers=h_a)).json()
            assert inc_a["total"] == 1
            assert inc_a["items"][0]["incident_id"] == "INC-ISO-AAA"

            assert (await http.get("/api/v1/incidents/INC-ISO-BBB", headers=h_a)).status_code == 403
            assert (await http.get("/api/v1/incidents/INC-ISO-BBB", headers=h_b)).status_code == 200

            inc_adm = (await http.get("/api/v1/incidents", headers=h_adm)).json()
            assert inc_adm["total"] == 2

            # Alerts isolation (list + PATCH cross-owner check)
            alerts_a = (await http.get("/api/v1/alerts", headers=h_a)).json()
            assert alerts_a["total"] == 1
            assert alerts_a["items"][0]["owner_id"] == "USR-ISO-A"
            alert_a_id = alerts_a["items"][0]["alert_id"]
            assert (
                await http.patch(f"/api/v1/alerts/{alert_a_id}/status", headers=h_b, json={"status": "triaged"})
            ).status_code == 403
            assert (
                await http.patch(f"/api/v1/alerts/{alert_a_id}/status", headers=h_adm, json={"status": "triaged"})
            ).status_code == 200

            # Dashboard stats isolation
            stats_a = (await http.get("/api/v1/dashboard/stats", headers=h_a)).json()
            assert stats_a["total_incidents"] == 1
            assert stats_a["total_users"] == 0
            assert stats_a["severity_breakdown"]["High"] == 1

            stats_adm = (await http.get("/api/v1/dashboard/stats", headers=h_adm)).json()
            assert stats_adm["total_incidents"] == 2
            assert stats_adm["total_users"] == 3
            assert stats_adm["severity_breakdown"]["High"] == 2

            # Agent activity isolation
            act_a = (await http.get("/api/v1/agents/activity", headers=h_a)).json()
            phish_a = next(ag for ag in act_a["agents"] if ag["agent_name"] == "phishing_agent")
            assert phish_a["total_logs"] == 1

            act_adm = (await http.get("/api/v1/agents/activity", headers=h_adm)).json()
            phish_adm = next(ag for ag in act_adm["agents"] if ag["agent_name"] == "phishing_agent")
            assert phish_adm["total_logs"] == 2

            # Reports generation, read & download isolation
            rep_forbidden = await http.post(
                "/api/v1/reports",
                headers=h_a,
                json={"incident_id": "INC-ISO-BBB", "format": "markdown"},
            )
            assert rep_forbidden.status_code == 403

            rep_a = await http.post(
                "/api/v1/reports",
                headers=h_a,
                json={"incident_id": "INC-ISO-AAA", "format": "markdown"},
            )
            assert rep_a.status_code == 201
            rep_id = rep_a.json()["report_id"]

            assert (await http.get(f"/api/v1/reports/{rep_id}", headers=h_b)).status_code == 403
            assert (await http.get(f"/api/v1/reports/{rep_id}/download", headers=h_b)).status_code == 403
            assert (await http.get(f"/api/v1/reports/{rep_id}", headers=h_a)).status_code == 200
            assert (await http.get(f"/api/v1/reports/{rep_id}/download", headers=h_a)).status_code == 200

            assert (await http.get("/api/v1/reports", headers=h_adm)).json()["total"] == 1
            assert (await http.get("/api/v1/reports", headers=h_b)).json()["total"] == 0
    finally:
        app.dependency_overrides.clear()
        await client_motor.drop_database(db_name)
        client_motor.close()
