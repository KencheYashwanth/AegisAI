"""Phase 5 tests: Gemini LLM Security Analyst, grounded fallback, LangGraph hook & reports."""

from __future__ import annotations

from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.core.constants import Collections, UserRole
from app.llm.analyst import SecurityLLMAnalyst
from app.main import app
from app.schemas.llm_and_reports import LLMAnalystReport
from tests.test_phase2_auth import FakeDatabase


@pytest.fixture()
def phase5_clients():
    fake_db = FakeDatabase()

    async def _override_get_db():
        return fake_db

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        client.post(
            "/api/v1/auth/register",
            json={"full_name": "Analyst", "email": "p5user@example.com", "password": "Password123!"},
        )
        u_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "p5user@example.com", "password": "Password123!"},
        ).json()["access_token"]

        client.post(
            "/api/v1/auth/register",
            json={"full_name": "Admin", "email": "p5admin@example.com", "password": "Password123!"},
        )
        for doc in fake_db[Collections.USERS].docs:
            if doc["email"] == "p5admin@example.com":
                doc["role"] = UserRole.ADMIN.value
        a_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "p5admin@example.com", "password": "Password123!"},
        ).json()["access_token"]

        yield (
            client,
            {"Authorization": f"Bearer {u_tok}"},
            {"Authorization": f"Bearer {a_tok}"},
            fake_db,
        )
    app.dependency_overrides.clear()


def test_llm_status_never_exposes_api_key(phase5_clients):
    client, user_headers, _admin_headers, _db = phase5_clients
    resp = client.get("/api/v1/llm/status", headers=user_headers)
    assert resp.status_code == 200
    body = resp.json()
    assert "api_key" not in body
    assert body["fallback_available"] is True
    assert "api_key_present" in body


def test_gemini_live_json_validation_and_malformed_fallback():
    analyst = SecurityLLMAnalyst()
    sample_state = {
        "submission_id": "SUB-TEST123",
        "input_category": "url",
        "consolidated_incident": {"incident_id": "INC-TEST1", "title": "Phishing URL Test"},
        "severity_assessment": {"level": "High", "numeric_score": 66, "reasons": ["Strong evidence (+58 pts)."]},
        "correlation_results": {"correlated": False, "unrelated_reason": "Single domain."},
        "phishing_findings": [
            {
                "result_id": "PHI-1",
                "agent_name": "phishing_agent",
                "category": "url",
                "is_suspicious": True,
                "verdict": "high_risk_indicator",
                "confidence": 0.85,
                "evidence_strength": "strong",
                "detection_mode": "rule_based_baseline",
                "summary": "Suspicious URL detected.",
                "indicators": [
                    {
                        "code": "PHISH_AT_SYMBOL_TRICK",
                        "description": "URL contains '@'.",
                        "severity_hint": "High",
                        "source": "rule",
                    }
                ],
                "entities": {"urls": ["http://a@b.xyz/login"]},
                "recommended_actions": ["Do not visit URL."],
                "limitations": ["Passive lexical analysis only."],
            }
        ],
        "errors": [],
    }

    mock_report = LLMAnalystReport(
        executive_summary="Single phishing URL indicator detected.",
        threat_explanation="URL obfuscation pattern suggests credential phishing risk.",
        why_suspicious=["PHISH_AT_SYMBOL_TRICK"],
        detected_facts=["URL contains '@' character."],
        assumptions_and_uncertainties=["Passive check only; host was not visited."],
        correlated_narrative="Single-domain alert.",
        severity_context="High (66/100).",
        recommended_mitigations=[
            {
                "priority": "High",
                "action": "Block domain pending admin review.",
                "rationale": "Avoid user credential exposure.",
                "requires_admin_approval": True,
            }
        ],
        provider_mode="gemini_live",
        model_name="gemini-2.5-flash",
    )

    with patch("app.llm.analyst.get_settings") as mock_settings:
        mock_settings.return_value.LLM_PROVIDER = "gemini"
        mock_settings.return_value.LLM_API_KEY = "fake-test-key"
        mock_settings.return_value.LLM_MODEL_NAME = "gemini-2.5-flash"
        with patch.object(analyst, "_call_gemini", return_value=mock_report):
            live_out = analyst.analyze_state(sample_state)
            assert live_out["provider_mode"] == "gemini_live"
            assert live_out["executive_summary"] == "Single phishing URL indicator detected."

        # If Gemini fails, must fall back safely without raising
        with patch.object(analyst, "_call_gemini", side_effect=RuntimeError("API quota error")):
            fb_out = analyst.analyze_state(sample_state)
            assert fb_out["provider_mode"] == "offline_evidence_fallback"
            assert "RuntimeError" in (fb_out["fallback_reason"] or "")
            assert any("PHISH_AT_SYMBOL_TRICK" in fact for fact in fb_out["detected_facts"])


def test_end_to_end_langgraph_llm_and_report_downloads(phase5_clients):
    client, user_headers, admin_headers, _db = phase5_clients

    # Force fallback mode during deterministic test run (no external network call in tests)
    with patch("app.llm.analyst.get_settings") as mock_settings:
        mock_settings.return_value.LLM_PROVIDER = "fallback"
        mock_settings.return_value.LLM_API_KEY = ""
        mock_settings.return_value.LLM_MODEL_NAME = "gemini-2.5-flash"

        inv = client.post(
            "/api/v1/investigate",
            headers=user_headers,
            json={
                "title": "Report Test Campaign",
                "url_input": {
                    "url": "http://192.0.2.5@login-verify.support-check.xyz/auth",
                    "account_id": "jdoe",
                    "timestamp": "2026-12-20T05:00:00Z",
                },
                "network_flow": {
                    "src_ip": "10.0.2.15",
                    "dst_ip": "203.0.113.44",
                    "src_port": 51000,
                    "dst_port": 4444,
                    "account_id": "jdoe",
                    "timestamp": "2026-12-20T05:05:00Z",
                },
            },
        )
        assert inv.status_code == 201, inv.text
        body = inv.json()
        inc_id = body["incident_id"]
        assert inc_id is not None
        llm = body["llm_analysis"]
        assert llm is not None
        assert llm["provider_mode"] == "offline_evidence_fallback"
        assert len(llm["detected_facts"]) >= 2
        assert len(llm["assumptions_and_uncertainties"]) >= 1

        # Regenerate analysis RBAC
        assert client.post(f"/api/v1/incidents/{inc_id}/regenerate-analysis", headers=user_headers).status_code == 403
        regen = client.post(f"/api/v1/incidents/{inc_id}/regenerate-analysis", headers=admin_headers)
        assert regen.status_code == 200
        assert regen.json()["llm_analysis"]["provider_mode"] == "offline_evidence_fallback"

    # Generate & download Markdown report
    md_rep = client.post(
        "/api/v1/reports",
        headers=user_headers,
        json={"incident_id": inc_id, "format": "markdown"},
    )
    assert md_rep.status_code == 201
    md_id = md_rep.json()["report_id"]
    md_dl = client.get(f"/api/v1/reports/{md_id}/download", headers=user_headers)
    assert md_dl.status_code == 200
    assert "attachment" in md_dl.headers.get("content-disposition", "")
    assert "# AegisAI Security Incident Report" in md_dl.text
    assert "## 3. Cross-Domain Correlation Analysis" in md_dl.text

    # Generate & download JSON report
    js_rep = client.post(
        "/api/v1/reports",
        headers=user_headers,
        json={"incident_id": inc_id, "format": "json"},
    )
    assert js_rep.status_code == 201
    js_id = js_rep.json()["report_id"]
    js_dl = client.get(f"/api/v1/reports/{js_id}/download", headers=user_headers)
    assert js_dl.status_code == 200
    assert js_dl.json()["report_metadata"]["incident_id"] == inc_id

    # List reports
    listed = client.get(f"/api/v1/reports?incident_id={inc_id}", headers=user_headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 2
