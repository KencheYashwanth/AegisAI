"""Comprehensive Phase 1-3 verification tests:
- Phase 1: Project structure, key files, config template
- Phase 2: Auth edge cases, rate limiting, security headers, malformed tokens
- Phase 3: Malware edge cases (empty/oversized/path-traversal), passive URL/email edge cases,
           network edge cases, UBA edge cases, and end-to-end ML training pipeline smoke test
           using isolated tmp_path (never writes fake models to trained_models/).
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pandas as pd
import pytest
from fastapi.testclient import TestClient

from app.api.deps import get_db
from app.core.config import PROJECT_ROOT, get_settings
from app.core.rate_limit import InMemoryRateLimiter
from app.main import app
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
                "full_name": "Edge Tester",
                "email": "edge@example.com",
                "password": "StrongPassword!1",
            },
        )
        assert reg.status_code == 201
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": "edge@example.com", "password": "StrongPassword!1"},
        ).json()["access_token"]
        yield client, {"Authorization": f"Bearer {tok}"}, fake_db
    app.dependency_overrides.clear()


# --- Phase 1 Verification ---

def test_phase1_directory_structure_and_files():
    required_paths = [
        ".env.example",
        ".gitignore",
        "README.md",
        "documentation/PHASE1_SPEC.md",
        "backend/requirements.txt",
        "backend/app/main.py",
        "backend/app/agents/network_agent/agent.py",
        "backend/app/agents/phishing_agent/agent.py",
        "backend/app/agents/malware_agent/agent.py",
        "backend/app/agents/user_behavior_agent/agent.py",
        "backend/app/ml/train_models.py",
        "storage/quarantine",
        "datasets/network",
        "datasets/phishing",
        "datasets/malware",
        "datasets/user_behavior",
        "trained_models",
        "frontend/src/components",
        "frontend/src/pages",
    ]
    for rel in required_paths:
        assert (PROJECT_ROOT / rel).exists(), f"Missing Phase 1 path: {rel}"

    env_text = (PROJECT_ROOT / ".env.example").read_text(encoding="utf-8")
    assert "LLM_PROVIDER=gemini" in env_text
    assert "JWT_SECRET_KEY=" in env_text
    assert "MONGODB_URI=" in env_text


# --- Phase 2 Security & Edge Cases ---

def test_phase2_security_headers_and_bad_tokens(authed_client):
    client, _headers, _db = authed_client
    root = client.get("/")
    assert root.status_code == 200
    assert root.headers.get("X-Content-Type-Options") == "nosniff"
    assert root.headers.get("X-Frame-Options") == "DENY"
    assert root.headers.get("Referrer-Policy") == "no-referrer"

    bad_tok = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": "Bearer not.a.valid.jwt"},
    )
    assert bad_tok.status_code == 401

    invalid_email = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Bad", "email": "not-an-email", "password": "Password123!"},
    )
    assert invalid_email.status_code == 422

    short_pw = client.post(
        "/api/v1/auth/register",
        json={"full_name": "Short", "email": "short@example.com", "password": "123"},
    )
    assert short_pw.status_code == 422


def test_phase2_rate_limiter_enforces_limit():
    limiter = InMemoryRateLimiter(max_requests=3, window_seconds=60)
    limiter.check("client1:/test")
    limiter.check("client1:/test")
    limiter.check("client1:/test")
    with pytest.raises(Exception) as exc_info:
        limiter.check("client1:/test")
    assert getattr(exc_info.value, "status_code", None) == 429


# --- Phase 3 Edge Cases & Safety ---

def test_phase3_malware_empty_oversized_and_path_traversal(authed_client):
    client, headers, _db = authed_client
    settings = get_settings()

    empty_resp = client.post(
        "/api/v1/analyze/malware",
        headers=headers,
        files={"file": ("empty.txt", b"", "text/plain")},
    )
    assert empty_resp.status_code == 400

    oversized = b"X" * (settings.MAX_UPLOAD_SIZE_BYTES + 5)
    big_resp = client.post(
        "/api/v1/analyze/malware",
        headers=headers,
        files={"file": ("huge.txt", oversized, "text/plain")},
    )
    assert big_resp.status_code == 413

    # Path traversal attempt in uploaded filename must be sanitized
    trav_resp = client.post(
        "/api/v1/analyze/malware",
        headers=headers,
        files={"file": ("../../evil_script.txt", b"hello safe test", "text/plain")},
    )
    assert trav_resp.status_code == 201
    feat = trav_resp.json()["extracted_features"]
    assert feat["filename"] == "evil_script.txt"
    q_ref = feat["quarantine_ref"]
    assert q_ref.endswith(".quar")
    q_path = settings.quarantine_path / q_ref
    assert q_path.exists()
    q_path.unlink()


def test_phase3_network_malformed_ip_and_punycode_url(authed_client):
    client, headers, _db = authed_client

    net = client.post(
        "/api/v1/analyze/network",
        headers=headers,
        json={"src_ip": "bad_ip", "dst_ip": "10.0.0.1", "src_port": 12345, "dst_port": 80},
    )
    assert net.status_code == 201
    assert "NET_MALFORMED_IP" in {i["code"] for i in net.json()["indicators"]}

    puny = client.post(
        "/api/v1/analyze/url",
        headers=headers,
        json={"url": "https://xn--pypal-4ve.com/login"},
    )
    assert puny.status_code == 201
    assert "PHISH_PUNYCODE_HOST" in {i["code"] for i in puny.json()["indicators"]}

    benign_uba = client.post(
        "/api/v1/analyze/user-behavior",
        headers=headers,
        json={
            "account_id": "normal_user",
            "baseline": {
                "typical_locations": ["Hyderabad, IN"],
                "known_ips": ["10.0.1.5"],
                "known_devices": ["DEV-1"],
                "typical_hours_utc": [9, 10, 11, 12],
                "avg_events_per_hour": 5,
                "avg_bytes_transferred": 100000,
            },
            "events": [
                {
                    "account_id": "normal_user",
                    "event_type": "login",
                    "timestamp": "2026-12-20T10:00:00Z",
                    "source_ip": "10.0.1.5",
                    "location": "Hyderabad, IN",
                    "device_id": "DEV-1",
                    "success": True,
                    "bytes_transferred": 12000,
                }
            ],
        },
    )
    assert benign_uba.status_code == 201
    assert benign_uba.json()["is_suspicious"] is False


def test_phase3_ml_training_cli_smoke(tmp_path: Path):
    """Smoke-test train_models.py on an isolated tmp_path CSV & output dir."""
    csv_path = tmp_path / "urls_smoke.csv"
    rows = [
        {"url": f"https://www.example-{i}.org/docs/page{i}", "label": 0}
        for i in range(15)
    ] + [
        {"url": f"http://192.0.2.{i}@verify-login-bank-{i}.xyz/confirm", "label": 1}
        for i in range(15)
    ]
    pd.DataFrame(rows).to_csv(csv_path, index=False)

    out_models = tmp_path / "models"
    out_models.mkdir()
    backend_dir = PROJECT_ROOT / "backend"
    env = {"TRAINED_MODELS_DIR": str(out_models)}

    import os
    merged_env = {**os.environ, **env}
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "app.ml.train_models",
            "--domain",
            "phishing_url",
            "--csv",
            str(csv_path),
            "--url-col",
            "url",
            "--label-col",
            "label",
        ],
        cwd=str(backend_dir),
        env=merged_env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stderr + proc.stdout
    assert (out_models / "phishing_url_model.joblib").exists()
    meta_file = out_models / "phishing_url_model.meta.json"
    assert meta_file.exists()
    meta = json.loads(meta_file.read_text(encoding="utf-8"))
    assert "metrics" in meta
    assert "confusion_matrix" in meta["metrics"]
    assert "false_positive_rate" in meta["metrics"]
