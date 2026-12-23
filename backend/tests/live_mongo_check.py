"""Live MongoDB integration verification for Phases 2 & 3 (auto-cleans test records).

Run manually with MongoDB running:
    python -m tests.live_mongo_check
"""

from __future__ import annotations

import asyncio
import uuid

from fastapi.testclient import TestClient

from app.core.config import get_settings
from app.core.constants import Collections
from app.database.mongodb import mongo_manager
from app.main import app


def main() -> None:
    tag = uuid.uuid4().hex[:8]
    test_email = f"livetest_{tag}@example.com"
    created_sub_ids: list[str] = []
    created_user_id: str | None = None
    created_quar_ref: str | None = None

    with TestClient(app) as client:
        # 1. Health check must report real MongoDB connectivity
        health = client.get("/api/v1/health")
        assert health.status_code == 200, health.text
        h = health.json()
        assert h["mongodb_connected"] is True, f"MongoDB not connected: {h}"
        print("[PASS] Live /api/v1/health -> mongodb_connected=True")

        # 2. Register & login against live MongoDB
        reg = client.post(
            "/api/v1/auth/register",
            json={"full_name": "Live Tester", "email": test_email, "password": "LivePassword!123"},
        )
        assert reg.status_code == 201, reg.text
        created_user_id = reg.json()["user_id"]

        login = client.post(
            "/api/v1/auth/login",
            json={"email": test_email, "password": "LivePassword!123"},
        )
        assert login.status_code == 200, login.text
        headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
        print("[PASS] Live register + Argon2 login + JWT issued")

        # 3. Verify all 4 detection agents persist into live MongoDB
        net = client.post(
            "/api/v1/analyze/network",
            headers=headers,
            json={
                "src_ip": "10.0.5.10",
                "dst_ip": "203.0.113.55",
                "src_port": 51000,
                "dst_port": 4444,
                "protocol": "TCP",
                "duration_seconds": 1.5,
                "packets_sent": 40,
                "packets_received": 10,
                "bytes_sent": 15000,
                "bytes_received": 2000,
                "account_id": f"acct_{tag}",
            },
        )
        assert net.status_code == 201, net.text
        created_sub_ids.append(net.json()["submission_id"])

        url = client.post(
            "/api/v1/analyze/url",
            headers=headers,
            json={"url": "http://192.0.2.10@login-verify.support-check.xyz/auth", "account_id": f"acct_{tag}"},
        )
        assert url.status_code == 201, url.text
        created_sub_ids.append(url.json()["submission_id"])

        mal = client.post(
            "/api/v1/analyze/malware",
            headers=headers,
            files={"file": ("doc.pdf.exe", b"MZ" + b"Z" * 100 + b" CreateRemoteThread", "application/octet-stream")},
            data={"account_id": f"acct_{tag}"},
        )
        assert mal.status_code == 201, mal.text
        created_sub_ids.append(mal.json()["submission_id"])
        created_quar_ref = mal.json()["extracted_features"]["quarantine_ref"]

        uba = client.post(
            "/api/v1/analyze/user-behavior",
            headers=headers,
            json={
                "account_id": f"acct_{tag}",
                "events": [
                    {
                        "account_id": f"acct_{tag}",
                        "event_type": "login",
                        "timestamp": "2026-12-20T02:00:00Z",
                        "source_ip": "198.51.100.22",
                        "location": "Unusual-Location",
                        "success": False,
                        "failed_attempts_last_hour": 6,
                    }
                ],
            },
        )
        assert uba.status_code == 201, uba.text
        created_sub_ids.append(uba.json()["submission_id"])
        print("[PASS] All 4 agents persisted results & alerts to live MongoDB")

        # 4. Dashboard stats reflect persisted records
        stats = client.get("/api/v1/dashboard/stats", headers=headers)
        assert stats.status_code == 200, stats.text
        assert stats.json()["total_submissions"] >= 4
        assert stats.json()["total_alerts"] >= 4
        print("[PASS] Live /api/v1/dashboard/stats reflects real MongoDB counts")

    # 5. Clean up ONLY records created by this live test run
    async def _cleanup() -> None:
        await mongo_manager.connect()
        db = mongo_manager.db
        assert db is not None
        if created_user_id:
            await db[Collections.USERS].delete_one({"user_id": created_user_id})
            await db[Collections.AUDIT_LOGS].delete_many({"actor_id": created_user_id})
        if created_sub_ids:
            sub_filter = {"submission_id": {"$in": created_sub_ids}}
            for col in (
                Collections.SECURITY_SUBMISSIONS,
                Collections.NETWORK_RESULTS,
                Collections.PHISHING_RESULTS,
                Collections.MALWARE_RESULTS,
                Collections.USER_ACTIVITY_RESULTS,
                Collections.AGENT_EXECUTION_LOGS,
                Collections.ALERTS,
            ):
                await db[col].delete_many(sub_filter)
        await mongo_manager.disconnect()

    asyncio.run(_cleanup())

    if created_quar_ref:
        q_path = get_settings().quarantine_path / created_quar_ref
        if q_path.exists():
            q_path.unlink()
    print("[PASS] Cleaned up all synthetic live-test records and quarantine file")


if __name__ == "__main__":
    main()
