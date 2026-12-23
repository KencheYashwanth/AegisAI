"""Live MongoDB verification for v1.0.0 production ops routes (auto-cleans test records)."""

from __future__ import annotations

import uuid

from fastapi.testclient import TestClient

from app.core.constants import Collections
from app.database.mongodb import mongo_manager
from app.main import app


def main() -> None:
    tag = uuid.uuid4().hex[:8]
    email = f"v1ops_{tag}@example.com"
    sub_ids: list[str] = []
    user_id: str | None = None

    with TestClient(app) as client:
        assert len(app.openapi()["paths"]) == 37
        print("[PASS] 1. OpenAPI schema verified (37 routes)")

        reg = client.post(
            "/api/v1/auth/register",
            json={"full_name": "V1 Ops", "email": email, "password": "StrongPassword!1"},
        )
        assert reg.status_code == 201, reg.text
        user_id = reg.json()["user_id"]
        tok = client.post(
            "/api/v1/auth/login",
            json={"email": email, "password": "StrongPassword!1"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {tok}"}

        ms = client.get("/api/v1/models/status", headers=headers)
        assert ms.status_code == 200 and len(ms.json()["models"]) == 5
        ti = client.get("/api/v1/threat-intel/status", headers=headers)
        assert ti.status_code == 200
        en = client.post(
            "/api/v1/threat-intel/enrich",
            headers=headers,
            json={"ips": ["10.0.0.1"], "sha256_hashes": ["a" * 64], "urls": []},
        )
        assert en.status_code == 200
        print("[PASS] 2. Model Registry (5 entries) & Threat-Intel safe status/enrich OK")

        net_csv = (
            b"src_ip,dst_ip,src_port,dst_port,protocol,bytes_sent,bytes_received,distinct_dst_ports\n"
            b"10.0.1.10,142.250.190.46,51200,443,TCP,1200,9000,1\n"
            b"10.0.1.22,203.0.113.99,54000,4444,TCP,8000000,50000,20\n"
        )
        nr = client.post(
            "/api/v1/analyze/network/batch-csv",
            headers=headers,
            files={"file": ("flows.csv", net_csv, "text/csv")},
        )
        assert nr.status_code == 201 and nr.json()["suspicious_rows"] == 1
        sub_ids.extend([p["submission_id"] for p in nr.json()["preview"]])

        uba_csv = (
            "account_id,timestamp,source_ip,location,success,failed_attempts_last_hour,bytes_transferred\n"
            f"alice_{tag},2026-12-20T09:00:00Z,10.0.1.5,Office,true,0,5000\n"
            f"mallory_{tag},2026-12-20T02:00:00Z,198.51.100.77,Unknown,false,8,20000000\n"
        ).encode("utf-8")
        ur = client.post(
            "/api/v1/analyze/user-behavior/batch-csv",
            headers=headers,
            files={"file": ("auth.csv", uba_csv, "text/csv")},
        )
        assert ur.status_code == 201 and ur.json()["suspicious_accounts"] == 1
        sub_ids.extend([r["submission_id"] for r in ur.json()["results"]])
        print("[PASS] 3. Network & UBA CSV batch ingestion persisted to live MongoDB")

        async def _find_and_triage():
            al = await mongo_manager.db[Collections.ALERTS].find_one(
                {"submission_id": {"$in": sub_ids}}
            )
            return al["alert_id"] if al else None

        aid = client.portal.call(_find_and_triage)
        assert aid is not None
        tr = client.patch(
            f"/api/v1/alerts/{aid}/status",
            headers=headers,
            json={"status": "triaged"},
        )
        assert tr.status_code == 200 and tr.json()["status"] == "triaged"
        print(f"[PASS] 4. Live alert triage OK ({aid} -> triaged)")

        async def _cleanup() -> None:
            db = mongo_manager.db
            if user_id:
                await db[Collections.USERS].delete_one({"user_id": user_id})
                await db[Collections.AUDIT_LOGS].delete_many({"actor_id": user_id})
            for col in (
                Collections.SECURITY_SUBMISSIONS,
                Collections.NETWORK_RESULTS,
                Collections.USER_ACTIVITY_RESULTS,
                Collections.AGENT_EXECUTION_LOGS,
                Collections.ALERTS,
            ):
                await db[col].delete_many({"submission_id": {"$in": sub_ids}})

        client.portal.call(_cleanup)
        print("[PASS] 5. Cleaned up all synthetic v1.0 ops test records")


if __name__ == "__main__":
    main()
