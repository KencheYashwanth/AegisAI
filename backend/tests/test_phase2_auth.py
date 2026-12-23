"""Phase 2 tests for security helpers, authentication, RBAC, submissions & live stats.

Uses a lightweight in-memory async fake MongoDB database so unit tests execute
deterministically without modifying live data. Live MongoDB verification is also
performed separately via health check and end-to-end API testing.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Dict, List, Optional

import pytest
from fastapi.testclient import TestClient
from pymongo.errors import DuplicateKeyError

from app.api.deps import get_db
from app.core.constants import Collections, UserRole
from app.core.security import create_access_token, decode_access_token, hash_password, verify_password
from app.main import app


class FakeCursor:
    def __init__(self, docs: List[Dict[str, Any]], projection: Optional[Dict[str, int]] = None):
        self._docs = docs
        self._projection = projection

    def sort(self, field: str, direction: int) -> "FakeCursor":
        self._docs.sort(key=lambda d: d.get(field, ""), reverse=(direction < 0))
        return self

    def skip(self, count: int) -> "FakeCursor":
        self._docs = self._docs[count:]
        return self

    def limit(self, count: int) -> "FakeCursor":
        self._docs = self._docs[:count]
        return self

    async def to_list(self, length: int | None = None) -> List[Dict[str, Any]]:
        sliced = self._docs[:length] if length is not None else self._docs
        return [_apply_projection(d, self._projection) for d in sliced]


class FakeAggregateCursor:
    def __init__(self, rows: List[Dict[str, Any]]):
        self._rows = rows

    def __aiter__(self):
        self._iter = iter(self._rows)
        return self

    async def __anext__(self):
        try:
            return next(self._iter)
        except StopIteration as exc:
            raise StopAsyncIteration from exc


def _apply_projection(doc: Dict[str, Any], projection: Optional[Dict[str, int]]) -> Dict[str, Any]:
    out = deepcopy(doc)
    if not projection:
        return out
    for field, include in projection.items():
        if include == 0:
            out.pop(field, None)
    return out


class FakeCollection:
    def __init__(self, unique_field: Optional[str] = None):
        self.docs: List[Dict[str, Any]] = []
        self.unique_field = unique_field

    def _match(self, doc: Dict[str, Any], query: Dict[str, Any]) -> bool:
        return all(doc.get(k) == v for k, v in query.items())

    async def insert_one(self, doc: Dict[str, Any]):
        if self.unique_field and any(
            d.get(self.unique_field) == doc.get(self.unique_field) for d in self.docs
        ):
            raise DuplicateKeyError(f"Duplicate value for {self.unique_field}")
        stored = deepcopy(doc)
        stored.setdefault("_id", f"fake-{len(self.docs) + 1}")
        self.docs.append(stored)
        return stored

    async def find_one(
        self,
        query: Dict[str, Any],
        projection: Optional[Dict[str, int]] = None,
        sort: Optional[List[Any]] = None,
    ):
        matches = [doc for doc in self.docs if self._match(doc, query)]
        if not matches:
            return None
        if sort:
            field, direction = sort[0]
            matches.sort(key=lambda d: d.get(field, ""), reverse=(direction < 0))
        return _apply_projection(matches[0], projection)

    async def update_one(self, query: Dict[str, Any], update: Dict[str, Any]):
        for doc in self.docs:
            if self._match(doc, query):
                if "$set" in update:
                    doc.update(update["$set"])
                return {"matched_count": 1, "modified_count": 1}
        return {"matched_count": 0, "modified_count": 0}

    async def find_one_and_update(
        self,
        query: Dict[str, Any],
        update: Dict[str, Any],
        return_document: bool = True,
        projection: Optional[Dict[str, int]] = None,
    ):
        for doc in self.docs:
            if self._match(doc, query):
                if "$set" in update:
                    doc.update(update["$set"])
                return _apply_projection(doc, projection)
        return None

    async def count_documents(self, query: Dict[str, Any]) -> int:
        return sum(1 for d in self.docs if self._match(d, query))

    def find(self, query: Dict[str, Any], projection: Optional[Dict[str, int]] = None) -> FakeCursor:
        matched = [d for d in self.docs if self._match(d, query)]
        return FakeCursor(matched, projection)

    def aggregate(self, pipeline: List[Dict[str, Any]]) -> FakeAggregateCursor:
        docs = self.docs
        group_stage = None
        for stage in pipeline:
            if "$match" in stage:
                match_q = stage["$match"]
                docs = [d for d in docs if self._match(d, match_q)]
            elif "$group" in stage:
                group_stage = stage["$group"]
        if group_stage is None:
            return FakeAggregateCursor([])
        counts: Dict[Any, int] = {}
        field = group_stage["_id"].lstrip("$")
        for doc in docs:
            key = doc.get(field)
            counts[key] = counts.get(key, 0) + 1
        return FakeAggregateCursor([{"_id": k, "count": v} for k, v in counts.items()])


class FakeDatabase:
    def __init__(self):
        self._cols = {
            Collections.USERS: FakeCollection(unique_field="email"),
            Collections.SECURITY_SUBMISSIONS: FakeCollection(unique_field="submission_id"),
            Collections.NETWORK_RESULTS: FakeCollection(),
            Collections.PHISHING_RESULTS: FakeCollection(),
            Collections.MALWARE_RESULTS: FakeCollection(),
            Collections.USER_ACTIVITY_RESULTS: FakeCollection(),
            Collections.ALERTS: FakeCollection(unique_field="alert_id"),
            Collections.CONSOLIDATED_INCIDENTS: FakeCollection(unique_field="incident_id"),
            Collections.AGENT_EXECUTION_LOGS: FakeCollection(),
            Collections.SECURITY_REPORTS: FakeCollection(unique_field="report_id"),
            Collections.ADMINISTRATOR_APPROVALS: FakeCollection(unique_field="approval_id"),
            Collections.AUDIT_LOGS: FakeCollection(),
        }

    def __getitem__(self, name: str) -> FakeCollection:
        return self._cols[name]


@pytest.fixture()
def test_client_and_db():
    fake_db = FakeDatabase()

    async def _override_get_db():
        return fake_db

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as client:
        yield client, fake_db
    app.dependency_overrides.clear()


def test_password_hashing_and_jwt_roundtrip():
    raw = "StrongPass!2026"
    hashed = hash_password(raw)
    assert hashed != raw
    assert verify_password(raw, hashed) is True
    assert verify_password("WrongPass", hashed) is False

    token, expires_in = create_access_token("USR-TEST1", UserRole.USER.value, "a@b.com")
    assert expires_in > 0
    payload = decode_access_token(token)
    assert payload["sub"] == "USR-TEST1"
    assert payload["role"] == "user"
    assert payload["email"] == "a@b.com"


def test_register_login_me_and_rbac(test_client_and_db):
    client, fake_db = test_client_and_db

    # 1. Register user (even if caller tries to inject role=admin, server must force user)
    res = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Alice Analyst",
            "email": "alice@example.com",
            "password": "Password123!",
            "role": "admin",
        },
    )
    assert res.status_code == 201, res.text
    user_data = res.json()
    assert user_data["role"] == "user"
    assert user_data["email"] == "alice@example.com"

    # 2. Duplicate registration rejected
    dup = client.post(
        "/api/v1/auth/register",
        json={
            "full_name": "Alice Duplicate",
            "email": "alice@example.com",
            "password": "Password123!",
        },
    )
    assert dup.status_code == 409

    # 3. Bad password rejected
    bad_login = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "wrong"},
    )
    assert bad_login.status_code == 401

    # 4. Valid login returns bearer token
    login = client.post(
        "/api/v1/auth/login",
        json={"email": "alice@example.com", "password": "Password123!"},
    )
    assert login.status_code == 200
    token = login.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 5. /me succeeds with token, fails without
    assert client.get("/api/v1/auth/me").status_code == 401
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["user_id"] == user_data["user_id"]

    # 6. Admin endpoints forbidden for standard user
    assert client.get("/api/v1/admin/users", headers=headers).status_code == 403
    assert client.get("/api/v1/admin/audit-logs", headers=headers).status_code == 403

    # 7. Standard user can create & retrieve their own submission
    sub = client.post(
        "/api/v1/submissions",
        headers=headers,
        json={
            "category": "url",
            "input_summary": "Suspicious login portal URL",
            "payload": {"url": "http://example-login.invalid/verify"},
        },
    )
    assert sub.status_code == 201
    sub_id = sub.json()["submission_id"]
    assert client.get(f"/api/v1/submissions/{sub_id}", headers=headers).status_code == 200

    # 8. Dashboard stats reflect actual stored counts
    stats = client.get("/api/v1/dashboard/stats", headers=headers)
    assert stats.status_code == 200
    body = stats.json()
    assert body["total_submissions"] == 1
    assert body["total_users"] == 0
    assert body["category_breakdown"]["url"] == 1

    # 9. Promote user to admin directly in fake DB to verify admin RBAC routes
    fake_db[Collections.USERS].docs[0]["role"] = UserRole.ADMIN.value
    admin_users = client.get("/api/v1/admin/users", headers=headers)
    assert admin_users.status_code == 200
    assert admin_users.json()["total"] == 1
    assert "password_hash" not in admin_users.json()["items"][0]

    audit_logs = client.get("/api/v1/admin/audit-logs", headers=headers)
    assert audit_logs.status_code == 200
    actions = [log["action"] for log in audit_logs.json()["items"]]
    assert "USER_REGISTERED" in actions
    assert "USER_LOGIN" in actions
    assert "SUBMISSION_CREATED" in actions
