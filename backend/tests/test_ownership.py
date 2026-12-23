"""Unit tests for per-user ownership isolation helpers."""

from __future__ import annotations

import pytest
from fastapi import HTTPException

from app.core.ownership import (
    OWNER_FIELD,
    assert_can_access,
    is_admin,
    owner_fields,
    scope_query,
)

ADMIN_USER = {"user_id": "USR-ADMIN1", "email": "admin@example.com", "role": "admin"}
ANALYST_A = {"user_id": "USR-AAAA", "email": "a@example.com", "role": "user"}
ANALYST_B = {"user_id": "USR-BBBB", "email": "b@example.com", "role": "user"}


def test_is_admin():
    assert is_admin(ADMIN_USER) is True
    assert is_admin(ANALYST_A) is False
    assert is_admin({}) is False


def test_owner_fields():
    assert owner_fields(ANALYST_A) == {
        OWNER_FIELD: "USR-AAAA",
        "owner_email": "a@example.com",
    }


def test_scope_query_roles_custom_field_and_no_mutation():
    base = {"severity": "High"}
    admin_q = scope_query(ADMIN_USER, base)
    assert admin_q == {"severity": "High"}
    assert admin_q is not base

    analyst_q = scope_query(ANALYST_A, base)
    assert analyst_q == {"severity": "High", "owner_id": "USR-AAAA"}
    assert base == {"severity": "High"}

    sub_q = scope_query(ANALYST_A, base, field="submitted_by")
    assert sub_q == {"severity": "High", "submitted_by": "USR-AAAA"}
    assert base == {"severity": "High"}

    assert scope_query(ANALYST_A) == {"owner_id": "USR-AAAA"}
    assert scope_query(ADMIN_USER) == {}


def test_assert_can_access():
    owned_doc = {"owner_id": "USR-AAAA"}
    legacy_doc = {"incident_id": "INC-LEGACY"}

    # Owner and admin are allowed
    assert_can_access(owned_doc, ANALYST_A, resource="incident")
    assert_can_access(owned_doc, ADMIN_USER, resource="incident")
    assert_can_access(legacy_doc, ADMIN_USER, resource="incident")

    # Other analyst receives 403
    with pytest.raises(HTTPException) as exc_other:
        assert_can_access(owned_doc, ANALYST_B, resource="incident")
    assert exc_other.value.status_code == 403
    assert "incident" in exc_other.value.detail

    # Legacy document without owner_id is denied to non-admins with 403
    with pytest.raises(HTTPException) as exc_legacy:
        assert_can_access(legacy_doc, ANALYST_A, resource="report")
    assert exc_legacy.value.status_code == 403
    assert "report" in exc_legacy.value.detail
