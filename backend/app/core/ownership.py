"""Per-user ownership helpers for isolating analyst artefacts."""

from __future__ import annotations

from typing import Any, Dict, Optional

from fastapi import HTTPException, status

from app.core.constants import UserRole

OWNER_FIELD = "owner_id"


def is_admin(user: Dict[str, Any]) -> bool:
    return user.get("role") == UserRole.ADMIN.value


def owner_fields(user: Dict[str, Any]) -> Dict[str, str]:
    """Fields stamped onto every analysis artefact created by `user`."""
    return {
        OWNER_FIELD: user["user_id"],
        "owner_email": user["email"],
    }


def scope_query(
    current_user: Dict[str, Any],
    query: Optional[Dict[str, Any]] = None,
    field: str = OWNER_FIELD,
) -> Dict[str, Any]:
    """Return a copy of `query` restricted to the caller unless they are an admin."""
    scoped = dict(query) if query is not None else {}
    if is_admin(current_user):
        return scoped
    scoped[field] = current_user["user_id"]
    return scoped


def assert_can_access(
    doc: Dict[str, Any],
    current_user: Dict[str, Any],
    field: str = OWNER_FIELD,
    resource: str = "resource",
) -> None:
    """Allow admins or the document owner; reject missing or mismatched owners with 403."""
    if is_admin(current_user):
        return
    if doc.get(field) != current_user.get("user_id"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"You do not have permission to access this {resource}.",
        )
