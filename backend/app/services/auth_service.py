import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import HTTPException, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from pymongo.errors import DuplicateKeyError

from app.core.constants import Collections, UserRole
from app.core.security import create_access_token, hash_password, verify_password
from app.schemas.auth import TokenResponse, UserLoginRequest, UserRegisterRequest, UserResponse
from app.services.audit_service import record_audit_event


def _to_user_response(doc: Dict[str, Any]) -> UserResponse:
    return UserResponse(
        user_id=doc["user_id"],
        full_name=doc["full_name"],
        email=doc["email"],
        role=UserRole(doc["role"]),
        is_active=bool(doc.get("is_active", True)),
        created_at=doc["created_at"],
    )


async def register_user(
    db: AsyncIOMotorDatabase,
    payload: UserRegisterRequest,
) -> UserResponse:
    """Register a standard user account. Self-registration can never grant admin role."""
    normalized_email = payload.email.strip().lower()
    existing = await db[Collections.USERS].find_one({"email": normalized_email})
    if existing:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        )

    now = datetime.now(timezone.utc)
    user_doc = {
        "user_id": f"USR-{uuid.uuid4().hex[:10].upper()}",
        "full_name": payload.full_name.strip(),
        "email": normalized_email,
        "password_hash": hash_password(payload.password),
        "role": UserRole.USER.value,
        "is_active": True,
        "created_at": now,
    }

    try:
        await db[Collections.USERS].insert_one(user_doc)
    except DuplicateKeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="An account with this email address already exists.",
        ) from exc

    await record_audit_event(
        db,
        actor_id=user_doc["user_id"],
        actor_role=user_doc["role"],
        action="USER_REGISTERED",
        resource_type="user",
        resource_id=user_doc["user_id"],
        details={"email": normalized_email},
    )
    return _to_user_response(user_doc)


async def authenticate_user(
    db: AsyncIOMotorDatabase,
    payload: UserLoginRequest,
) -> TokenResponse:
    """Verify email/password and issue a signed JWT access token."""
    normalized_email = payload.email.strip().lower()
    user_doc: Optional[Dict[str, Any]] = await db[Collections.USERS].find_one(
        {"email": normalized_email}
    )

    if not user_doc or not verify_password(payload.password, user_doc["password_hash"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if not user_doc.get("is_active", True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This user account is deactivated.",
        )

    token, expires_in = create_access_token(
        subject=user_doc["user_id"],
        role=user_doc["role"],
        email=user_doc["email"],
    )

    await record_audit_event(
        db,
        actor_id=user_doc["user_id"],
        actor_role=user_doc["role"],
        action="USER_LOGIN",
        resource_type="user",
        resource_id=user_doc["user_id"],
        details={"email": normalized_email},
    )

    return TokenResponse(
        access_token=token,
        expires_in=expires_in,
        user=_to_user_response(user_doc),
    )


async def get_user_by_id(
    db: AsyncIOMotorDatabase,
    user_id: str,
) -> Optional[UserResponse]:
    doc = await db[Collections.USERS].find_one({"user_id": user_id})
    return _to_user_response(doc) if doc else None
