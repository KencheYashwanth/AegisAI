from typing import Any, Dict

from fastapi import APIRouter, Depends, status
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import get_current_user, get_db
from app.core.constants import UserRole
from app.core.rate_limit import rate_limit_dependency
from app.schemas.auth import TokenResponse, UserLoginRequest, UserRegisterRequest, UserResponse
from app.services.auth_service import authenticate_user, register_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Register a new user account",
)
async def register(
    payload: UserRegisterRequest,
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> UserResponse:
    return await register_user(db, payload)


@router.post(
    "/login",
    response_model=TokenResponse,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Authenticate and receive a JWT access token",
)
async def login(
    payload: UserLoginRequest,
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> TokenResponse:
    return await authenticate_user(db, payload)


@router.get(
    "/me",
    response_model=UserResponse,
    summary="Get the currently authenticated user profile",
)
async def read_current_user(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> UserResponse:
    return UserResponse(
        user_id=current_user["user_id"],
        full_name=current_user["full_name"],
        email=current_user["email"],
        role=UserRole(current_user["role"]),
        is_active=bool(current_user.get("is_active", True)),
        created_at=current_user["created_at"],
    )
