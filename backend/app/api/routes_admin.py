from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import get_current_user, get_db, require_admin
from app.core.constants import ApprovalStatus, Collections, ThreatSeverity, UserRole
from app.core.ownership import is_admin, scope_query
from app.schemas.auth import AdminUserUpdateRequest, UserResponse
from app.schemas.common import PaginatedResponse
from app.schemas.security import DashboardStatsResponse
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["Administration & Dashboard"])


@router.get(
    "/dashboard/stats",
    response_model=DashboardStatsResponse,
    summary="Get live dashboard statistics computed from MongoDB",
)
async def get_dashboard_stats(
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> DashboardStatsResponse:
    artefact_scope = scope_query(current_user)
    submission_scope = scope_query(current_user, field="submitted_by")

    total_submissions = await db[Collections.SECURITY_SUBMISSIONS].count_documents(submission_scope)
    total_alerts = await db[Collections.ALERTS].count_documents(artefact_scope)
    total_incidents = await db[Collections.CONSOLIDATED_INCIDENTS].count_documents(artefact_scope)
    pending_approvals = await db[Collections.ADMINISTRATOR_APPROVALS].count_documents(
        {**artefact_scope, "status": ApprovalStatus.PENDING.value}
    )
    total_users = (
        await db[Collections.USERS].count_documents({}) if is_admin(current_user) else 0
    )
    total_reports = await db[Collections.SECURITY_REPORTS].count_documents(artefact_scope)

    # Aggregate real incident counts by severity
    severity_breakdown = {level.value: 0 for level in ThreatSeverity}
    incident_pipeline = (
        [{"$match": artefact_scope}, {"$group": {"_id": "$severity", "count": {"$sum": 1}}}]
        if artefact_scope
        else [{"$group": {"_id": "$severity", "count": {"$sum": 1}}}]
    )
    async for row in db[Collections.CONSOLIDATED_INCIDENTS].aggregate(incident_pipeline):
        key = row.get("_id")
        if key in severity_breakdown:
            severity_breakdown[key] = row["count"]

    # Aggregate real submissions by category
    category_breakdown: Dict[str, int] = {}
    submission_pipeline = (
        [{"$match": submission_scope}, {"$group": {"_id": "$category", "count": {"$sum": 1}}}]
        if submission_scope
        else [{"$group": {"_id": "$category", "count": {"$sum": 1}}}]
    )
    async for row in db[Collections.SECURITY_SUBMISSIONS].aggregate(submission_pipeline):
        if row.get("_id"):
            category_breakdown[str(row["_id"])] = row["count"]

    recent_incidents = await (
        db[Collections.CONSOLIDATED_INCIDENTS]
        .find(artefact_scope, {"_id": 0})
        .sort("created_at", -1)
        .limit(5)
        .to_list(length=5)
    )

    critical_high = (
        severity_breakdown[ThreatSeverity.CRITICAL.value]
        + severity_breakdown[ThreatSeverity.HIGH.value]
    )
    medium_low = (
        severity_breakdown[ThreatSeverity.MEDIUM.value]
        + severity_breakdown[ThreatSeverity.LOW.value]
    )

    return DashboardStatsResponse(
        total_submissions=total_submissions,
        total_alerts=total_alerts,
        total_incidents=total_incidents,
        critical_high_incidents=critical_high,
        medium_low_incidents=medium_low,
        informational_incidents=severity_breakdown[ThreatSeverity.INFORMATIONAL.value],
        pending_approvals=pending_approvals,
        total_users=total_users,
        total_reports=total_reports,
        severity_breakdown=severity_breakdown,
        category_breakdown=category_breakdown,
        recent_incidents=recent_incidents,
        generated_at=datetime.now(timezone.utc),
    )


@router.get(
    "/admin/users",
    response_model=PaginatedResponse,
    summary="List registered users (admin only)",
)
async def list_users(
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> PaginatedResponse:
    total = await db[Collections.USERS].count_documents({})
    cursor = (
        db[Collections.USERS]
        .find({}, {"_id": 0, "password_hash": 0})
        .sort("created_at", -1)
        .skip(skip)
        .limit(limit)
    )
    items = await cursor.to_list(length=limit)
    return PaginatedResponse(items=items, total=total, skip=skip, limit=limit)


@router.patch(
    "/admin/users/{user_id}",
    response_model=UserResponse,
    summary="Update a user's active status or role (admin only)",
)
async def update_user(
    user_id: str,
    payload: AdminUserUpdateRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> UserResponse:
    updates: Dict[str, Any] = {}
    if payload.is_active is not None:
        updates["is_active"] = payload.is_active
    if payload.role is not None:
        updates["role"] = payload.role.value
    if not updates:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No update fields provided.",
        )
    if user_id == admin_user["user_id"] and updates.get("is_active") is False:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Administrators cannot deactivate their own account.",
        )

    doc = await db[Collections.USERS].find_one_and_update(
        {"user_id": user_id},
        {"$set": updates},
        return_document=True,
        projection={"_id": 0, "password_hash": 0},
    )
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User '{user_id}' not found.",
        )

    await record_audit_event(
        db,
        actor_id=admin_user["user_id"],
        actor_role=admin_user["role"],
        action="ADMIN_USER_UPDATED",
        resource_type="user",
        resource_id=user_id,
        details=updates,
    )
    return UserResponse(
        user_id=doc["user_id"],
        full_name=doc["full_name"],
        email=doc["email"],
        role=UserRole(doc["role"]),
        is_active=bool(doc.get("is_active", True)),
        created_at=doc["created_at"],
    )


@router.get(
    "/admin/audit-logs",
    response_model=PaginatedResponse,
    summary="Retrieve audit logs (admin only)",
)
async def list_audit_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    action: str | None = Query(None),
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> PaginatedResponse:
    query: Dict[str, Any] = {}
    if action:
        query["action"] = action
    total = await db[Collections.AUDIT_LOGS].count_documents(query)
    cursor = (
        db[Collections.AUDIT_LOGS]
        .find(query, {"_id": 0})
        .sort("timestamp", -1)
        .skip(skip)
        .limit(limit)
    )
    items = await cursor.to_list(length=limit)
    return PaginatedResponse(items=items, total=total, skip=skip, limit=limit)
