import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from motor.motor_asyncio import AsyncIOMotorDatabase

from app.api.deps import get_current_user, get_db
from app.core.constants import Collections, SubmissionStatus, UserRole
from app.schemas.common import PaginatedResponse
from app.schemas.security import SecuritySubmissionCreate, SecuritySubmissionResponse
from app.services.audit_service import record_audit_event

router = APIRouter(prefix="/submissions", tags=["Security Submissions"])


@router.post(
    "",
    response_model=SecuritySubmissionResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new security submission record (pipeline wired in Phases 3-4)",
)
async def create_submission(
    payload: SecuritySubmissionCreate,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> SecuritySubmissionResponse:
    now = datetime.now(timezone.utc)
    submission_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
    doc = {
        "submission_id": submission_id,
        "submitted_by": current_user["user_id"],
        "submitted_by_email": current_user["email"],
        "category": payload.category.value,
        "input_summary": payload.input_summary.strip(),
        "payload": payload.payload,
        "metadata": payload.metadata,
        "status": SubmissionStatus.RECEIVED.value,
        "created_at": now,
    }
    await db[Collections.SECURITY_SUBMISSIONS].insert_one(doc)
    await record_audit_event(
        db,
        actor_id=current_user["user_id"],
        actor_role=current_user["role"],
        action="SUBMISSION_CREATED",
        resource_type="security_submission",
        resource_id=submission_id,
        details={"category": payload.category.value},
    )
    return SecuritySubmissionResponse(
        submission_id=submission_id,
        submitted_by=doc["submitted_by"],
        submitted_by_email=doc["submitted_by_email"],
        category=payload.category,
        input_summary=doc["input_summary"],
        metadata=doc["metadata"],
        status=SubmissionStatus.RECEIVED,
        created_at=now,
    )


@router.get(
    "",
    response_model=PaginatedResponse,
    summary="List security submissions (admins see all; users see their own)",
)
async def list_submissions(
    skip: int = Query(0, ge=0),
    limit: int = Query(20, ge=1, le=100),
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> PaginatedResponse:
    query: Dict[str, Any] = {}
    if current_user.get("role") != UserRole.ADMIN.value:
        query["submitted_by"] = current_user["user_id"]

    total = await db[Collections.SECURITY_SUBMISSIONS].count_documents(query)
    cursor = (
        db[Collections.SECURITY_SUBMISSIONS]
        .find(query, {"_id": 0})
        .sort("created_at", -1)
        .skip(skip)
        .limit(limit)
    )
    items = await cursor.to_list(length=limit)
    return PaginatedResponse(items=items, total=total, skip=skip, limit=limit)


@router.get(
    "/{submission_id}",
    summary="Get a single security submission by ID",
)
async def get_submission(
    submission_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    doc = await db[Collections.SECURITY_SUBMISSIONS].find_one(
        {"submission_id": submission_id},
        {"_id": 0},
    )
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Submission '{submission_id}' not found.",
        )
    if (
        current_user.get("role") != UserRole.ADMIN.value
        and doc.get("submitted_by") != current_user["user_id"]
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have permission to view this submission.",
        )
    return doc
