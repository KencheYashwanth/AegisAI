"""Phase 3 REST endpoints for invoking each specialized detection agent directly.

In Phase 4, these endpoints will seamlessly support orchestration via LangGraph
and cross-domain correlation into consolidated incidents.
"""

from __future__ import annotations

import uuid
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from starlette.concurrency import run_in_threadpool

from app.agents.malware_agent.agent import MalwareIndicatorAgent
from app.agents.network_agent.agent import NetworkThreatAgent
from app.agents.phishing_agent.agent import PhishingDetectionAgent
from app.agents.user_behavior_agent.agent import UserBehaviorAgent
from app.api.deps import get_current_user, get_db
from app.core.config import get_settings
from app.core.constants import ALLOWED_UPLOAD_EXTENSIONS, Collections, InputCategory
from app.core.ownership import scope_query
from app.core.rate_limit import rate_limit_dependency
from app.schemas.agents import (
    AgentFinding,
    EmailAnalysisInput,
    NetworkFlowInput,
    UrlAnalysisInput,
    UserBehaviorAnalysisInput,
)
from app.schemas.common import PaginatedResponse
from app.services.analysis_persistence import persist_single_agent_result

router = APIRouter(tags=["Specialized Detection Agents"])

# Singleton agent instances (load optional joblib artifacts once at startup/import)
network_agent = NetworkThreatAgent()
phishing_agent = PhishingDetectionAgent()
malware_agent = MalwareIndicatorAgent()
user_behavior_agent = UserBehaviorAgent()


@router.post(
    "/analyze/network",
    response_model=AgentFinding,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Analyze network flow telemetry using Agent 1 (Network Threat Agent)",
)
async def analyze_network(
    payload: NetworkFlowInput,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> AgentFinding:
    sub_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
    finding = await run_in_threadpool(network_agent.analyze, payload, submission_id=sub_id)
    await persist_single_agent_result(
        db,
        current_user=current_user,
        category=InputCategory.NETWORK.value,
        input_summary=f"Network flow {payload.src_ip}:{payload.src_port} -> {payload.dst_ip}:{payload.dst_port}",
        raw_metadata={"protocol": payload.protocol, "hostname": payload.hostname},
        finding=finding,
    )
    return finding


@router.post(
    "/analyze/url",
    response_model=AgentFinding,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Passively analyze a suspicious URL using Agent 2 (Phishing Agent)",
)
async def analyze_url(
    payload: UrlAnalysisInput,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> AgentFinding:
    sub_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
    finding = await run_in_threadpool(phishing_agent.analyze_url, payload, submission_id=sub_id)
    await persist_single_agent_result(
        db,
        current_user=current_user,
        category=InputCategory.URL.value,
        input_summary=f"URL check: {payload.url[:200]}",
        raw_metadata={"source_context": payload.source_context},
        finding=finding,
    )
    return finding


@router.post(
    "/analyze/email",
    response_model=AgentFinding,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Analyze suspicious email content using Agent 2 (Phishing Agent)",
)
async def analyze_email(
    payload: EmailAnalysisInput,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> AgentFinding:
    sub_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
    finding = await run_in_threadpool(phishing_agent.analyze_email, payload, submission_id=sub_id)
    await persist_single_agent_result(
        db,
        current_user=current_user,
        category=InputCategory.EMAIL.value,
        input_summary=f"Email from {payload.sender}: {payload.subject[:120]}",
        raw_metadata={"attachment_count": len(payload.attachments)},
        finding=finding,
    )
    return finding


@router.post(
    "/analyze/malware",
    response_model=AgentFinding,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Safely perform static-only analysis on an uploaded file (NEVER executes)",
)
async def analyze_malware_file(
    file: UploadFile = File(...),
    account_id: Optional[str] = Form(default=None),
    timestamp: Optional[str] = Form(default=None),
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> AgentFinding:
    settings = get_settings()
    safe_name = Path(file.filename or "uploaded_sample.bin").name
    ext = Path(safe_name.lower()).suffix
    if ext and ext not in ALLOWED_UPLOAD_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"File extension '{ext}' is not supported for static analysis.",
        )

    content = await file.read(settings.MAX_UPLOAD_SIZE_BYTES + 1)
    if len(content) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty.",
        )
    if len(content) > settings.MAX_UPLOAD_SIZE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.MAX_UPLOAD_SIZE_BYTES} bytes.",
        )

    sub_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
    finding = await run_in_threadpool(
        malware_agent.analyze_bytes,
        filename=safe_name,
        content=content,
        declared_mime=file.content_type,
        submission_id=sub_id,
        account_id=account_id,
        timestamp=timestamp,
        save_to_quarantine=True,
    )
    await persist_single_agent_result(
        db,
        current_user=current_user,
        category=InputCategory.MALWARE_FILE.value,
        input_summary=f"Static file scan: {safe_name} ({len(content)} bytes)",
        raw_metadata={"declared_mime": file.content_type, "size_bytes": len(content)},
        finding=finding,
    )
    return finding


@router.post(
    "/analyze/user-behavior",
    response_model=AgentFinding,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_dependency)],
    summary="Analyze user activity logs for anomalies using Agent 4 (User Behaviour Agent)",
)
async def analyze_user_behavior(
    payload: UserBehaviorAnalysisInput,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> AgentFinding:
    sub_id = f"SUB-{uuid.uuid4().hex[:12].upper()}"
    finding = await run_in_threadpool(user_behavior_agent.analyze, payload, submission_id=sub_id)
    await persist_single_agent_result(
        db,
        current_user=current_user,
        category=InputCategory.USER_BEHAVIOR.value,
        input_summary=f"User activity batch for '{payload.account_id}' ({len(payload.events)} events)",
        raw_metadata={"event_count": len(payload.events), "account_id": payload.account_id},
        finding=finding,
    )
    return finding


@router.get(
    "/alerts",
    response_model=PaginatedResponse,
    summary="List security alerts persisted by detection agents",
)
async def list_alerts(
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    severity: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> PaginatedResponse:
    query: Dict[str, Any] = scope_query(current_user)
    if severity:
        query["severity"] = severity
    if status_filter:
        query["status"] = status_filter
    total = await db[Collections.ALERTS].count_documents(query)
    items = await (
        db[Collections.ALERTS]
        .find(query, {"_id": 0})
        .sort("created_at", -1)
        .skip(skip)
        .limit(limit)
        .to_list(length=limit)
    )
    return PaginatedResponse(items=items, total=total, skip=skip, limit=limit)
