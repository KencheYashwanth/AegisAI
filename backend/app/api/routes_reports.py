"""Phase 5 API routes: LLM analyst status, regeneration & downloadable security reports."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timezone
from typing import Any, Dict

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.responses import Response
from motor.motor_asyncio import AsyncIOMotorDatabase
from starlette.concurrency import run_in_threadpool

from app.api.deps import get_current_user, get_db, require_admin
from app.api.routes_investigations import orchestrator
from app.core.constants import Collections
from app.core.ownership import assert_can_access, owner_fields, scope_query
from app.llm.analyst import SecurityLLMAnalyst
from app.reports.generator import build_json_report, build_markdown_report
from app.schemas.common import PaginatedResponse
from app.schemas.llm_and_reports import (
    LLMStatusResponse,
    SecurityReportCreateRequest,
    SecurityReportResponse,
)
from app.services.audit_service import record_audit_event

router = APIRouter(tags=["LLM Analyst & Security Reports"])

llm_analyst = SecurityLLMAnalyst()


@router.get(
    "/llm/status",
    response_model=LLMStatusResponse,
    summary="Check configured LLM analyst mode without exposing any API key",
)
async def get_llm_status(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> LLMStatusResponse:
    return llm_analyst.get_status()


@router.post(
    "/incidents/{incident_id}/regenerate-analysis",
    summary="Re-run the evidence-grounded LLM analyst for an existing incident (admin only)",
)
async def regenerate_incident_analysis(
    incident_id: str,
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    incident = await db[Collections.CONSOLIDATED_INCIDENTS].find_one(
        {"incident_id": incident_id}, {"_id": 0}
    )
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )

    findings = incident.get("findings") or []
    synthetic_state = {
        "submission_id": (incident.get("submission_ids") or ["unknown"])[0],
        "input_category": (incident.get("categories") or ["combined"])[0],
        "consolidated_incident": incident,
        "severity_assessment": incident.get("severity_breakdown") or {},
        "correlation_results": incident.get("correlation_details") or {},
        "network_findings": [f for f in findings if f.get("agent_name") == "network_agent"],
        "phishing_findings": [f for f in findings if f.get("agent_name") == "phishing_agent"],
        "malware_findings": [f for f in findings if f.get("agent_name") == "malware_agent"],
        "user_behavior_findings": [f for f in findings if f.get("agent_name") == "user_behavior_agent"],
        "errors": [],
    }
    llm_output = await run_in_threadpool(llm_analyst.analyze_state, synthetic_state)
    now = datetime.now(timezone.utc)
    await db[Collections.CONSOLIDATED_INCIDENTS].update_one(
        {"incident_id": incident_id},
        {"$set": {"llm_analysis": llm_output, "updated_at": now}},
    )
    await record_audit_event(
        db,
        actor_id=admin_user["user_id"],
        actor_role=admin_user["role"],
        action="LLM_ANALYSIS_REGENERATED",
        resource_type="consolidated_incident",
        resource_id=incident_id,
        details={"provider_mode": llm_output.get("provider_mode")},
    )
    return {"incident_id": incident_id, "llm_analysis": llm_output}


@router.post(
    "/reports",
    response_model=SecurityReportResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Generate and persist a downloadable JSON or Markdown security report for an incident",
)
async def create_report(
    payload: SecurityReportCreateRequest,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> SecurityReportResponse:
    incident = await db[Collections.CONSOLIDATED_INCIDENTS].find_one(
        {"incident_id": payload.incident_id}, {"_id": 0}
    )
    if not incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{payload.incident_id}' not found.",
        )
    assert_can_access(incident, current_user, resource="incident")

    approvals = await (
        db[Collections.ADMINISTRATOR_APPROVALS]
        .find({"incident_id": payload.incident_id}, {"_id": 0})
        .sort("requested_at", 1)
        .to_list(length=100)
    )

    content = (
        build_markdown_report(incident, approvals)
        if payload.format == "markdown"
        else build_json_report(incident, approvals)
    )
    now = datetime.now(timezone.utc)
    report_id = f"REP-{uuid.uuid4().hex[:10].upper()}"
    doc = {
        "report_id": report_id,
        "incident_id": payload.incident_id,
        "generated_by": current_user["user_id"],
        **owner_fields(current_user),
        "format": payload.format,
        "title": f"Security Report: {incident.get('title', payload.incident_id)}",
        "content": content,
        "created_at": now,
    }
    await db[Collections.SECURITY_REPORTS].insert_one(doc)
    await record_audit_event(
        db,
        actor_id=current_user["user_id"],
        actor_role=current_user["role"],
        action="SECURITY_REPORT_GENERATED",
        resource_type="security_report",
        resource_id=report_id,
        details={"incident_id": payload.incident_id, "format": payload.format},
    )
    return SecurityReportResponse(**{k: v for k, v in doc.items() if k != "_id"})


@router.get(
    "/reports",
    response_model=PaginatedResponse,
    summary="List generated security reports",
)
async def list_reports(
    skip: int = Query(0, ge=0),
    limit: int = Query(25, ge=1, le=100),
    incident_id: str | None = Query(default=None),
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> PaginatedResponse:
    query: Dict[str, Any] = scope_query(current_user)
    if incident_id:
        query["incident_id"] = incident_id
    total = await db[Collections.SECURITY_REPORTS].count_documents(query)
    items = await (
        db[Collections.SECURITY_REPORTS]
        .find(query, {"_id": 0})
        .sort("created_at", -1)
        .skip(skip)
        .limit(limit)
        .to_list(length=limit)
    )
    return PaginatedResponse(items=items, total=total, skip=skip, limit=limit)


@router.get(
    "/reports/{report_id}",
    summary="Fetch a generated security report record",
)
async def get_report(
    report_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    doc = await db[Collections.SECURITY_REPORTS].find_one({"report_id": report_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    assert_can_access(doc, current_user, resource="report")
    return doc


@router.get(
    "/reports/{report_id}/download",
    summary="Download a generated security report as .md or .json attachment",
)
async def download_report(
    report_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Response:
    doc = await db[Collections.SECURITY_REPORTS].find_one({"report_id": report_id}, {"_id": 0})
    if not doc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found.")
    assert_can_access(doc, current_user, resource="report")

    if doc["format"] == "markdown":
        body = str(doc["content"])
        media_type = "text/markdown; charset=utf-8"
        filename = f"AegisAI_{report_id}.md"
    else:
        body = json.dumps(doc["content"], indent=2, default=str)
        media_type = "application/json; charset=utf-8"
        filename = f"AegisAI_{report_id}.json"

    return Response(
        content=body,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
