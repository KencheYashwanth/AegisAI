"""Phase 4 API routes: LangGraph investigations, incidents, agent activity & admin approvals."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status
from motor.motor_asyncio import AsyncIOMotorDatabase
from starlette.concurrency import run_in_threadpool

from app.api.deps import get_current_user, get_db, require_admin
from app.core.constants import ApprovalStatus, Collections
from app.core.ownership import assert_can_access, scope_query
from app.core.rate_limit import strict_rate_limit_dependency
from app.llm.analyst import SecurityLLMAnalyst
from app.orchestration.workflow import AegisOrchestrator
from app.schemas.common import PaginatedResponse
from app.schemas.orchestration import (
    ApprovalDecisionRequest,
    CombinedInvestigationInput,
    IncidentStatusUpdateRequest,
    InvestigationResponse,
)
from app.services.audit_service import record_audit_event
from app.services.incident_service import (
    persist_orchestrated_investigation,
    simulate_approved_action,
)

router = APIRouter(tags=["Orchestration, Incidents & Approvals"])

# Shared orchestrator instance wired to Phase 5 Gemini + grounded offline fallback
_llm_analyst = SecurityLLMAnalyst()
orchestrator = AegisOrchestrator(llm_callback=_llm_analyst.analyze_state)


@router.get(
    "/orchestration/graph",
    summary="Inspect the compiled LangGraph workflow topology and Mermaid diagram",
)
async def get_orchestration_graph(
    current_user: Dict[str, Any] = Depends(get_current_user),
) -> Dict[str, Any]:
    return orchestrator.get_architecture_metadata()


@router.post(
    "/investigate",
    response_model=InvestigationResponse,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(strict_rate_limit_dependency)],
    summary="Run stateful LangGraph multi-agent investigation with correlation & severity scoring",
)
async def run_investigation(
    payload: CombinedInvestigationInput,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> InvestigationResponse:
    result_state = await run_in_threadpool(orchestrator.run, payload)
    final = result_state["final_result"]
    summary = payload.title or f"LangGraph investigation ({final['input_category']})"
    approval_ids = await persist_orchestrated_investigation(
        db,
        current_user=current_user,
        result_state=result_state,
        input_summary=summary,
    )
    return InvestigationResponse(
        **final,
        approval_ids=approval_ids,
        completed_at=datetime.now(timezone.utc),
    )


@router.get(
    "/incidents",
    response_model=PaginatedResponse,
    summary="List consolidated security incidents",
)
async def list_incidents(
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
    total = await db[Collections.CONSOLIDATED_INCIDENTS].count_documents(query)
    items = await (
        db[Collections.CONSOLIDATED_INCIDENTS]
        .find(query, {"_id": 0})
        .sort("created_at", -1)
        .skip(skip)
        .limit(limit)
        .to_list(length=limit)
    )
    return PaginatedResponse(items=items, total=total, skip=skip, limit=limit)


@router.get(
    "/incidents/{incident_id}",
    summary="Get full consolidated incident dossier with findings, correlation & approvals",
)
async def get_incident(
    incident_id: str,
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    doc = await db[Collections.CONSOLIDATED_INCIDENTS].find_one(
        {"incident_id": incident_id},
        {"_id": 0},
    )
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    assert_can_access(doc, current_user, resource="incident")
    approvals = await (
        db[Collections.ADMINISTRATOR_APPROVALS]
        .find({"incident_id": incident_id}, {"_id": 0})
        .sort("requested_at", 1)
        .to_list(length=50)
    )
    doc["approvals"] = approvals
    return doc


@router.patch(
    "/incidents/{incident_id}/status",
    summary="Update incident status (admin only)",
)
async def update_incident_status(
    incident_id: str,
    payload: IncidentStatusUpdateRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    now = datetime.now(timezone.utc)
    doc = await db[Collections.CONSOLIDATED_INCIDENTS].find_one_and_update(
        {"incident_id": incident_id},
        {"$set": {"status": payload.status.value, "updated_at": now}},
        return_document=True,
        projection={"_id": 0},
    )
    if not doc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident '{incident_id}' not found.",
        )
    await record_audit_event(
        db,
        actor_id=admin_user["user_id"],
        actor_role=admin_user["role"],
        action="INCIDENT_STATUS_UPDATED",
        resource_type="consolidated_incident",
        resource_id=incident_id,
        details={"status": payload.status.value, "note": payload.note},
    )
    return doc


@router.get(
    "/agents/activity",
    summary="Get execution summary & latest status across all 4 specialized agents",
)
async def get_agent_activity(
    current_user: Dict[str, Any] = Depends(get_current_user),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    agent_defs = [
        ("network_agent", orchestrator.network_agent._model is not None),
        ("phishing_agent", orchestrator.phishing_agent._url_model is not None or orchestrator.phishing_agent._email_model is not None),
        ("malware_agent", orchestrator.malware_agent._model is not None),
        ("user_behavior_agent", orchestrator.user_behavior_agent._model is not None),
    ]
    agents_summary = []
    for name, ml_loaded in agent_defs:
        base_q = scope_query(current_user, {"agent_name": name})
        total_runs = await db[Collections.AGENT_EXECUTION_LOGS].count_documents(base_q)
        completed_runs = await db[Collections.AGENT_EXECUTION_LOGS].count_documents(
            {**base_q, "status": "completed"}
        )
        failed_runs = await db[Collections.AGENT_EXECUTION_LOGS].count_documents(
            {**base_q, "status": "failed"}
        )
        skipped_runs = await db[Collections.AGENT_EXECUTION_LOGS].count_documents(
            {**base_q, "status": "skipped"}
        )
        latest = await db[Collections.AGENT_EXECUTION_LOGS].find_one(
            base_q,
            {"_id": 0},
            sort=[("started_at", -1)],
        )
        agents_summary.append(
            {
                "agent_name": name,
                "detection_mode": "hybrid_ml_and_rules" if ml_loaded else "rule_based_baseline",
                "total_logs": total_runs,
                "completed_runs": completed_runs,
                "failed_runs": failed_runs,
                "skipped_runs": skipped_runs,
                "latest_execution": latest,
            }
        )
    return {"agents": agents_summary, "generated_at": datetime.now(timezone.utc)}


@router.get(
    "/admin/approvals",
    response_model=PaginatedResponse,
    summary="List administrator response approval requests (admin only)",
)
async def list_approvals(
    status_filter: Optional[str] = Query(default=None, alias="status"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> PaginatedResponse:
    query: Dict[str, Any] = {}
    if status_filter:
        query["status"] = status_filter
    total = await db[Collections.ADMINISTRATOR_APPROVALS].count_documents(query)
    items = await (
        db[Collections.ADMINISTRATOR_APPROVALS]
        .find(query, {"_id": 0})
        .sort("requested_at", -1)
        .skip(skip)
        .limit(limit)
        .to_list(length=limit)
    )
    return PaginatedResponse(items=items, total=total, skip=skip, limit=limit)


@router.post(
    "/admin/approvals/{approval_id}/approve",
    summary="Approve a recommended action and run safe simulated handler (admin only)",
)
async def approve_action(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    existing = await db[Collections.ADMINISTRATOR_APPROVALS].find_one(
        {"approval_id": approval_id}, {"_id": 0}
    )
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval record not found.")
    if existing["status"] != ApprovalStatus.PENDING.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval '{approval_id}' was already decided ({existing['status']}).",
        )

    sim_result = simulate_approved_action(existing.get("proposed_action") or {})
    now = datetime.now(timezone.utc)
    updated = await db[Collections.ADMINISTRATOR_APPROVALS].find_one_and_update(
        {"approval_id": approval_id},
        {
            "$set": {
                "status": ApprovalStatus.EXECUTED_SIMULATED.value,
                "reviewed_by": admin_user["user_id"],
                "review_note": payload.review_note,
                "execution_result": sim_result,
                "reviewed_at": now,
            }
        },
        return_document=True,
        projection={"_id": 0},
    )
    await record_audit_event(
        db,
        actor_id=admin_user["user_id"],
        actor_role=admin_user["role"],
        action="RESPONSE_ACTION_APPROVED_SIMULATED",
        resource_type="administrator_approval",
        resource_id=approval_id,
        details={"incident_id": existing["incident_id"], "simulation": sim_result},
    )
    return updated


@router.post(
    "/admin/approvals/{approval_id}/reject",
    summary="Reject a recommended action and record audit decision (admin only)",
)
async def reject_action(
    approval_id: str,
    payload: ApprovalDecisionRequest,
    admin_user: Dict[str, Any] = Depends(require_admin),
    db: AsyncIOMotorDatabase = Depends(get_db),
) -> Dict[str, Any]:
    existing = await db[Collections.ADMINISTRATOR_APPROVALS].find_one(
        {"approval_id": approval_id}, {"_id": 0}
    )
    if not existing:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Approval record not found.")
    if existing["status"] != ApprovalStatus.PENDING.value:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Approval '{approval_id}' was already decided ({existing['status']}).",
        )

    now = datetime.now(timezone.utc)
    updated = await db[Collections.ADMINISTRATOR_APPROVALS].find_one_and_update(
        {"approval_id": approval_id},
        {
            "$set": {
                "status": ApprovalStatus.REJECTED.value,
                "reviewed_by": admin_user["user_id"],
                "review_note": payload.review_note,
                "execution_result": {"simulated": False, "outcome": "rejected"},
                "reviewed_at": now,
            }
        },
        return_document=True,
        projection={"_id": 0},
    )
    await record_audit_event(
        db,
        actor_id=admin_user["user_id"],
        actor_role=admin_user["role"],
        action="RESPONSE_ACTION_REJECTED",
        resource_type="administrator_approval",
        resource_id=approval_id,
        details={"incident_id": existing["incident_id"], "review_note": payload.review_note},
    )
    return updated
