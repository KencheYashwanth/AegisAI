"""Persistence & human-in-the-loop governance service for orchestrated investigations."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List

from motor.motor_asyncio import AsyncIOMotorDatabase

from app.core.constants import (
    ApprovalStatus,
    Collections,
    SubmissionStatus,
    ThreatSeverity,
)
from app.core.ownership import owner_fields
from app.services.analysis_persistence import DOMAIN_COLLECTION_MAP
from app.services.audit_service import record_audit_event


def _alert_severity_from_finding(finding: Dict[str, Any]) -> str:
    if not finding.get("is_suspicious"):
        return ThreatSeverity.INFORMATIONAL.value
    hints = {ind.get("severity_hint") for ind in finding.get("indicators", [])}
    strength = finding.get("evidence_strength")
    if "Critical" in hints or (strength == "strong" and finding.get("confidence", 0) >= 0.85):
        return ThreatSeverity.CRITICAL.value
    if "High" in hints or strength == "strong":
        return ThreatSeverity.HIGH.value
    if "Medium" in hints or strength == "moderate":
        return ThreatSeverity.MEDIUM.value
    return ThreatSeverity.LOW.value


async def persist_orchestrated_investigation(
    db: AsyncIOMotorDatabase,
    *,
    current_user: Dict[str, Any],
    result_state: Dict[str, Any],
    input_summary: str,
) -> List[str]:
    """Persist submission, per-agent findings, logs, alerts, incident & pending approvals."""
    now = datetime.now(timezone.utc)
    owner = owner_fields(current_user)
    final = result_state["final_result"]
    sub_id = final["submission_id"]
    incident = result_state.get("consolidated_incident")
    incident_id = incident["incident_id"] if incident else None
    findings = final.get("findings") or []

    # 1. Submission
    sub_status = (
        SubmissionStatus.ESCALATED.value
        if incident_id
        else (SubmissionStatus.BENIGN.value if not final.get("errors") else SubmissionStatus.FAILED.value)
    )
    await db[Collections.SECURITY_SUBMISSIONS].insert_one(
        {
            "submission_id": sub_id,
            "submitted_by": current_user["user_id"],
            "submitted_by_email": current_user["email"],
            "category": final["input_category"],
            "input_summary": input_summary[:300],
            "metadata": {
                "active_agents": final.get("active_agents") or [],
                "incident_id": incident_id,
            },
            "status": sub_status,
            "created_at": now,
        }
    )

    # 2. Agent execution logs
    for agent_name, meta in (final.get("agent_execution_status") or {}).items():
        await db[Collections.AGENT_EXECUTION_LOGS].insert_one(
            {
                "execution_id": f"EXE-{uuid.uuid4().hex[:12].upper()}",
                "submission_id": sub_id,
                "incident_id": incident_id,
                **owner,
                "agent_name": agent_name,
                "status": meta.get("status"),
                "duration_ms": meta.get("duration_ms", 0.0),
                "finding_count": meta.get("finding_count", 0),
                "is_suspicious": meta.get("is_suspicious", False),
                "error": meta.get("error"),
                "started_at": now,
                "finished_at": now,
            }
        )

    # 3. Domain findings & alerts
    for f in findings:
        col_name = DOMAIN_COLLECTION_MAP.get(f["category"])
        if col_name:
            doc = dict(f)
            doc.update(owner)
            doc["created_at"] = now
            await db[col_name].insert_one(doc)
        if f.get("is_suspicious"):
            await db[Collections.ALERTS].insert_one(
                {
                    "alert_id": f"ALT-{uuid.uuid4().hex[:10].upper()}",
                    "submission_id": sub_id,
                    "incident_id": incident_id,
                    **owner,
                    "agent_name": f["agent_name"],
                    "category": f["category"],
                    "severity": _alert_severity_from_finding(f),
                    "title": f"{f['agent_name'].replace('_', ' ').title()}: {f['verdict']}",
                    "summary": f["summary"],
                    "confidence": f["confidence"],
                    "evidence_strength": f["evidence_strength"],
                    "evidence_refs": [f["result_id"]],
                    "status": "open",
                    "created_at": now,
                }
            )

    # 4. Consolidated incident + pending human-in-the-loop approvals
    approval_ids: List[str] = []
    if incident is not None:
        inc_doc = dict(incident)
        inc_doc.update(owner)
        inc_doc["llm_analysis"] = final.get("llm_analysis")
        inc_doc["recommended_actions"] = final.get("recommended_actions") or []
        inc_doc["findings"] = findings
        inc_doc["created_at"] = now
        inc_doc["updated_at"] = now
        await db[Collections.CONSOLIDATED_INCIDENTS].insert_one(inc_doc)

        for action in final.get("recommended_actions") or []:
            approval_id = f"APP-{uuid.uuid4().hex[:10].upper()}"
            approval_ids.append(approval_id)
            await db[Collections.ADMINISTRATOR_APPROVALS].insert_one(
                {
                    "approval_id": approval_id,
                    "incident_id": incident_id,
                    **owner,
                    "proposed_action": action,
                    "status": ApprovalStatus.PENDING.value,
                    "reviewed_by": None,
                    "review_note": None,
                    "execution_result": None,
                    "requested_at": now,
                    "reviewed_at": None,
                }
            )

    await record_audit_event(
        db,
        actor_id=current_user["user_id"],
        actor_role=current_user["role"],
        action="ORCHESTRATED_INVESTIGATION_COMPLETED",
        resource_type="consolidated_incident" if incident_id else "security_submission",
        resource_id=incident_id or sub_id,
        details={
            "submission_id": sub_id,
            "category": final["input_category"],
            "active_agents": final.get("active_agents") or [],
            "correlated": bool((final.get("correlation") or {}).get("correlated")),
            "severity": (final.get("severity") or {}).get("level"),
            "pending_approvals": len(approval_ids),
            "errors_count": len(final.get("errors") or []),
        },
    )
    return approval_ids


def simulate_approved_action(action: Dict[str, Any]) -> Dict[str, Any]:
    """Safe academic-prototype action simulator. NEVER executes destructive OS/network commands."""
    handler = action.get("simulation_handler", "manual_review_log")
    messages = {
        "simulate_block_control": "Simulated block rule queued in academic sandbox (no live firewall modified).",
        "simulate_quarantine_control": "Simulated quarantine control logged (file remains safely isolated in storage/quarantine).",
        "simulate_account_reset": "Simulated credential/MFA reset workflow ticket generated (no live IdP modified).",
        "manual_review_log": "Recorded approved manual investigation task for SOC team follow-up.",
    }
    return {
        "simulated": True,
        "handler": handler,
        "outcome": "executed_simulated",
        "message": messages.get(handler, messages["manual_review_log"]),
        "executed_at": datetime.now(timezone.utc).isoformat(),
    }
