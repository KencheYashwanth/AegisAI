"""Shared persistence helpers for saving agent analysis outputs and alerts."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from motor.motor_asyncio import AsyncIOMotorDatabase

from app.core.constants import (
    AgentExecutionStatus,
    Collections,
    SubmissionStatus,
    ThreatSeverity,
)
from app.core.ownership import owner_fields
from app.schemas.agents import AgentFinding
from app.services.audit_service import record_audit_event

DOMAIN_COLLECTION_MAP = {
    "network": Collections.NETWORK_RESULTS,
    "url": Collections.PHISHING_RESULTS,
    "email": Collections.PHISHING_RESULTS,
    "malware_file": Collections.MALWARE_RESULTS,
    "user_behavior": Collections.USER_ACTIVITY_RESULTS,
}


def _hint_severity_from_finding(finding: AgentFinding) -> str:
    """Quick single-agent alert severity hint (consolidated scoring happens in Phase 4)."""
    if not finding.is_suspicious:
        return ThreatSeverity.INFORMATIONAL.value
    hints = {ind.severity_hint for ind in finding.indicators}
    if "Critical" in hints or (finding.evidence_strength == "strong" and finding.confidence >= 0.85):
        return ThreatSeverity.CRITICAL.value
    if "High" in hints or finding.evidence_strength == "strong":
        return ThreatSeverity.HIGH.value
    if "Medium" in hints or finding.evidence_strength == "moderate":
        return ThreatSeverity.MEDIUM.value
    return ThreatSeverity.LOW.value


async def persist_single_agent_result(
    db: AsyncIOMotorDatabase,
    *,
    current_user: Dict[str, Any],
    category: str,
    input_summary: str,
    raw_metadata: Dict[str, Any],
    finding: AgentFinding,
) -> Optional[Dict[str, Any]]:
    """Save submission, execution log, domain result, optional alert, and audit event."""
    now = datetime.now(timezone.utc)
    owner = owner_fields(current_user)
    submission_status = (
        SubmissionStatus.ANALYZED.value if finding.is_suspicious else SubmissionStatus.BENIGN.value
    )

    await db[Collections.SECURITY_SUBMISSIONS].insert_one(
        {
            "submission_id": finding.submission_id,
            "submitted_by": current_user["user_id"],
            "submitted_by_email": current_user["email"],
            "category": category,
            "input_summary": input_summary[:300],
            "metadata": raw_metadata,
            "status": submission_status,
            "created_at": now,
        }
    )

    target_collection = DOMAIN_COLLECTION_MAP[category]
    finding_doc = finding.model_dump(mode="json")
    finding_doc.update(owner)
    finding_doc["created_at"] = now
    await db[target_collection].insert_one(finding_doc)

    await db[Collections.AGENT_EXECUTION_LOGS].insert_one(
        {
            "execution_id": f"EXE-{uuid.uuid4().hex[:12].upper()}",
            "submission_id": finding.submission_id,
            **owner,
            "agent_name": finding.agent_name,
            "status": AgentExecutionStatus.COMPLETED.value,
            "duration_ms": finding.duration_ms,
            "error": None,
            "is_suspicious": finding.is_suspicious,
            "detection_mode": finding.detection_mode,
            "started_at": now,
            "finished_at": now,
        }
    )

    alert_doc: Optional[Dict[str, Any]] = None
    if finding.is_suspicious:
        alert_doc = {
            "alert_id": f"ALT-{uuid.uuid4().hex[:10].upper()}",
            "submission_id": finding.submission_id,
            **owner,
            "agent_name": finding.agent_name,
            "category": category,
            "severity": _hint_severity_from_finding(finding),
            "title": f"{finding.agent_name.replace('_', ' ').title()}: {finding.verdict}",
            "summary": finding.summary,
            "confidence": finding.confidence,
            "evidence_strength": finding.evidence_strength,
            "evidence_refs": [finding.result_id],
            "status": "open",
            "incident_id": None,
            "created_at": now,
        }
        await db[Collections.ALERTS].insert_one(dict(alert_doc))

    await record_audit_event(
        db,
        actor_id=current_user["user_id"],
        actor_role=current_user["role"],
        action="SECURITY_ANALYSIS_COMPLETED",
        resource_type="security_submission",
        resource_id=finding.submission_id,
        details={
            "category": category,
            "agent_name": finding.agent_name,
            "verdict": finding.verdict,
            "detection_mode": finding.detection_mode,
            "alert_created": alert_doc is not None,
        },
    )
    return alert_doc
