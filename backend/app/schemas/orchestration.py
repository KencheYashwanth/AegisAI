from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field

from app.core.constants import ApprovalStatus, IncidentStatus, ThreatSeverity
from app.schemas.agents import (
    AgentFinding,
    EmailAnalysisInput,
    NetworkFlowInput,
    UrlAnalysisInput,
    UserBehaviorAnalysisInput,
)


class MalwareBase64Input(BaseModel):
    """Inline static-analysis payload for combined investigations (never executed)."""

    filename: str = Field(..., min_length=1, max_length=255)
    content_base64: str = Field(..., min_length=1)
    declared_mime: Optional[str] = "application/octet-stream"
    account_id: Optional[str] = None
    timestamp: Optional[str] = None


class CombinedInvestigationInput(BaseModel):
    """Accepts one or more security domains for LangGraph conditional routing."""

    title: Optional[str] = Field(default=None, max_length=200)
    context_notes: Optional[str] = Field(default=None, max_length=1000)
    network_flow: Optional[NetworkFlowInput] = None
    url_input: Optional[UrlAnalysisInput] = None
    email_input: Optional[EmailAnalysisInput] = None
    malware_input: Optional[MalwareBase64Input] = None
    user_behavior: Optional[UserBehaviorAnalysisInput] = None
    correlation_time_window_minutes: Optional[int] = Field(default=None, ge=1, le=10080)
    correlation_threshold: Optional[float] = Field(default=None, ge=0.1, le=1.0)


class CorrelationMatch(BaseModel):
    rule_id: str
    description: str
    matched_agents: List[str]
    shared_entity_type: str
    shared_values: List[str]
    score_contribution: float = Field(..., ge=0.0, le=1.0)


class CorrelationResult(BaseModel):
    correlated: bool
    correlation_score: float = Field(..., ge=0.0, le=1.0)
    threshold: float = Field(..., ge=0.0, le=1.0)
    time_window_minutes: int
    suspicious_domain_count: int
    matches: List[CorrelationMatch] = Field(default_factory=list)
    shared_entities_summary: Dict[str, List[str]] = Field(default_factory=dict)
    unrelated_reason: Optional[str] = None
    summary: str


class SeverityAssessment(BaseModel):
    level: ThreatSeverity
    numeric_score: int = Field(..., ge=0, le=100)
    # Strictly separate per-agent signals from consolidated incident severity
    agent_confidences: Dict[str, float] = Field(default_factory=dict)
    agent_evidence_strengths: Dict[str, str] = Field(default_factory=dict)
    correlation_bonus: int = 0
    suspicious_domain_count: int = 0
    reasons: List[str] = Field(default_factory=list)


class RecommendedActionItem(BaseModel):
    action_id: str
    title: str
    description: str
    priority: Literal["Low", "Medium", "High", "Critical"]
    source: str
    requires_admin_approval: bool = True
    simulation_handler: str = "manual_review_log"


class InvestigationResponse(BaseModel):
    submission_id: str
    incident_id: Optional[str] = None
    input_category: str
    status: str
    active_agents: List[str] = Field(default_factory=list)
    agent_execution_status: Dict[str, Dict[str, Any]] = Field(default_factory=dict)
    findings: List[AgentFinding] = Field(default_factory=list)
    correlation: CorrelationResult
    severity: SeverityAssessment
    llm_analysis: Optional[Dict[str, Any]] = None
    recommended_actions: List[RecommendedActionItem] = Field(default_factory=list)
    approval_ids: List[str] = Field(default_factory=list)
    errors: List[str] = Field(default_factory=list)
    completed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class IncidentStatusUpdateRequest(BaseModel):
    status: IncidentStatus
    note: Optional[str] = Field(default=None, max_length=500)


class ApprovalDecisionRequest(BaseModel):
    review_note: Optional[str] = Field(default=None, max_length=500)
    status: Optional[ApprovalStatus] = None
