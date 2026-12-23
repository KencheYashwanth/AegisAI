from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field


class MitigationStep(BaseModel):
    priority: Literal["Immediate", "High", "Medium", "Low"]
    action: str
    rationale: str
    requires_admin_approval: bool = True


class LLMAnalystContent(BaseModel):
    """Strict structured JSON schema required from both Gemini and offline fallback."""

    executive_summary: str
    threat_explanation: str
    why_suspicious: List[str] = Field(default_factory=list)
    detected_facts: List[str] = Field(default_factory=list)
    assumptions_and_uncertainties: List[str] = Field(default_factory=list)
    correlated_narrative: str
    severity_context: str
    recommended_mitigations: List[MitigationStep] = Field(default_factory=list)


class LLMAnalystReport(LLMAnalystContent):
    provider_mode: Literal["gemini_live", "offline_evidence_fallback"]
    model_name: str
    prompt_version: str = "v1.1"
    fallback_reason: Optional[str] = None
    safety_notice: str = (
        "Explanation generated strictly from supplied detection evidence. "
        "This analyst does not execute response actions or replace ML/rule detection."
    )
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class LLMStatusResponse(BaseModel):
    configured_provider: str
    configured_model: str
    api_key_present: bool
    live_mode_ready: bool
    fallback_available: bool = True


class SecurityReportCreateRequest(BaseModel):
    incident_id: str = Field(..., min_length=3, max_length=64)
    format: Literal["json", "markdown"] = "markdown"


class SecurityReportResponse(BaseModel):
    report_id: str
    incident_id: str
    generated_by: str
    format: Literal["json", "markdown"]
    title: str
    content: Any
    created_at: datetime
