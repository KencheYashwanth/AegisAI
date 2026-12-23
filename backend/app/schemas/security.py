from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

from app.core.constants import InputCategory, SubmissionStatus


class SecuritySubmissionCreate(BaseModel):
    category: InputCategory
    input_summary: str = Field(..., min_length=3, max_length=300)
    payload: Dict[str, Any] = Field(default_factory=dict)
    metadata: Dict[str, Any] = Field(default_factory=dict)


class SecuritySubmissionResponse(BaseModel):
    submission_id: str
    submitted_by: str
    submitted_by_email: str
    category: InputCategory
    input_summary: str
    metadata: Dict[str, Any] = Field(default_factory=dict)
    status: SubmissionStatus
    created_at: datetime


class DashboardStatsResponse(BaseModel):
    total_submissions: int
    total_alerts: int
    total_incidents: int
    critical_high_incidents: int
    medium_low_incidents: int
    informational_incidents: int
    pending_approvals: int
    total_users: int
    total_reports: int
    severity_breakdown: Dict[str, int]
    category_breakdown: Dict[str, int]
    recent_incidents: List[Dict[str, Any]]
    generated_at: datetime
