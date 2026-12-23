from datetime import datetime, timezone
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, Field, field_validator


class EvidenceIndicator(BaseModel):
    code: str
    description: str
    severity_hint: Literal["Informational", "Low", "Medium", "High", "Critical"]
    source: Literal["rule", "ml"] = "rule"
    weight: float = Field(default=0.1, ge=0.0, le=1.0)
    value: Any = None


class CorrelationEntities(BaseModel):
    """Extracted observables used by Phase 4 cross-domain correlation."""

    ips: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    emails: List[str] = Field(default_factory=list)
    file_hashes: List[str] = Field(default_factory=list)
    account_ids: List[str] = Field(default_factory=list)
    hostnames: List[str] = Field(default_factory=list)
    timestamps: List[str] = Field(default_factory=list)


class MLPredictionInfo(BaseModel):
    model_name: str
    model_type: str
    predicted_label: str
    malicious_probability: Optional[float] = Field(default=None, ge=0.0, le=1.0)
    anomaly_score: Optional[float] = None
    metadata: Dict[str, Any] = Field(default_factory=dict)


class AgentFinding(BaseModel):
    """Uniform structured output returned by every AegisAI detection agent."""

    result_id: str
    submission_id: str
    agent_name: str
    category: str
    is_suspicious: bool
    verdict: Literal["benign", "suspicious", "high_risk_indicator"]
    # Kept strictly separate from consolidated incident severity (Section 6)
    confidence: float = Field(..., ge=0.0, le=1.0)
    evidence_strength: Literal["none", "weak", "moderate", "strong"]
    detection_mode: Literal["rule_based_baseline", "hybrid_ml_and_rules", "ml_only"]
    indicators: List[EvidenceIndicator] = Field(default_factory=list)
    extracted_features: Dict[str, Any] = Field(default_factory=dict)
    ml_prediction: Optional[MLPredictionInfo] = None
    entities: CorrelationEntities = Field(default_factory=CorrelationEntities)
    summary: str
    recommended_actions: List[str] = Field(default_factory=list)
    limitations: List[str] = Field(default_factory=list)
    analyzed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    duration_ms: float = 0.0


# --- Input Schemas for Each Detection Domain ---


class NetworkFlowInput(BaseModel):
    src_ip: str = Field(..., min_length=3, max_length=64)
    dst_ip: str = Field(..., min_length=3, max_length=64)
    src_port: int = Field(..., ge=0, le=65535)
    dst_port: int = Field(..., ge=0, le=65535)
    protocol: str = Field(default="TCP", min_length=1, max_length=16)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    packets_sent: int = Field(default=0, ge=0)
    packets_received: int = Field(default=0, ge=0)
    bytes_sent: int = Field(default=0, ge=0)
    bytes_received: int = Field(default=0, ge=0)
    tcp_flags: Optional[str] = Field(default=None, max_length=32)
    connection_count_window: int = Field(default=1, ge=1)
    failed_connections: int = Field(default=0, ge=0)
    distinct_dst_ports: int = Field(default=1, ge=1)
    timestamp: Optional[str] = None
    hostname: Optional[str] = None
    account_id: Optional[str] = None
    notes: Optional[str] = Field(default=None, max_length=500)


class UrlAnalysisInput(BaseModel):
    url: str = Field(..., min_length=4, max_length=2048)
    source_context: Optional[str] = Field(default=None, max_length=300)
    sender_email: Optional[str] = Field(default=None, max_length=254)
    account_id: Optional[str] = Field(default=None, max_length=128)
    timestamp: Optional[str] = None

    @field_validator("url")
    @classmethod
    def strip_url(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("URL cannot be blank.")
        return cleaned


class EmailAnalysisInput(BaseModel):
    sender: str = Field(..., min_length=3, max_length=254)
    recipient: Optional[str] = Field(default=None, max_length=254)
    reply_to: Optional[str] = Field(default=None, max_length=254)
    subject: str = Field(default="", max_length=500)
    body: str = Field(..., min_length=1, max_length=50000)
    urls: List[str] = Field(default_factory=list)
    attachments: List[str] = Field(default_factory=list)
    headers: Dict[str, str] = Field(default_factory=dict)
    account_id: Optional[str] = Field(default=None, max_length=128)
    timestamp: Optional[str] = None


class UserBehaviorEvent(BaseModel):
    account_id: str = Field(..., min_length=1, max_length=128)
    event_type: str = Field(default="login", max_length=64)
    timestamp: str
    source_ip: Optional[str] = Field(default=None, max_length=64)
    location: Optional[str] = Field(default=None, max_length=128)
    device_id: Optional[str] = Field(default=None, max_length=128)
    hostname: Optional[str] = Field(default=None, max_length=128)
    success: bool = True
    privilege_level: Optional[str] = Field(default="standard", max_length=32)
    resource_accessed: Optional[str] = Field(default=None, max_length=256)
    bytes_transferred: int = Field(default=0, ge=0)
    failed_attempts_last_hour: int = Field(default=0, ge=0)


class UserBehaviorBaseline(BaseModel):
    typical_locations: List[str] = Field(default_factory=list)
    known_ips: List[str] = Field(default_factory=list)
    known_devices: List[str] = Field(default_factory=list)
    typical_hours_utc: List[int] = Field(default_factory=lambda: list(range(7, 20)))
    avg_events_per_hour: float = Field(default=5.0, ge=0.0)
    avg_bytes_transferred: float = Field(default=500_000.0, ge=0.0)


class UserBehaviorAnalysisInput(BaseModel):
    account_id: str = Field(..., min_length=1, max_length=128)
    events: List[UserBehaviorEvent] = Field(..., min_length=1, max_length=500)
    baseline: Optional[UserBehaviorBaseline] = None
