from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class MessageResponse(BaseModel):
    message: str


class ErrorResponse(BaseModel):
    detail: str
    error_code: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    app_name: str
    environment: str
    mongodb_connected: bool
    mongodb_error: Optional[str] = None
    llm_provider_configured: str
    timestamp: datetime


class PaginatedResponse(BaseModel):
    items: List[Dict[str, Any]] = Field(default_factory=list)
    total: int
    skip: int
    limit: int
