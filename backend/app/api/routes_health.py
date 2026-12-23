from datetime import datetime, timezone

from fastapi import APIRouter

from app.core.config import get_settings
from app.database.mongodb import mongo_manager
from app.schemas.common import HealthResponse

router = APIRouter(tags=["Health"])


@router.get("/health", response_model=HealthResponse, summary="Service and database health check")
async def health_check() -> HealthResponse:
    settings = get_settings()
    db_ok = await mongo_manager.ping()
    return HealthResponse(
        status="ok" if db_ok else "degraded",
        app_name=settings.APP_NAME,
        environment=settings.APP_ENV,
        mongodb_connected=db_ok,
        mongodb_error=None if db_ok else mongo_manager.last_error,
        llm_provider_configured=settings.LLM_PROVIDER,
        timestamp=datetime.now(timezone.utc),
    )
