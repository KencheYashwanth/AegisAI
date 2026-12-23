import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pymongo.errors import PyMongoError

from app.api.routes_admin import router as admin_router
from app.api.routes_analysis import router as analysis_router
from app.api.routes_auth import router as auth_router
from app.api.routes_health import router as health_router
from app.api.routes_investigations import router as investigations_router
from app.api.routes_ops import router as ops_router
from app.api.routes_reports import router as reports_router
from app.api.routes_submissions import router as submissions_router
from app.core.config import get_settings
from app.core.logging_config import setup_logging
from app.database.mongodb import mongo_manager

logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    setup_logging(settings.APP_DEBUG)

    if settings.is_insecure_jwt_secret:
        logger.warning(
            "JWT_SECRET_KEY is using a placeholder or weak value. "
            "Set a strong random secret in .env before non-local use."
        )

    # Ensure quarantine and model directories exist safely outside frontend public root
    settings.quarantine_path.mkdir(parents=True, exist_ok=True)
    settings.trained_models_path.mkdir(parents=True, exist_ok=True)

    await mongo_manager.connect()
    yield
    await mongo_manager.disconnect()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AegisAI API",
        version="1.0.0",
        description=(
            "Production-ready AegisAI REST API — Multi-Agent Cyber Threat Detection, "
            "LangGraph Orchestration, Cross-Domain Correlation, Evidence-Grounded Gemini Analyst, "
            "Passive Threat-Intel Enrichment, Model Registry, CSV Batch Ingestion, Reports & Approvals."
        ),
        lifespan=lifespan,
    )

    # CORS configuration
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # Baseline security headers middleware
    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    # Global exception handlers (never silently swallow errors or leak internals)
    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"detail": "Request validation failed.", "errors": exc.errors()},
        )

    @app.exception_handler(PyMongoError)
    async def pymongo_exception_handler(request: Request, exc: PyMongoError):
        logger.error("Database error on %s: %s", request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database operation failed. Please try again shortly."},
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s: %s", request.url.path, exc)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal server error occurred."},
        )

    prefix = settings.API_PREFIX
    app.include_router(health_router, prefix=prefix)
    app.include_router(auth_router, prefix=prefix)
    app.include_router(submissions_router, prefix=prefix)
    app.include_router(analysis_router, prefix=prefix)
    app.include_router(investigations_router, prefix=prefix)
    app.include_router(ops_router, prefix=prefix)
    app.include_router(reports_router, prefix=prefix)
    app.include_router(admin_router, prefix=prefix)

    @app.get("/", tags=["Root"])
    async def root():
        return {
            "app": settings.APP_NAME,
            "version": app.version,
            "docs_url": "/docs",
            "health_url": f"{prefix}/health",
        }

    return app


app = create_app()
