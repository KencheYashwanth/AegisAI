from functools import lru_cache
from pathlib import Path
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

# Project root: AegisAI/
PROJECT_ROOT = Path(__file__).resolve().parents[3]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # Application
    APP_NAME: str = "AegisAI"
    APP_ENV: str = "development"
    APP_DEBUG: bool = True
    API_PREFIX: str = "/api/v1"
    BACKEND_HOST: str = "127.0.0.1"
    BACKEND_PORT: int = 8000

    # CORS
    CORS_ORIGINS: str = "http://localhost:5173,http://127.0.0.1:5173"

    # Security / JWT
    JWT_SECRET_KEY: str = Field(default="dev-only-insecure-change-me-in-env")
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 60

    # Optional initial admin bootstrap (used ONLY by seed_admin.py)
    DEFAULT_ADMIN_EMAIL: str = "admin@aegisai.example.com"
    DEFAULT_ADMIN_NAME: str = "AegisAI Admin"
    DEFAULT_ADMIN_PASSWORD: str = ""

    # MongoDB
    MONGODB_URI: str = "mongodb://127.0.0.1:27017"
    MONGODB_DB_NAME: str = "aegisai_db"
    MONGODB_SERVER_SELECTION_TIMEOUT_MS: int = 5000

    # Safe quarantine & ML paths
    UPLOAD_QUARANTINE_DIR: str = "./storage/quarantine"
    MAX_UPLOAD_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB
    TRAINED_MODELS_DIR: str = "./trained_models"
    DATASETS_DIR: str = "./datasets"

    # Correlation engine thresholds
    CORRELATION_TIME_WINDOW_MINUTES: int = 60
    CORRELATION_SCORE_THRESHOLD: float = 0.55

    # LLM Analyst (offline fallback works without API key)
    LLM_PROVIDER: str = "fallback"
    LLM_MODEL_NAME: str = ""
    LLM_API_KEY: str = ""
    LLM_BASE_URL: str = ""

    # Optional Passive Threat-Intelligence Feeds (never faked when unset)
    VIRUSTOTAL_API_KEY: str = ""
    ABUSEIPDB_API_KEY: str = ""

    # Rate limiting
    RATE_LIMIT_REQUESTS_PER_MINUTE: int = 60

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.CORS_ORIGINS.split(",") if o.strip()]

    @property
    def quarantine_path(self) -> Path:
        p = Path(self.UPLOAD_QUARANTINE_DIR)
        return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()

    @property
    def trained_models_path(self) -> Path:
        p = Path(self.TRAINED_MODELS_DIR)
        return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()

    @property
    def datasets_path(self) -> Path:
        p = Path(self.DATASETS_DIR)
        return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()

    @property
    def is_insecure_jwt_secret(self) -> bool:
        insecure_markers = (
            "replace_with_a_strong_random_secret_key",
            "dev-only-insecure-change-me-in-env",
        )
        return self.JWT_SECRET_KEY in insecure_markers or len(self.JWT_SECRET_KEY) < 24


@lru_cache
def get_settings() -> Settings:
    return Settings()
