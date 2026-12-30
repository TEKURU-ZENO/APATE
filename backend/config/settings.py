"""Typed environment configuration for APATE using pydantic-settings."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables and `.env`."""

    model_config = SettingsConfigDict(
        env_prefix="APATE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    # Application
    env: Literal["development", "testing", "staging", "production"] = "development"
    app_name: str = "APATE"
    app_version: str = "0.1.0"
    api_prefix: str = "/api/v1"
    debug: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"
    log_format: Literal["json", "text"] = "json"

    # Server
    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)
    cors_origins: list[str] = Field(default_factory=lambda: ["http://localhost:3000"])

    # Security & Authentication (wrapped in SecretStr so secrets never print in repr/logs)
    jwt_secret_key: SecretStr = Field(
        default=SecretStr("dev-insecure-local-key-change-before-production-32chars"),
    )
    jwt_algorithm: Literal["HS256", "HS384", "HS512"] = "HS256"
    jwt_access_token_expire_minutes: int = Field(default=60, ge=5, le=1440)
    bootstrap_admin_email: str | None = None
    bootstrap_admin_password: SecretStr | None = None

    # Database (PostgreSQL / async SQLAlchemy)
    database_url: str = "postgresql+asyncpg://apate:apate_dev_password@localhost:5432/apate"
    db_echo: bool = False
    db_pool_size: int = Field(default=10, ge=1, le=100)
    db_max_overflow: int = Field(default=20, ge=0, le=100)

    # Redis (Working State & Event Streams)
    redis_url: str = "redis://localhost:6379/0"
    redis_stream_maxlen: int = Field(default=10000, ge=100, le=1000000)

    # Qdrant (Semantic Retrieval — wired in Phase 4+)
    qdrant_url: str = "http://localhost:6333"

    # Execution & Safety Defaults
    default_operating_mode: Literal[
        "research_simulation",
        "supervised_autonomous",
        "assisted",
    ] = "research_simulation"
    max_concurrent_assessments: int = Field(default=5, ge=1, le=100)
    default_max_wall_clock_seconds: int = Field(default=1800, ge=30, le=86400)
    default_max_tool_calls: int = Field(default=100, ge=1, le=10000)
    default_max_tokens: int = Field(default=250000, ge=1000, le=10000000)
    allow_external_targets: bool = False

    @field_validator("jwt_secret_key")
    @classmethod
    def validate_jwt_secret_length(cls, value: SecretStr) -> SecretStr:
        if len(value.get_secret_value()) < 32:
            raise ValueError("APATE_JWT_SECRET_KEY must be at least 32 characters long")
        return value

    def validate_production_readiness(self) -> None:
        """Fail fast if insecure default secrets are left enabled in staging/production."""
        if self.env in {"staging", "production"}:
            secret = self.jwt_secret_key.get_secret_value()
            if "CHANGE_ME" in secret or "dev-insecure" in secret:
                raise RuntimeError(
                    "Refusing to start in staging/production with default JWT secret."
                )

    def safe_summary(self) -> dict[str, object]:
        """Return a redacted configuration summary safe for diagnostics and audit records."""
        return {
            "env": self.env,
            "app_name": self.app_name,
            "app_version": self.app_version,
            "api_prefix": self.api_prefix,
            "default_operating_mode": self.default_operating_mode,
            "max_concurrent_assessments": self.max_concurrent_assessments,
            "allow_external_targets": self.allow_external_targets,
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
