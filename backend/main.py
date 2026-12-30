"""APATE FastAPI application factory and lifespan manager (P1-02)."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api.errors import register_exception_handlers
from backend.api.middleware import RequestContextMiddleware
from backend.api.routes import api_v1_router
from backend.config.logging import configure_logging, get_logger
from backend.config.secrets import get_secret_registry
from backend.config.settings import Settings, get_settings
from backend.db.redis import RedisBackend, close_redis, init_redis
from backend.db.session import close_db, get_session_factory, init_db
from backend.services.auth_service import AuthService
from backend.services.event_bus import EventBus
from backend.services.task_manager import AsyncTaskManager

logger = get_logger(__name__)


def create_app(
    *,
    settings: Settings | None = None,
    redis_backend: RedisBackend | None = None,
) -> FastAPI:
    """Create and wire the APATE FastAPI application."""
    cfg = settings or get_settings()
    cfg.validate_production_readiness()
    configure_logging(level=cfg.log_level, log_format=cfg.log_format)

    # Register runtime secrets so log/audit/event scrubbing catches them deterministically
    secret_registry = get_secret_registry()
    secret_registry.register(cfg.jwt_secret_key)
    secret_registry.register(cfg.bootstrap_admin_password)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
        init_db(cfg)
        redis = init_redis(cfg, backend=redis_backend)
        task_manager = AsyncTaskManager(max_concurrent=cfg.max_concurrent_assessments * 4)
        event_bus = EventBus(redis_backend=redis, maxlen=cfg.redis_stream_maxlen)

        app.state.settings = cfg
        app.state.redis = redis
        app.state.task_manager = task_manager
        app.state.event_bus = event_bus

        # Bootstrap initial admin account if explicitly configured (skip silently if tables absent)
        if cfg.bootstrap_admin_email and cfg.bootstrap_admin_password:
            try:
                factory = get_session_factory()
                async with factory() as session:
                    await AuthService(cfg).ensure_bootstrap_admin(session)
            except Exception as exc:
                logger.warning("Skipping bootstrap admin check", extra={"reason": str(exc)})

        logger.info("APATE backend started", extra=cfg.safe_summary())
        try:
            yield
        finally:
            await task_manager.shutdown()
            await close_redis()
            await close_db()
            logger.info("APATE backend shutdown complete")

    app = FastAPI(
        title="APATE — Autonomous Penetration Assessment, Testing & Evaluation",
        description="Core REST API and real-time telemetry gateway for APATE.",
        version=cfg.app_version,
        docs_url=f"{cfg.api_prefix}/docs",
        redoc_url=f"{cfg.api_prefix}/redoc",
        openapi_url=f"{cfg.api_prefix}/openapi.json",
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["*"],
    )
    app.add_middleware(RequestContextMiddleware)
    register_exception_handlers(app)

    app.include_router(api_v1_router, prefix=cfg.api_prefix)
    return app


app = create_app()
