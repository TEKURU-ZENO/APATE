"""Health, liveness, and readiness endpoints (/api/v1/health)."""

from __future__ import annotations

from typing import Annotated, Any

from fastapi import APIRouter, Depends, status
from fastapi.responses import JSONResponse

from backend.api.dependencies import get_app_settings, get_redis_backend
from backend.config.settings import Settings
from backend.db.base import utcnow
from backend.db.redis import RedisBackend
from backend.db.session import check_db_health

router = APIRouter(prefix="/health", tags=["health"])


@router.get("", summary="Liveness probe")
async def liveness(
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> dict[str, Any]:
    return {
        "status": "ok",
        "service": settings.app_name,
        "version": settings.app_version,
        "env": settings.env,
        "timestamp": utcnow().isoformat(),
    }


@router.get("/ready", summary="Readiness probe (PostgreSQL + Redis)")
async def readiness(
    redis: Annotated[RedisBackend, Depends(get_redis_backend)],
) -> JSONResponse:
    db_ok = await check_db_health()
    redis_ok = await redis.ping()
    ready = db_ok and redis_ok
    payload = {
        "status": "ready" if ready else "degraded",
        "checks": {
            "database": "ok" if db_ok else "unavailable",
            "redis": "ok" if redis_ok else "unavailable",
        },
        "timestamp": utcnow().isoformat(),
    }
    return JSONResponse(
        status_code=status.HTTP_200_OK if ready else status.HTTP_503_SERVICE_UNAVAILABLE,
        content=payload,
    )
