"""FastAPI dependencies for services, JWT authentication, and RBAC enforcement (P1-05)."""

from __future__ import annotations

import uuid
from collections.abc import Callable
from typing import Annotated

import jwt
from fastapi import Depends, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.errors import APATEError
from backend.config.settings import Settings, get_settings
from backend.db.models import User
from backend.db.redis import RedisBackend, get_redis
from backend.db.session import get_db_session
from backend.schemas.auth import Role
from backend.services.assessment_service import AssessmentService
from backend.services.auth_service import AuthService
from backend.services.event_bus import EventBus
from backend.services.task_manager import AsyncTaskManager

_bearer_scheme = HTTPBearer(auto_error=False)


def get_app_settings(request: Request) -> Settings:
    settings: Settings | None = getattr(request.app.state, "settings", None)
    return settings or get_settings()


def get_redis_backend(request: Request) -> RedisBackend:
    backend: RedisBackend | None = getattr(request.app.state, "redis", None)
    return backend or get_redis()


def get_task_manager(request: Request) -> AsyncTaskManager:
    manager: AsyncTaskManager | None = getattr(request.app.state, "task_manager", None)
    if manager is None:
        manager = AsyncTaskManager()
        request.app.state.task_manager = manager
    return manager


def get_event_bus(
    request: Request,
    settings: Annotated[Settings, Depends(get_app_settings)],
    redis: Annotated[RedisBackend, Depends(get_redis_backend)],
) -> EventBus:
    bus: EventBus | None = getattr(request.app.state, "event_bus", None)
    if bus is None:
        bus = EventBus(redis_backend=redis, maxlen=settings.redis_stream_maxlen)
        request.app.state.event_bus = bus
    return bus


def get_auth_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> AuthService:
    return AuthService(settings=settings)


def get_assessment_service(
    settings: Annotated[Settings, Depends(get_app_settings)],
    redis: Annotated[RedisBackend, Depends(get_redis_backend)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    task_manager: Annotated[AsyncTaskManager, Depends(get_task_manager)],
) -> AssessmentService:
    return AssessmentService(
        settings=settings,
        redis=redis,
        event_bus=event_bus,
        task_manager=task_manager,
    )


async def get_current_user(
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer_scheme)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> User:
    """Validate Bearer JWT token and load active user from PostgreSQL."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise APATEError(
            code="AUTHENTICATION_REQUIRED",
            message="Valid Bearer access token is required.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    try:
        claims = auth_service.decode_access_token(credentials.credentials)
        user_id = uuid.UUID(str(claims["sub"]))
    except (jwt.PyJWTError, KeyError, ValueError) as exc:
        raise APATEError(
            code="INVALID_ACCESS_TOKEN",
            message="Access token is invalid or expired.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        ) from exc

    user = await auth_service.get_user_by_id(session, user_id)
    if user is None or not user.is_active:
        raise APATEError(
            code="USER_INACTIVE_OR_MISSING",
            message="Authenticated user account is inactive or no longer exists.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )
    return user


def require_roles(*allowed_roles: Role) -> Callable[..., User]:
    """Build a FastAPI RBAC dependency permitting only users with one of `allowed_roles`."""
    allowed_values = {role.value for role in allowed_roles}

    def _checker(current_user: Annotated[User, Depends(get_current_user)]) -> User:
        if current_user.role not in allowed_values:
            raise APATEError(
                code="INSUFFICIENT_PERMISSIONS",
                message=f"Role '{current_user.role}' is not permitted to perform this action.",
                status_code=status.HTTP_403_FORBIDDEN,
                details={"required_roles": sorted(allowed_values)},
            )
        return current_user

    return _checker
