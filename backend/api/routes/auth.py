"""Authentication and identity routes (/api/v1/auth) (P1-05)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.dependencies import (
    get_auth_service,
    get_current_user,
    require_roles,
)
from backend.api.errors import APATEError
from backend.db.models import User
from backend.db.session import get_db_session
from backend.safety.audit import record_audit_event
from backend.schemas.auth import LoginRequest, Role, TokenResponse, UserCreate, UserRead
from backend.services.auth_service import AuthService

router = APIRouter(prefix="/auth", tags=["authentication"])


@router.post(
    "/register",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Register initial admin or create a new user account",
)
async def register_user(
    payload: UserCreate,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserRead:
    # Allow open registration of non-privileged roles or first bootstrap user;
    # elevated admin/authorizer creation once users exist goes through /auth/users (admin-only).
    user_count = int((await session.execute(select(func.count()).select_from(User))).scalar_one())
    if user_count > 0 and payload.role in {Role.ADMIN, Role.AUTHORIZER}:
        raise APATEError(
            code="PRIVILEGED_ROLE_RESTRICTED",
            message="Creating admin or authorizer accounts requires administrator privileges.",
            status_code=status.HTTP_403_FORBIDDEN,
        )

    try:
        user = await auth_service.register_user(session, payload)
    except ValueError as exc:
        raise APATEError(
            code="USER_ALREADY_EXISTS",
            message=str(exc),
            status_code=status.HTTP_409_CONFLICT,
        ) from exc

    return UserRead.model_validate(user)


@router.post(
    "/users",
    response_model=UserRead,
    status_code=status.HTTP_201_CREATED,
    summary="Admin-only user provisioning (supports all RBAC roles)",
)
async def admin_create_user(
    payload: UserCreate,
    admin_user: Annotated[User, Depends(require_roles(Role.ADMIN))],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> UserRead:
    try:
        user = await auth_service.register_user(session, payload, actor_id=admin_user.id)
    except ValueError as exc:
        raise APATEError(
            code="USER_ALREADY_EXISTS",
            message=str(exc),
            status_code=status.HTTP_409_CONFLICT,
        ) from exc
    return UserRead.model_validate(user)


@router.post(
    "/token",
    response_model=TokenResponse,
    summary="Authenticate with email and password to receive a Bearer JWT",
)
async def login_for_token(
    payload: LoginRequest,
    session: Annotated[AsyncSession, Depends(get_db_session)],
    auth_service: Annotated[AuthService, Depends(get_auth_service)],
) -> TokenResponse:
    user = await auth_service.authenticate_user(session, payload.email, payload.password)
    if user is None:
        await record_audit_event(
            session,
            actor_type="user",
            event_type="auth.login_failed",
            action="issue_token",
            outcome="denied",
            resource_type="user",
            details={"email": payload.email.strip().lower()},
        )
        await session.commit()
        raise APATEError(
            code="INVALID_CREDENTIALS",
            message="Incorrect email or password.",
            status_code=status.HTTP_401_UNAUTHORIZED,
        )

    token, expires_in = auth_service.create_access_token(user)
    await record_audit_event(
        session,
        actor_id=user.id,
        actor_type="user",
        event_type="auth.login_succeeded",
        action="issue_token",
        outcome="success",
        resource_type="user",
        resource_id=str(user.id),
        details={"role": user.role},
    )
    await session.commit()

    return TokenResponse(
        access_token=token,
        expires_in_seconds=expires_in,
        user=UserRead.model_validate(user),
    )


@router.get("/me", response_model=UserRead, summary="Retrieve current authenticated identity")
async def get_me(
    current_user: Annotated[User, Depends(get_current_user)],
) -> UserRead:
    return UserRead.model_validate(current_user)
