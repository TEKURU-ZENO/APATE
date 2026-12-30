"""Authentication, JWT token, and RBAC schemas (P1-05)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum

from pydantic import Field

from backend.schemas.common import StrictModel


class Role(StrEnum):
    """Role-based access control roles for APATE."""

    ADMIN = "admin"
    AUTHORIZER = "authorizer"
    OPERATOR = "operator"
    RESEARCHER = "researcher"
    VIEWER = "viewer"


class UserCreate(StrictModel):
    """Payload to register a platform user."""

    email: str = Field(..., min_length=5, max_length=255, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    full_name: str = Field(..., min_length=2, max_length=255)
    password: str = Field(..., min_length=12, max_length=128)
    role: Role = Role.OPERATOR


class UserRead(StrictModel):
    """Public user representation (never includes password hash)."""

    id: uuid.UUID
    email: str
    full_name: str
    role: Role
    is_active: bool
    created_at: datetime


class LoginRequest(StrictModel):
    """Credentials payload for issuing a bearer access token."""

    email: str = Field(..., min_length=5, max_length=255)
    password: str = Field(..., min_length=1, max_length=128)


class TokenResponse(StrictModel):
    """Issued JWT bearer token response."""

    access_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int
    user: UserRead
