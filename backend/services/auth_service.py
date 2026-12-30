"""Authentication, PBKDF2 password hashing, JWT issuance, and RBAC helpers (P1-05)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config.settings import Settings
from backend.db.models import User
from backend.safety.audit import record_audit_event
from backend.schemas.auth import Role, UserCreate

_PBKDF2_ITERATIONS = 310_000
_SALT_BYTES = 16


def hash_password(plain_password: str) -> str:
    """Hash a password with per-user random salt using PBKDF2-HMAC-SHA256."""
    salt = secrets.token_bytes(_SALT_BYTES)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt,
        _PBKDF2_ITERATIONS,
    )
    salt_b64 = base64.urlsafe_b64encode(salt).decode("ascii")
    dk_b64 = base64.urlsafe_b64encode(derived).decode("ascii")
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt_b64}${dk_b64}"


def verify_password(plain_password: str, stored_hash: str) -> bool:
    """Verify a password in constant time against a stored PBKDF2 hash."""
    try:
        scheme, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iterations = int(iter_str)
        salt = base64.urlsafe_b64decode(salt_b64.encode("ascii"))
        expected = base64.urlsafe_b64decode(dk_b64.encode("ascii"))
    except (ValueError, TypeError):
        return False

    derived = hashlib.pbkdf2_hmac(
        "sha256",
        plain_password.encode("utf-8"),
        salt,
        iterations,
    )
    return hmac.compare_digest(derived, expected)


class AuthService:
    """Handles user lifecycle, credential verification, and signed JWT tokens."""

    def __init__(self, settings: Settings) -> None:
        self._settings = settings

    def create_access_token(self, user: User) -> tuple[str, int]:
        """Issue a signed JWT bearer token carrying subject and RBAC role claims."""
        expire_minutes = self._settings.jwt_access_token_expire_minutes
        now = datetime.now(tz=UTC)
        expires_at = now + timedelta(minutes=expire_minutes)
        payload: dict[str, Any] = {
            "sub": str(user.id),
            "email": user.email,
            "role": user.role,
            "iat": int(now.timestamp()),
            "exp": int(expires_at.timestamp()),
            "iss": "apate",
        }
        token = jwt.encode(
            payload,
            self._settings.jwt_secret_key.get_secret_value(),
            algorithm=self._settings.jwt_algorithm,
        )
        return token, expire_minutes * 60

    def decode_access_token(self, token: str) -> dict[str, Any]:
        """Decode and validate a JWT access token."""
        decoded: dict[str, Any] = jwt.decode(
            token,
            self._settings.jwt_secret_key.get_secret_value(),
            algorithms=[self._settings.jwt_algorithm],
            issuer="apate",
        )
        return decoded

    async def register_user(
        self,
        session: AsyncSession,
        payload: UserCreate,
        *,
        actor_id: uuid.UUID | None = None,
    ) -> User:
        """Create a new active user with normalized email and hashed password."""
        normalized_email = payload.email.strip().lower()
        existing = await session.execute(select(User).where(User.email == normalized_email))
        if existing.scalar_one_or_none() is not None:
            raise ValueError(f"User with email '{normalized_email}' already exists.")

        user = User(
            email=normalized_email,
            full_name=payload.full_name,
            hashed_password=hash_password(payload.password),
            role=payload.role.value,
            is_active=True,
        )
        session.add(user)
        await session.flush()

        await record_audit_event(
            session,
            actor_id=actor_id or user.id,
            actor_type="user",
            event_type="auth.user_registered",
            action="register_user",
            outcome="success",
            resource_type="user",
            resource_id=str(user.id),
            details={"email": user.email, "role": user.role},
        )
        await session.commit()
        await session.refresh(user)
        return user

    async def authenticate_user(
        self,
        session: AsyncSession,
        email: str,
        password: str,
    ) -> User | None:
        """Verify credentials and return active user or None."""
        normalized_email = email.strip().lower()
        stmt = select(User).where(User.email == normalized_email)
        user = (await session.execute(stmt)).scalar_one_or_none()
        if user is None or not user.is_active:
            return None
        if not verify_password(password, user.hashed_password):
            return None
        return user

    async def get_user_by_id(self, session: AsyncSession, user_id: uuid.UUID) -> User | None:
        stmt = select(User).where(User.id == user_id)
        return (await session.execute(stmt)).scalar_one_or_none()

    async def ensure_bootstrap_admin(self, session: AsyncSession) -> User | None:
        """Optionally create an initial admin user if configured via environment."""
        email = self._settings.bootstrap_admin_email
        password = self._settings.bootstrap_admin_password
        if not email or not password:
            return None
        raw_pw = password.get_secret_value()
        if "CHANGE_ME" in raw_pw or len(raw_pw) < 12:
            return None
        existing = await session.execute(select(User).where(User.email == email.strip().lower()))
        found = existing.scalar_one_or_none()
        if found is not None:
            return found
        return await self.register_user(
            session,
            UserCreate(
                email=email,
                full_name="APATE Bootstrap Administrator",
                password=raw_pw,
                role=Role.ADMIN,
            ),
        )
