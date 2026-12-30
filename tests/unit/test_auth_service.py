"""Unit tests for password hashing and JWT token issuance."""

from __future__ import annotations

import uuid

import jwt
import pytest
from backend.config.settings import Settings
from backend.db.models import User
from backend.services.auth_service import AuthService, hash_password, verify_password
from pydantic import SecretStr


def test_pbkdf2_password_hash_and_verify() -> None:
    hashed = hash_password("CorrectHorseBatteryStaple!2026")
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("CorrectHorseBatteryStaple!2026", hashed) is True
    assert verify_password("WrongPassword", hashed) is False
    assert verify_password("anything", "malformed-hash") is False


def test_jwt_create_and_decode_roundtrip() -> None:
    settings = Settings(
        env="testing",
        jwt_secret_key=SecretStr("unit-test-secret-key-at-least-32-chars-long"),
    )
    service = AuthService(settings)
    user = User(
        id=uuid.uuid4(),
        email="researcher@apate.lab",
        full_name="Researcher",
        hashed_password="x",
        role="researcher",
        is_active=True,
    )

    token, ttl = service.create_access_token(user)
    assert ttl == settings.jwt_access_token_expire_minutes * 60
    claims = service.decode_access_token(token)
    assert claims["sub"] == str(user.id)
    assert claims["role"] == "researcher"

    with pytest.raises(jwt.PyJWTError):
        service.decode_access_token(token + "tampered")
