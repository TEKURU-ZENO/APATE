"""Shared async pytest fixtures for APATE Phase 1 unit and integration tests (P1-24)."""

from __future__ import annotations

from collections.abc import AsyncGenerator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from backend.config.settings import Settings
from backend.db.base import Base
from backend.db.redis import InMemoryRedisBackend
from backend.db.session import close_db, init_db
from backend.main import create_app
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker


@pytest.fixture
def test_settings() -> Settings:
    return Settings(
        env="testing",
        log_level="WARNING",
        log_format="json",
        database_url="sqlite+aiosqlite:///:memory:",
        jwt_secret_key=SecretStr("test-only-jwt-secret-key-at-least-32-characters-long"),
        allow_external_targets=False,
    )


@pytest.fixture
def fake_redis() -> InMemoryRedisBackend:
    return InMemoryRedisBackend()


@pytest.fixture
async def test_db(
    test_settings: Settings,
) -> AsyncGenerator[tuple[AsyncEngine, async_sessionmaker[AsyncSession]], None]:
    engine, session_factory = init_db(test_settings)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    try:
        yield engine, session_factory
    finally:
        await close_db()


@pytest.fixture
async def client(
    test_settings: Settings,
    fake_redis: InMemoryRedisBackend,
    test_db: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
) -> AsyncGenerator[AsyncClient, None]:
    _engine, _factory = test_db
    app = create_app(settings=test_settings, redis_backend=fake_redis)
    app.state.settings = test_settings
    app.state.redis = fake_redis

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as async_client:
        yield async_client


@pytest.fixture
def valid_assessment_payload() -> dict[str, Any]:
    return {
        "name": "Juice Shop Isolated Lab Assessment",
        "description": "Phase 1 validation session in Research Simulation Mode.",
        "operating_mode": "research_simulation",
        "objectives": [
            "Discover exposed HTTP endpoints",
            "Identify access-control weaknesses",
        ],
        "target_scope": {
            "allowed_targets": ["http://juice-shop:3000", "172.20.0.0/24"],
            "excluded_targets": ["172.20.0.1"],
            "allowed_ports": [80, 3000, 8080],
            "allow_active_validation": True,
        },
        "authorization_record": {
            "authorized_by": "APATE Research Lab",
            "authorization_reference": "LAB-SIM-2026-001",
            "valid_until": (datetime.now(tz=UTC) + timedelta(hours=24)).isoformat(),
            "require_human_approval_for_validation": False,
        },
        "budget_config": {
            "max_wall_clock_seconds": 600,
            "max_tool_calls": 40,
            "max_tokens": 50000,
            "max_graph_steps": 25,
        },
    }


async def register_and_login(
    client: AsyncClient,
    *,
    email: str,
    password: str = "StrongPassw0rd!2026",
    full_name: str = "Test Researcher",
    role: str = "operator",
) -> dict[str, str]:
    reg_resp = await client.post(
        "/api/v1/auth/register",
        json={
            "email": email,
            "full_name": full_name,
            "password": password,
            "role": role,
        },
    )
    assert reg_resp.status_code == 201, reg_resp.text
    token_resp = await client.post(
        "/api/v1/auth/token",
        json={"email": email, "password": password},
    )
    assert token_resp.status_code == 200, token_resp.text
    token = token_resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
