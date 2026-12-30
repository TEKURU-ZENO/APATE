"""Integration tests for authentication, JWT verification, and RBAC enforcement."""

from __future__ import annotations

from typing import Any

from httpx import AsyncClient

from tests.conftest import register_and_login


async def test_auth_registration_login_and_rbac_enforcement(
    client: AsyncClient,
    valid_assessment_payload: dict[str, Any],
) -> None:
    # First registered user may bootstrap as admin
    admin_headers = await register_and_login(
        client, email="admin@apate.lab", role="admin", full_name="Admin User"
    )
    me = await client.get("/api/v1/auth/me", headers=admin_headers)
    assert me.status_code == 200
    assert me.json()["role"] == "admin"

    # Subsequent public registration cannot self-assign admin role
    escalate = await client.post(
        "/api/v1/auth/register",
        json={
            "email": "attacker@apate.lab",
            "full_name": "Unauthorized Escalation",
            "password": "StrongPassw0rd!2026",
            "role": "admin",
        },
    )
    assert escalate.status_code == 403
    assert escalate.json()["error"]["code"] == "PRIVILEGED_ROLE_RESTRICTED"

    # Viewer can authenticate and read, but cannot create assessments
    viewer_headers = await register_and_login(
        client, email="viewer@apate.lab", role="viewer", full_name="Viewer User"
    )
    denied = await client.post(
        "/api/v1/assessments",
        json=valid_assessment_payload,
        headers=viewer_headers,
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "INSUFFICIENT_PERMISSIONS"

    # Missing token returns 401 ErrorEnvelope
    unauth = await client.get("/api/v1/assessments")
    assert unauth.status_code == 401
    assert unauth.json()["error"]["code"] == "AUTHENTICATION_REQUIRED"
