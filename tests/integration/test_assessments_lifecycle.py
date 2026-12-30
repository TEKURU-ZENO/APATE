"""Integration tests for assessment lifecycle, scope policy, Redis state, and audit chain."""

from __future__ import annotations

import uuid
from typing import Any

from backend.db.models import AuditEvent
from backend.safety.audit import verify_audit_chain
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine, AsyncSession, async_sessionmaker

from tests.conftest import register_and_login


async def test_assessment_full_lifecycle_and_audit_chain_integrity(
    client: AsyncClient,
    valid_assessment_payload: dict[str, Any],
    test_db: tuple[AsyncEngine, async_sessionmaker[AsyncSession]],
) -> None:
    _engine, session_factory = test_db
    headers = await register_and_login(client, email="operator@apate.lab", role="operator")

    # 1. Create valid lab assessment
    created = await client.post(
        "/api/v1/assessments",
        json=valid_assessment_payload,
        headers=headers,
    )
    assert created.status_code == 201, created.text
    assessment = created.json()
    assessment_id = assessment["id"]
    assert assessment["status"] == "created"

    # 2. Verify Redis working state synced
    ws = await client.get(f"/api/v1/assessments/{assessment_id}/working-state", headers=headers)
    assert ws.status_code == 200
    assert ws.json()["status"] == "created"

    # 3. Start -> Pause -> Resume -> Cancel
    started = await client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert started.status_code == 200
    assert started.json()["status"] == "running"
    assert started.json()["started_at"] is not None

    paused = await client.post(
        f"/api/v1/assessments/{assessment_id}/pause",
        json={"reason": "Analyst checkpoint"},
        headers=headers,
    )
    assert paused.status_code == 200
    assert paused.json()["status"] == "paused"

    resumed = await client.post(f"/api/v1/assessments/{assessment_id}/resume", headers=headers)
    assert resumed.status_code == 200
    assert resumed.json()["status"] == "running"

    cancelled = await client.post(
        f"/api/v1/assessments/{assessment_id}/cancel",
        json={"reason": "Completed smoke test"},
        headers=headers,
    )
    assert cancelled.status_code == 200
    assert cancelled.json()["status"] == "cancelled"
    assert cancelled.json()["completed_at"] is not None

    # 4. Illegal transition from terminal state returns 409 Conflict
    illegal = await client.post(f"/api/v1/assessments/{assessment_id}/start", headers=headers)
    assert illegal.status_code == 409
    assert illegal.json()["error"]["code"] == "INVALID_STATE_TRANSITION"

    # 5. Subresources return cleanly
    for sub in ("assets", "executions", "vulnerabilities", "evidence", "tasks"):
        sub_resp = await client.get(f"/api/v1/assessments/{assessment_id}/{sub}", headers=headers)
        assert sub_resp.status_code == 200

    # 6. Verify append-only SHA-256 hash chain over audit_events
    audit_resp = await client.get(
        f"/api/v1/assessments/{assessment_id}/audit-events", headers=headers
    )
    assert audit_resp.status_code == 200
    assert len(audit_resp.json()) == 5

    async with session_factory() as session:
        rows = list(
            (
                await session.execute(
                    select(AuditEvent)
                    .where(AuditEvent.assessment_id == uuid.UUID(assessment_id))
                    .order_by(AuditEvent.created_at)
                )
            ).scalars()
        )
        assert len(rows) == 5
        assert verify_audit_chain(rows) is True


async def test_out_of_scope_assessment_is_rejected_fail_closed(
    client: AsyncClient,
    valid_assessment_payload: dict[str, Any],
) -> None:
    headers = await register_and_login(client, email="researcher@apate.lab", role="researcher")
    bad_payload = dict(valid_assessment_payload)
    bad_payload["target_scope"] = {
        "allowed_targets": ["https://external-bank.example.org", "169.254.169.254"],
        "excluded_targets": [],
        "allowed_ports": [443],
        "allow_active_validation": True,
    }
    resp = await client.post("/api/v1/assessments", json=bad_payload, headers=headers)
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "SCOPE_POLICY_VIOLATION"
    assert len(resp.json()["error"]["details"]["violations"]) >= 2
