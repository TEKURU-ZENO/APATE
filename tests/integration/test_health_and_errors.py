"""Integration tests for health probes, error envelopes, and middleware headers."""

from __future__ import annotations

from httpx import AsyncClient


async def test_liveness_and_readiness_endpoints(client: AsyncClient) -> None:
    live = await client.get("/api/v1/health")
    assert live.status_code == 200
    assert live.json()["status"] == "ok"
    assert "X-Request-ID" in live.headers
    assert live.headers["X-Content-Type-Options"] == "nosniff"
    assert live.headers["X-Frame-Options"] == "DENY"

    ready = await client.get("/api/v1/health/ready")
    assert ready.status_code == 200
    body = ready.json()
    assert body["status"] == "ready"
    assert body["checks"] == {"database": "ok", "redis": "ok"}


async def test_strict_validation_rejects_extra_fields_with_error_envelope(
    client: AsyncClient,
) -> None:
    resp = await client.post(
        "/api/v1/auth/token",
        json={
            "email": "user@apate.lab",
            "password": "password123456",
            "unexpected_field": "should_fail",
        },
    )
    assert resp.status_code == 422
    payload = resp.json()
    assert payload["error"]["code"] == "REQUEST_VALIDATION_ERROR"
    assert payload["request_id"] is not None
    assert "timestamp" in payload
