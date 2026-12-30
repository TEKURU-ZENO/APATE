"""Integration tests for Redis Streams event history and SSE streaming."""

from __future__ import annotations

from typing import Any

from httpx import AsyncClient

from tests.conftest import register_and_login


async def test_assessment_event_history_publish_and_sse_stream(
    client: AsyncClient,
    valid_assessment_payload: dict[str, Any],
) -> None:
    headers = await register_and_login(client, email="sse-op@apate.lab", role="operator")
    created = await client.post(
        "/api/v1/assessments",
        json=valid_assessment_payload,
        headers=headers,
    )
    assert created.status_code == 201
    assessment_id = created.json()["id"]

    # Publish an additional event
    pub = await client.post(
        f"/api/v1/assessments/{assessment_id}/events",
        json={
            "event_type": "recon.asset_discovered",
            "source": "recon_agent",
            "payload": {"host": "juice-shop", "port": 3000},
        },
        headers=headers,
    )
    assert pub.status_code == 201
    assert pub.json()["stream_id"] is not None

    # History contains creation + published event
    hist = await client.get(
        f"/api/v1/assessments/{assessment_id}/events/history",
        headers=headers,
    )
    assert hist.status_code == 200
    events = hist.json()
    assert len(events) >= 2
    assert events[0]["event_type"] == "assessment.created"
    assert events[1]["event_type"] == "recon.asset_discovered"

    # SSE stream emits formatted SSE frames bounded by max_events=2
    sse = await client.get(
        f"/api/v1/assessments/{assessment_id}/events/stream?last_id=0-0&max_events=2",
        headers=headers,
    )
    assert sse.status_code == 200
    assert sse.headers["content-type"].startswith("text/event-stream")
    body = sse.text
    assert "event: assessment.created" in body
    assert "event: recon.asset_discovered" in body
    assert "data: {" in body
