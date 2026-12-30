"""Append-only tamper-evident audit logging with SHA-256 hash chaining (P1-19)."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config.secrets import redact_secrets
from backend.db.base import utcnow
from backend.db.models import AuditEvent


def compute_event_hash(
    *,
    event_id: uuid.UUID,
    assessment_id: uuid.UUID | None,
    actor_id: uuid.UUID | None,
    actor_type: str,
    event_type: str,
    action: str,
    outcome: str,
    resource_type: str,
    resource_id: str | None,
    details: dict[str, Any],
    prev_event_hash: str | None,
    created_at: datetime,
) -> str:
    """Compute a deterministic SHA-256 digest linking each audit entry to its predecessor."""
    ts_utc = (
        created_at.replace(tzinfo=UTC)
        if created_at.tzinfo is None
        else created_at.astimezone(UTC)
    )
    canonical = json.dumps(
        {
            "id": str(event_id),
            "assessment_id": str(assessment_id) if assessment_id else None,
            "actor_id": str(actor_id) if actor_id else None,
            "actor_type": actor_type,
            "event_type": event_type,
            "action": action,
            "outcome": outcome,
            "resource_type": resource_type,
            "resource_id": resource_id,
            "details": details,
            "prev_event_hash": prev_event_hash,
            "created_at": ts_utc.isoformat(),
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


async def record_audit_event(
    session: AsyncSession,
    *,
    actor_type: str,
    event_type: str,
    action: str,
    outcome: str,
    resource_type: str,
    resource_id: str | None = None,
    assessment_id: uuid.UUID | None = None,
    actor_id: uuid.UUID | None = None,
    details: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append a new redacted, hash-chained AuditEvent to the session."""
    latest_stmt = (
        select(AuditEvent.event_hash)
        .where(AuditEvent.assessment_id == assessment_id)
        .order_by(desc(AuditEvent.created_at))
        .limit(1)
    )
    prev_hash = (await session.execute(latest_stmt)).scalar_one_or_none()

    event_id = uuid.uuid4()
    created_at = utcnow()
    safe_details: dict[str, Any] = redact_secrets(details or {})

    digest = compute_event_hash(
        event_id=event_id,
        assessment_id=assessment_id,
        actor_id=actor_id,
        actor_type=actor_type,
        event_type=event_type,
        action=action,
        outcome=outcome,
        resource_type=resource_type,
        resource_id=resource_id,
        details=safe_details,
        prev_event_hash=prev_hash,
        created_at=created_at,
    )

    event = AuditEvent(
        id=event_id,
        assessment_id=assessment_id,
        actor_id=actor_id,
        actor_type=actor_type,
        event_type=event_type,
        action=action,
        outcome=outcome,
        resource_type=resource_type,
        resource_id=resource_id,
        details=safe_details,
        prev_event_hash=prev_hash,
        event_hash=digest,
        created_at=created_at,
    )
    session.add(event)
    await session.flush()
    return event


def verify_audit_chain(events: list[AuditEvent]) -> bool:
    """Verify cryptographic integrity and chain continuity across ordered audit events."""
    expected_prev: str | None = None
    for event in events:
        if event.prev_event_hash != expected_prev:
            return False
        recomputed = compute_event_hash(
            event_id=event.id,
            assessment_id=event.assessment_id,
            actor_id=event.actor_id,
            actor_type=event.actor_type,
            event_type=event.event_type,
            action=event.action,
            outcome=event.outcome,
            resource_type=event.resource_type,
            resource_id=event.resource_id,
            details=event.details,
            prev_event_hash=event.prev_event_hash,
            created_at=event.created_at,
        )
        if recomputed != event.event_hash:
            return False
        expected_prev = event.event_hash
    return True
