"""Authenticated evidence retrieval and SHA-256 integrity verification API (P7-07)."""

from __future__ import annotations

import hashlib
import json
import uuid
from typing import Annotated, Any

from fastapi import APIRouter, Depends, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.dependencies import get_assessment_service, get_current_user
from backend.api.errors import APATEError
from backend.db.models import Evidence, User
from backend.db.session import get_db_session
from backend.services.assessment_service import AssessmentService

router = APIRouter(prefix="/assessments/{assessment_id}/evidence", tags=["evidence"])


@router.get(
    "/{evidence_id}/verify",
    summary="Verify cryptographic SHA-256 integrity of a stored evidence artifact",
)
async def verify_evidence_integrity(
    assessment_id: uuid.UUID,
    evidence_id: uuid.UUID,
    _current_user: Annotated[User, Depends(get_current_user)],
    session: Annotated[AsyncSession, Depends(get_db_session)],
    service: Annotated[AssessmentService, Depends(get_assessment_service)],
) -> dict[str, Any]:
    await service.get_assessment(session, assessment_id)
    stmt = select(Evidence).where(
        Evidence.assessment_id == assessment_id,
        Evidence.id == evidence_id,
    )
    record = (await session.execute(stmt)).scalar_one_or_none()
    if record is None:
        raise APATEError(
            code="EVIDENCE_NOT_FOUND",
            message=f"Evidence '{evidence_id}' not found for assessment '{assessment_id}'.",
            status_code=status.HTTP_404_NOT_FOUND,
        )

    canonical = json.dumps(record.raw_payload, sort_keys=True, separators=(",", ":"), default=str)
    recomputed = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return {
        "evidence_id": str(record.id),
        "assessment_id": str(record.assessment_id),
        "recorded_sha256": record.content_sha256,
        "recomputed_sha256": recomputed,
        "integrity_valid": recomputed == record.content_sha256,
        "source_tool": record.source_tool,
        "tool_version": record.tool_version,
    }
