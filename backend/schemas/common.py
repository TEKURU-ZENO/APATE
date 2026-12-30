"""Base strict Pydantic models and standardized error envelopes (P1-03, P1-07)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class StrictModel(BaseModel):
    """Base schema enforcing strict field boundaries (forbids unexpected keys)."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        populate_by_name=True,
        from_attributes=True,
    )


class ErrorDetail(StrictModel):
    """Structured error payload inside ErrorEnvelope."""

    code: str = Field(..., description="Stable machine-readable error code.")
    message: str = Field(..., description="Human-readable error description.")
    details: dict[str, Any] = Field(default_factory=dict)


class ErrorEnvelope(StrictModel):
    """Standardized error envelope returned by all APATE HTTP error responses."""

    error: ErrorDetail
    request_id: str | None = None
    timestamp: datetime
