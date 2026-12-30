"""Structured error hierarchy and global FastAPI exception handlers (P1-07)."""

from __future__ import annotations

from typing import Any

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.config.logging import get_logger, request_id_ctx
from backend.config.secrets import redact_secrets
from backend.db.base import utcnow
from backend.safety.scope_validator import ScopeValidationError
from backend.schemas.common import ErrorDetail, ErrorEnvelope
from backend.services.assessment_service import (
    AssessmentNotFoundError,
    InvalidStateTransitionError,
)

logger = get_logger(__name__)


class APATEError(Exception):
    """Base structured domain exception mapped cleanly to ErrorEnvelope responses."""

    def __init__(
        self,
        *,
        code: str,
        message: str,
        status_code: int = status.HTTP_400_BAD_REQUEST,
        details: dict[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code
        self.details = details or {}


def _build_error_response(
    *,
    status_code: int,
    code: str,
    message: str,
    details: dict[str, Any] | None = None,
) -> JSONResponse:
    envelope = ErrorEnvelope(
        error=ErrorDetail(
            code=code,
            message=redact_secrets(message),
            details=redact_secrets(details or {}),
        ),
        request_id=request_id_ctx.get(),
        timestamp=utcnow(),
    )
    return JSONResponse(status_code=status_code, content=envelope.model_dump(mode="json"))


def register_exception_handlers(app: FastAPI) -> None:
    """Attach global exception handlers enforcing ErrorEnvelope across all routes."""

    @app.exception_handler(APATEError)
    async def handle_apate_error(_request: Request, exc: APATEError) -> JSONResponse:
        return _build_error_response(
            status_code=exc.status_code,
            code=exc.code,
            message=exc.message,
            details=exc.details,
        )

    @app.exception_handler(ScopeValidationError)
    async def handle_scope_error(_request: Request, exc: ScopeValidationError) -> JSONResponse:
        return _build_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="SCOPE_POLICY_VIOLATION",
            message=str(exc),
            details={"violations": exc.violations},
        )

    @app.exception_handler(AssessmentNotFoundError)
    async def handle_not_found(_request: Request, exc: AssessmentNotFoundError) -> JSONResponse:
        return _build_error_response(
            status_code=status.HTTP_404_NOT_FOUND,
            code="ASSESSMENT_NOT_FOUND",
            message=str(exc),
        )

    @app.exception_handler(InvalidStateTransitionError)
    async def handle_invalid_transition(
        _request: Request, exc: InvalidStateTransitionError
    ) -> JSONResponse:
        return _build_error_response(
            status_code=status.HTTP_409_CONFLICT,
            code="INVALID_STATE_TRANSITION",
            message=str(exc),
        )

    @app.exception_handler(RequestValidationError)
    async def handle_validation_error(
        _request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        return _build_error_response(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            code="REQUEST_VALIDATION_ERROR",
            message="Request payload failed strict schema validation.",
            details={"errors": exc.errors()},
        )

    @app.exception_handler(HTTPException)
    async def handle_http_exception(_request: Request, exc: HTTPException) -> JSONResponse:
        detail = exc.detail if isinstance(exc.detail, str) else "HTTP error occurred."
        return _build_error_response(
            status_code=exc.status_code,
            code=f"HTTP_{exc.status_code}",
            message=detail,
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled server exception", extra={"error_type": type(exc).__name__})
        return _build_error_response(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            code="INTERNAL_SERVER_ERROR",
            message="An internal error occurred while processing the request.",
        )
