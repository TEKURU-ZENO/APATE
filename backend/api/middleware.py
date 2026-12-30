"""HTTP request correlation, security headers, and structured access logging middleware."""

from __future__ import annotations

import time
import uuid
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from starlette.middleware.base import BaseHTTPMiddleware

from backend.config.logging import get_logger, request_id_ctx, trace_id_ctx

logger = get_logger("apate.http")


class RequestContextMiddleware(BaseHTTPMiddleware):
    """Attaches request/trace IDs, security headers, and structured latency logs."""

    async def dispatch(
        self,
        request: Request,
        call_next: Callable[[Request], Awaitable[Response]],
    ) -> Response:
        req_id = request.headers.get("X-Request-ID") or str(uuid.uuid4())
        trace_id = request.headers.get("X-Trace-ID") or request.headers.get("traceparent") or req_id

        req_token = request_id_ctx.set(req_id)
        trace_token = trace_id_ctx.set(trace_id)
        started = time.perf_counter()

        try:
            response = await call_next(request)
        finally:
            duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
            request_id_ctx.reset(req_token)
            trace_id_ctx.reset(trace_token)

        response.headers["X-Request-ID"] = req_id
        response.headers["X-Trace-ID"] = trace_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"

        logger.info(
            "HTTP request completed",
            extra={
                "method": request.method,
                "path": request.url.path,
                "status_code": response.status_code,
                "duration_ms": duration_ms,
                "request_id": req_id,
            },
        )
        return response
