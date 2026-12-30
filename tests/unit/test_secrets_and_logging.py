"""Unit tests for secret boundaries, redaction, and structured JSON logging."""

from __future__ import annotations

import json
import logging

import pytest
from backend.config.logging import StructuredJSONFormatter, request_id_ctx, trace_id_ctx
from backend.config.secrets import (
    REDACTED,
    SecretRegistry,
    build_isolated_worker_env,
)


def test_secret_registry_scrubs_registered_and_pattern_secrets() -> None:
    registry = SecretRegistry()
    registry.register("super-secret-jwt-key-9876543210")

    raw_text = (
        "Failed call with super-secret-jwt-key-9876543210 and "
        "postgresql://apate:my_db_pass@localhost:5432/apate and Bearer eyJhbGciOiJIUzI1NiJ9"
    )
    scrubbed = registry.scrub_text(raw_text)
    assert "super-secret-jwt-key-9876543210" not in scrubbed
    assert "my_db_pass" not in scrubbed
    assert "eyJhbGciOiJIUzI1NiJ9" not in scrubbed
    assert REDACTED in scrubbed

    scrubbed_map = registry.scrub_mapping(
        {"api_key": "sk-12345", "nested": {"password": "pw", "safe": "ok"}}
    )
    assert scrubbed_map["api_key"] == REDACTED
    assert scrubbed_map["nested"]["password"] == REDACTED
    assert scrubbed_map["nested"]["safe"] == "ok"


def test_isolated_worker_env_blocks_platform_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("APATE_JWT_SECRET_KEY", "top-secret-platform-key")
    env = build_isolated_worker_env({"TOOL_MODE": "safe"})
    assert "APATE_JWT_SECRET_KEY" not in env
    assert env["TOOL_MODE"] == "safe"

    with pytest.raises(ValueError):
        build_isolated_worker_env({"APATE_DATABASE_URL": "secret"})


def test_structured_json_formatter_includes_trace_and_redacts() -> None:
    formatter = StructuredJSONFormatter()
    req_tok = request_id_ctx.set("req-123")
    tr_tok = trace_id_ctx.set("trace-abc")
    try:
        record = logging.LogRecord(
            name="apate.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Header Authorization: Bearer tok123456",
            args=(),
            exc_info=None,
        )
        parsed = json.loads(formatter.format(record))
        assert parsed["request_id"] == "req-123"
        assert parsed["trace_id"] == "trace-abc"
        assert "tok123456" not in parsed["message"]
    finally:
        request_id_ctx.reset(req_tok)
        trace_id_ctx.reset(tr_tok)
