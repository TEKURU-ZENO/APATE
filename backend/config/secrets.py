"""Secret management boundaries and redaction guards for APATE (P1-22).

Platform secrets (DB credentials, JWT signing keys, LLM API keys) MUST NEVER leak
into logs, LLM prompts, tool execution containers, evidence artifacts, or reports.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from typing import Any

from pydantic import SecretStr

REDACTED = "[REDACTED]"

# Patterns matching common credential tokens and URI passwords
_CREDENTIAL_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(bearer\s+)[A-Za-z0-9\-._~+/]+=*"),
    re.compile(r"(?i)(api[_-]?key|secret|password|token|authorization)\s*[:=]\s*['\"]?[^\s,'\";]+"),
    re.compile(r"(://[^:/@\s]+:)([^@\s]+)(@)"),
)

# Environment variable prefixes allowed inside isolated tool-execution subprocesses/containers
_SAFE_SUBPROCESS_ENV_KEYS: frozenset[str] = frozenset(
    {"PATH", "LANG", "LC_ALL", "TZ", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT"}
)


class SecretRegistry:
    """Tracks registered runtime secrets so they can be deterministically scrubbed."""

    def __init__(self) -> None:
        self._secrets: set[str] = set()

    def register(self, value: str | SecretStr | None) -> None:
        if value is None:
            return
        raw = value.get_secret_value() if isinstance(value, SecretStr) else value
        if raw and len(raw) >= 6:
            self._secrets.add(raw)

    def scrub_text(self, text: str) -> str:
        result = text
        for secret in self._secrets:
            if secret in result:
                result = result.replace(secret, REDACTED)
        result = _CREDENTIAL_PATTERNS[0].sub(rf"\1{REDACTED}", result)
        result = _CREDENTIAL_PATTERNS[1].sub(rf"\1={REDACTED}", result)
        result = _CREDENTIAL_PATTERNS[2].sub(rf"\1{REDACTED}\3", result)
        return result

    def scrub_mapping(self, data: Mapping[str, Any]) -> dict[str, Any]:
        cleaned: dict[str, Any] = {}
        for key, value in data.items():
            lowered = key.lower()
            if any(
                sensitive in lowered
                for sensitive in ("password", "secret", "token", "api_key", "apikey", "private_key")
            ):
                cleaned[key] = REDACTED
            elif isinstance(value, str):
                cleaned[key] = self.scrub_text(value)
            elif isinstance(value, Mapping):
                cleaned[key] = self.scrub_mapping(value)
            elif isinstance(value, list):
                cleaned[key] = [
                    self.scrub_mapping(item)
                    if isinstance(item, Mapping)
                    else self.scrub_text(item)
                    if isinstance(item, str)
                    else item
                    for item in value
                ]
            else:
                cleaned[key] = value
        return cleaned


_global_secret_registry = SecretRegistry()


def get_secret_registry() -> SecretRegistry:
    """Return the process-wide secret registry."""
    return _global_secret_registry


def redact_secrets(value: Any) -> Any:
    """Redact registered secrets and credential patterns from strings, dicts, or lists."""
    registry = get_secret_registry()
    if isinstance(value, str):
        return registry.scrub_text(value)
    if isinstance(value, Mapping):
        return registry.scrub_mapping(value)
    if isinstance(value, list):
        return [redact_secrets(item) for item in value]
    return value


def build_isolated_worker_env(
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build a minimal environment dictionary for tool workers with zero platform secrets."""
    isolated: dict[str, str] = {
        key: val for key, val in os.environ.items() if key in _SAFE_SUBPROCESS_ENV_KEYS
    }
    if extra_env:
        for key, val in extra_env.items():
            if key.upper().startswith("APATE_"):
                raise ValueError(f"Refusing to pass platform variable {key!r} to isolated worker")
            isolated[key] = val
    return isolated
