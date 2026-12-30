"""Non-destructive laboratory validation adapters & deterministic checkers (P6-13,14,17)."""

from __future__ import annotations

import hashlib
import time
from typing import Any, Protocol

import httpx

from backend.config.secrets import redact_secrets
from backend.validation_lab.test_cases.contracts import (
    ApprovedTestCase,
    ValidationOutcome,
    ValidationRunRecord,
    ValidationTaskContract,
)


class ValidationAdapter(Protocol):
    """Contract implemented by strictly non-destructive validation adapters."""

    test_case: ApprovedTestCase

    async def run_once(
        self, task: ValidationTaskContract, run_index: int
    ) -> ValidationRunRecord: ...


class ConfigHeaderValidationAdapter:
    """Non-destructively verifies CORS wildcard and missing security headers via read-only GET."""

    test_case = ApprovedTestCase(
        test_case_id="val.http.config_headers",
        adapter_name="config_header_validator",
        cwe_ids=["CWE-942", "CWE-16", "CWE-319"],
        description="Read-only HTTP request verifying CORS origin reflection and security headers.",
        non_destructive=True,
    )

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def run_once(
        self, task: ValidationTaskContract, run_index: int
    ) -> ValidationRunRecord:
        started = time.perf_counter()
        url = _normalize_url(task.target, task.port)
        probe_origin = "https://untrusted-audit.apate.lab"
        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            timeout=self.test_case.max_timeout_seconds,
        ) as client:
            resp = await client.get(url, headers={"Origin": probe_origin})

        headers = {k.lower(): v for k, v in resp.headers.items()}
        acao = headers.get("access-control-allow-origin", "")
        check_mode = str(task.parameters.get("check", "cors_wildcard"))

        if check_mode == "cors_wildcard":
            confirmed = acao.strip() in {"*", probe_origin}
        elif check_mode == "missing_hsts":
            confirmed = "strict-transport-security" not in headers
        else:
            missing = [
                h
                for h in ("content-security-policy", "x-frame-options", "x-content-type-options")
                if h not in headers
            ]
            confirmed = len(missing) >= 2

        outcome = ValidationOutcome.VALIDATED if confirmed else ValidationOutcome.REFUTED
        raw = redact_secrets(
            f"GET {url} -> HTTP {resp.status_code}\n"
            + "\n".join(f"{k}: {v}" for k, v in headers.items())
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return ValidationRunRecord(
            run_index=run_index,
            outcome=outcome,
            deterministic_check_passed=confirmed,
            evidence_sha256=digest,
            raw_excerpt=raw[:1024],
            observed_signals={
                "status_code": resp.status_code,
                "access_control_allow_origin": acao,
                "check_mode": check_mode,
            },
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )


class AuthzBoundaryValidationAdapter:
    """Non-destructively tests seeded read-only access control boundaries (IDOR / BOLA)."""

    test_case = ApprovedTestCase(
        test_case_id="val.api.authz_boundary",
        adapter_name="authz_boundary_validator",
        cwe_ids=["CWE-284", "CWE-639"],
        description=(
            "Read-only comparison checking whether a low-privilege or unauthenticated lab "
            "request can read a protected synthetic lab resource."
        ),
        non_destructive=True,
    )

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport

    async def run_once(
        self, task: ValidationTaskContract, run_index: int
    ) -> ValidationRunRecord:
        started = time.perf_counter()
        base = _normalize_url(task.target, task.port).rstrip("/")
        path = str(task.parameters.get("resource_path", "/api/admin/config"))
        expected_canary = str(task.parameters.get("expected_marker", ""))
        url = f"{base}{path}"

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            timeout=self.test_case.max_timeout_seconds,
        ) as client:
            resp = await client.get(url)

        body = resp.text[:2048]
        if resp.status_code == 200 and (not expected_canary or expected_canary in body):
            outcome = ValidationOutcome.VALIDATED
            passed = True
        elif resp.status_code in {401, 403}:
            outcome = ValidationOutcome.REFUTED
            passed = False
        else:
            outcome = ValidationOutcome.INCONCLUSIVE
            passed = False

        raw = redact_secrets(f"GET {url} -> HTTP {resp.status_code}\n{body[:512]}")
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return ValidationRunRecord(
            run_index=run_index,
            outcome=outcome,
            deterministic_check_passed=passed,
            evidence_sha256=digest,
            raw_excerpt=raw,
            observed_signals={
                "url": url,
                "status_code": resp.status_code,
                "canary_matched": bool(expected_canary and expected_canary in body),
            },
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )


class ServiceExposureValidationAdapter:
    """Non-destructively verifies whether an internal service exposes an unauthenticated banner."""

    test_case = ApprovedTestCase(
        test_case_id="val.infra.service_exposure",
        adapter_name="service_exposure_validator",
        cwe_ids=["CWE-668", "CWE-285", "CWE-250"],
        description="Read-only banner/ping check verifying unauthenticated lab service exposure.",
        non_destructive=True,
    )

    def __init__(self, *, probe_fixtures: dict[str, dict[str, Any]] | None = None) -> None:
        self._fixtures = probe_fixtures or {}

    async def run_once(
        self, task: ValidationTaskContract, run_index: int
    ) -> ValidationRunRecord:
        started = time.perf_counter()
        key = f"{task.target}:{task.port or 0}"
        fixture = self._fixtures.get(key) or self._fixtures.get(task.target)
        if fixture is None:
            raw = f"No fixture/probe response for {key}"
            return ValidationRunRecord(
                run_index=run_index,
                outcome=ValidationOutcome.INCONCLUSIVE,
                deterministic_check_passed=False,
                evidence_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                raw_excerpt=raw,
                observed_signals={"reachable": False},
                duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
            )

        unauth_ok = bool(fixture.get("unauthenticated_access", False))
        banner = str(fixture.get("banner", ""))
        outcome = ValidationOutcome.VALIDATED if unauth_ok else ValidationOutcome.REFUTED
        raw = redact_secrets(f"PROBE {key} unauth={unauth_ok} banner={banner}")
        return ValidationRunRecord(
            run_index=run_index,
            outcome=outcome,
            deterministic_check_passed=unauth_ok,
            evidence_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            raw_excerpt=raw,
            observed_signals={
                "reachable": True,
                "unauthenticated_access": unauth_ok,
                "banner": banner,
            },
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )


def build_default_validation_adapters(
    *,
    http_transport: httpx.AsyncBaseTransport | None = None,
    service_probe_fixtures: dict[str, dict[str, Any]] | None = None,
) -> dict[str, ValidationAdapter]:
    adapters: list[ValidationAdapter] = [
        ConfigHeaderValidationAdapter(transport=http_transport),
        AuthzBoundaryValidationAdapter(transport=http_transport),
        ServiceExposureValidationAdapter(probe_fixtures=service_probe_fixtures),
    ]
    return {a.test_case.test_case_id: a for a in adapters}


def _normalize_url(target: str, port: int | None) -> str:
    if target.startswith(("http://", "https://")):
        return target
    scheme = "https" if port in {443, 8443} else "http"
    if port and port not in {80, 443}:
        return f"{scheme}://{target}:{port}"
    return f"{scheme}://{target}"
