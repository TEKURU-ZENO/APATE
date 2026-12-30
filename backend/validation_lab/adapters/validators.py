"""Non-destructive laboratory validation adapters with live TCP/HTTP & tightened checks (P13.3)."""

from __future__ import annotations

import asyncio
import hashlib
import time
from typing import Any, Literal, Protocol
from urllib.parse import urlparse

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
    """Non-destructively verifies credentialed CORS and security headers via read-only GET."""

    test_case = ApprovedTestCase(
        test_case_id="val.http.config_headers",
        adapter_name="config_header_validator",
        cwe_ids=["CWE-942", "CWE-16", "CWE-319"],
        description=(
            "Read-only HTTP request verifying CORS origin reflection with credential/sensitivity "
            "context and defensive security headers."
        ),
        non_destructive=True,
    )

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if isinstance(transport, httpx.MockTransport) else "live"
        )

    async def run_once(
        self, task: ValidationTaskContract, run_index: int
    ) -> ValidationRunRecord:
        started = time.perf_counter()
        base = _normalize_url(task.target, task.port).rstrip("/")
        path = str(task.parameters.get("resource_path", ""))
        url = f"{base}{path}" if path else base
        probe_origin = "https://untrusted-audit.apate.lab"
        extra_headers = dict(task.parameters.get("request_headers", {}))
        extra_headers["Origin"] = probe_origin

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            timeout=self.test_case.max_timeout_seconds,
        ) as client:
            resp = await client.get(url, headers=extra_headers)

        headers = {k.lower(): v for k, v in resp.headers.items()}
        acao = headers.get("access-control-allow-origin", "").strip()
        acac = headers.get("access-control-allow-credentials", "").strip().lower() == "true"
        check_mode = str(task.parameters.get("check", "cors_wildcard"))
        require_creds = bool(task.parameters.get("require_credentials", False))

        if check_mode == "cors_credentialed_reflection":
            # Tightened Finding 4 semantics: proves untrusted origin reflection WITH credentials
            confirmed = acao == probe_origin and acac
        elif check_mode == "cors_wildcard":
            if require_creds:
                confirmed = acao == probe_origin and acac
            else:
                confirmed = acao in {"*", probe_origin}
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
            execution_mode=self.execution_mode,
            deterministic_check_passed=confirmed,
            evidence_sha256=digest,
            raw_excerpt=raw[:1024],
            observed_signals={
                "status_code": resp.status_code,
                "access_control_allow_origin": acao,
                "access_control_allow_credentials": acac,
                "check_mode": check_mode,
            },
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )


class AuthzBoundaryValidationAdapter:
    """Non-destructively verifies low-privilege access control boundaries & negative controls."""

    test_case = ApprovedTestCase(
        test_case_id="val.api.authz_boundary",
        adapter_name="authz_boundary_validator",
        cwe_ids=["CWE-284", "CWE-639"],
        description=(
            "Read-only check verifying whether a low-privilege or unauthenticated identity can "
            "read a protected lab resource, optionally verified alongside a 403 negative control."
        ),
        non_destructive=True,
    )

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if isinstance(transport, httpx.MockTransport) else "live"
        )

    async def run_once(
        self, task: ValidationTaskContract, run_index: int
    ) -> ValidationRunRecord:
        started = time.perf_counter()
        base = _normalize_url(task.target, task.port).rstrip("/")
        path = str(task.parameters.get("resource_path", "/api/admin/config"))
        expected_canary = str(task.parameters.get("expected_marker", ""))
        low_priv_headers = dict(task.parameters.get("low_privilege_headers", {}))
        neg_control_path = str(task.parameters.get("negative_control_path", ""))
        url = f"{base}{path}"

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,
            trust_env=False,
            timeout=self.test_case.max_timeout_seconds,
        ) as client:
            resp = await client.get(url, headers=low_priv_headers)
            neg_status: int | None = None
            if neg_control_path:
                neg_resp = await client.get(f"{base}{neg_control_path}", headers=low_priv_headers)
                neg_status = neg_resp.status_code

        body = resp.text[:2048]
        neg_control_passed = neg_status is None or neg_status in {401, 403}

        if (
            resp.status_code == 200
            and neg_control_passed
            and (not expected_canary or expected_canary in body)
        ):
            outcome = ValidationOutcome.VALIDATED
            passed = True
        elif resp.status_code in {401, 403}:
            outcome = ValidationOutcome.REFUTED
            passed = False
        else:
            outcome = ValidationOutcome.INCONCLUSIVE
            passed = False

        raw = redact_secrets(
            f"GET {url} -> HTTP {resp.status_code} (neg_control={neg_status})\n{body[:512]}"
        )
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        return ValidationRunRecord(
            run_index=run_index,
            outcome=outcome,
            execution_mode=self.execution_mode,
            deterministic_check_passed=passed,
            evidence_sha256=digest,
            raw_excerpt=raw,
            observed_signals={
                "url": url,
                "status_code": resp.status_code,
                "negative_control_status": neg_status,
                "canary_matched": bool(expected_canary and expected_canary in body),
            },
            duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
        )


class ServiceExposureValidationAdapter:
    """Verifies unauthenticated internal service exposure via live TCP PING or explicit fixtures."""

    test_case = ApprovedTestCase(
        test_case_id="val.infra.service_exposure",
        adapter_name="service_exposure_validator",
        cwe_ids=["CWE-668", "CWE-285", "CWE-250"],
        description=(
            "Read-only live TCP PING/banner check distinguishing unauthenticated Redis/service "
            "access from an authenticated or closed port."
        ),
        non_destructive=True,
    )

    def __init__(self, *, probe_fixtures: dict[str, dict[str, Any]] | None = None) -> None:
        self._fixtures = probe_fixtures or {}
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if self._fixtures else "live"
        )

    async def run_once(
        self, task: ValidationTaskContract, run_index: int
    ) -> ValidationRunRecord:
        started = time.perf_counter()
        host = _extract_host(task.target)
        port = task.port or 6379
        key = f"{host}:{port}"

        if self.execution_mode == "fixture":
            fixture = self._fixtures.get(key) or self._fixtures.get(task.target)
            if fixture is None:
                raw = f"No fixture registered for {key}"
                return ValidationRunRecord(
                    run_index=run_index,
                    outcome=ValidationOutcome.INCONCLUSIVE,
                    execution_mode="fixture",
                    deterministic_check_passed=False,
                    evidence_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                    raw_excerpt=raw,
                    observed_signals={"reachable": False},
                    duration_ms=round((time.perf_counter() - started) * 1000.0, 2),
                )
            unauth_ok = bool(fixture.get("unauthenticated_access", False))
            banner = str(fixture.get("banner", ""))
            outcome = ValidationOutcome.VALIDATED if unauth_ok else ValidationOutcome.REFUTED
            raw = redact_secrets(f"FIXTURE PROBE {key} unauth={unauth_ok} banner={banner}")
            return ValidationRunRecord(
                run_index=run_index,
                outcome=outcome,
                execution_mode="fixture",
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

        # Live read-only TCP probe (e.g., Redis PING -> expects +PONG vs -NOAUTH)
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=min(5.0, self.test_case.max_timeout_seconds),
            )
            try:
                if port == 6379:
                    writer.write(b"PING\r\n")
                    await writer.drain()
                banner_bytes = await asyncio.wait_for(reader.read(256), timeout=3.0)
            finally:
                writer.close()
                await writer.wait_closed()
            banner = banner_bytes.decode("utf-8", errors="replace").strip()
            if "+PONG" in banner:
                outcome = ValidationOutcome.VALIDATED
                unauth_ok = True
            elif "NOAUTH" in banner or "ERR" in banner:
                outcome = ValidationOutcome.REFUTED
                unauth_ok = False
            else:
                outcome = ValidationOutcome.INCONCLUSIVE
                unauth_ok = False
            raw = redact_secrets(f"LIVE TCP PROBE {key} response={banner!r}")
            return ValidationRunRecord(
                run_index=run_index,
                outcome=outcome,
                execution_mode="live",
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
        except Exception as exc:
            raw = redact_secrets(f"LIVE TCP PROBE {key} failed: {exc}")
            return ValidationRunRecord(
                run_index=run_index,
                outcome=ValidationOutcome.INCONCLUSIVE,
                execution_mode="live",
                deterministic_check_passed=False,
                evidence_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                raw_excerpt=raw,
                observed_signals={"reachable": False, "error": str(exc)},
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


def _extract_host(target: str) -> str:
    if "://" in target:
        parsed = urlparse(target)
        return (parsed.hostname or target).lower()
    return target.split("/")[0].lower()
