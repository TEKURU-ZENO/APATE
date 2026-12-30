"""HTTP service identification adapter using httpx with scope-safe redirect checks (P3-04)."""

from __future__ import annotations

import re
from typing import Any, Literal

import httpx

from backend.capabilities.registry.capability_registry import (
    CapabilityDefinition,
    CapabilityRequest,
)

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


class HTTPServiceAdapter:
    """Identifies HTTP/HTTPS services, status codes, headers, titles, and cookies."""

    definition = CapabilityDefinition(
        name="http.service_identification",
        tool_name="httpx",
        tool_version=httpx.__version__,
        description="Probes authorized HTTP(S) endpoints for metadata, headers, and banners.",
        is_active_probe=False,
        default_timeout_seconds=15.0,
    )

    def __init__(self, *, transport: httpx.AsyncBaseTransport | None = None) -> None:
        self._transport = transport
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if isinstance(transport, httpx.MockTransport) else "live"
        )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        url = self._normalize_url(request.target, request.port)
        timeout = request.timeout_seconds or self.definition.default_timeout_seconds

        async with httpx.AsyncClient(
            transport=self._transport,
            follow_redirects=False,  # Explicit no auto-redirect prevents SSRF/scope-escape (T-02)
            trust_env=False,  # Never route isolated lab requests through ambient proxy env vars
            timeout=timeout,
            headers={"User-Agent": "APATE-Recon/0.3 (Authorized-Lab-Assessment)"},
        ) as client:
            response = await client.get(url)

        body_preview = response.text[:4096]
        title_match = _TITLE_RE.search(body_preview)
        title = " ".join(title_match.group(1).split()) if title_match else ""
        headers_dict = {k.lower(): v for k, v in response.headers.items()}
        cookies = list(response.cookies.keys())

        normalized: dict[str, Any] = {
            "url": str(response.url),
            "status_code": response.status_code,
            "title": title,
            "server": headers_dict.get("server", ""),
            "powered_by": headers_dict.get("x-powered-by", ""),
            "content_type": headers_dict.get("content-type", ""),
            "headers": headers_dict,
            "cookies": cookies,
            "redirect_location": headers_dict.get("location", ""),
            "body_snippet": body_preview[:1024],
        }
        raw = (
            f"HTTP {response.status_code} {response.url}\n"
            + "\n".join(f"{k}: {v}" for k, v in headers_dict.items())
            + f"\n\n{body_preview[:512]}"
        )
        return normalized, raw

    @staticmethod
    def _normalize_url(target: str, port: int | None) -> str:
        if target.startswith(("http://", "https://")):
            return target
        scheme = "https" if port in {443, 8443} else "http"
        if port and port not in {80, 443}:
            return f"{scheme}://{target}:{port}"
        return f"{scheme}://{target}"
