"""Technology fingerprinting adapter (WhatWeb JSON + header/body signature analysis) (P3-06)."""

from __future__ import annotations

import json
import re
from typing import Any

from backend.capabilities.registry.capability_registry import (
    CapabilityDefinition,
    CapabilityRequest,
)

_HEADER_TECH_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("server", "nginx", re.compile(r"nginx(?:/([\d.]+))?", re.IGNORECASE)),
    ("server", "apache", re.compile(r"apache(?:/([\d.]+))?", re.IGNORECASE)),
    ("server", "express", re.compile(r"express(?:/([\d.]+))?", re.IGNORECASE)),
    ("server", "werkzeug", re.compile(r"werkzeug(?:/([\d.]+))?", re.IGNORECASE)),
    ("x-powered-by", "express", re.compile(r"express(?:/([\d.]+))?", re.IGNORECASE)),
    ("x-powered-by", "php", re.compile(r"php(?:/([\d.]+))?", re.IGNORECASE)),
    ("x-powered-by", "asp.net", re.compile(r"asp\.net(?:\s+([\d.]+))?", re.IGNORECASE)),
)

_BODY_TECH_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("owasp-juice-shop", "web_application", re.compile(r"owasp\s+juice\s+shop", re.IGNORECASE)),
    ("angular", "frontend_framework", re.compile(r"ng-version=\"([\d.]+)\"", re.IGNORECASE)),
    ("dvwa", "web_application", re.compile(r"damn\s+vulnerable\s+web\s+app", re.IGNORECASE)),
    ("swagger-ui", "api_documentation", re.compile(r"swagger-ui|openapi", re.IGNORECASE)),
    ("spring-boot", "backend_framework", re.compile(r"whitelabel\s+error\s+page", re.IGNORECASE)),
)


def parse_whatweb_json(whatweb_json: str) -> list[dict[str, Any]]:
    """Parse WhatWeb JSON output lines into normalized technology records."""
    technologies: list[dict[str, Any]] = []
    parsed = json.loads(whatweb_json)
    entries = parsed if isinstance(parsed, list) else [parsed]
    for entry in entries:
        plugins = entry.get("plugins", {})
        if not isinstance(plugins, dict):
            continue
        for plugin_name, details in plugins.items():
            versions = details.get("version", []) if isinstance(details, dict) else []
            version = str(versions[0]) if versions else ""
            technologies.append(
                {
                    "name": plugin_name.lower(),
                    "version": version,
                    "category": "detected_plugin",
                    "evidence_source": "whatweb",
                    "confidence": 0.9 if version else 0.75,
                }
            )
    return technologies


def fingerprint_http_response(
    headers: dict[str, str],
    body: str,
    cookies: list[str] | None = None,
) -> dict[str, Any]:
    """Extract normalized technology stack, version evidence, and security-header gaps."""
    lower_headers = {k.lower(): v for k, v in headers.items()}
    detected: dict[str, dict[str, Any]] = {}

    for header_key, tech_name, pattern in _HEADER_TECH_PATTERNS:
        val = lower_headers.get(header_key, "")
        if not val:
            continue
        match = pattern.search(val)
        if match:
            version = match.group(1) if match.lastindex and match.group(1) else ""
            detected[tech_name] = {
                "name": tech_name,
                "version": version,
                "category": "server_or_runtime",
                "evidence_source": f"header:{header_key}",
                "raw_evidence": val,
                "confidence": 0.92 if version else 0.75,
            }

    for tech_name, category, pattern in _BODY_TECH_PATTERNS:
        match = pattern.search(body)
        if match:
            version = match.group(1) if match.lastindex and match.group(1) else ""
            detected[tech_name] = {
                "name": tech_name,
                "version": version,
                "category": category,
                "evidence_source": "http_body",
                "raw_evidence": match.group(0),
                "confidence": 0.88 if version else 0.78,
            }

    cookie_names = [c.lower() for c in (cookies or [])]
    if any("phpsessid" in c for c in cookie_names) and "php" not in detected:
        detected["php"] = {
            "name": "php",
            "version": "",
            "category": "server_or_runtime",
            "evidence_source": "cookie:phpsessid",
            "raw_evidence": "PHPSESSID",
            "confidence": 0.8,
        }
    if any("jsessionid" in c for c in cookie_names):
        detected["java-servlet"] = {
            "name": "java-servlet",
            "version": "",
            "category": "server_or_runtime",
            "evidence_source": "cookie:jsessionid",
            "raw_evidence": "JSESSIONID",
            "confidence": 0.8,
        }

    # Capture notable security-configuration observations
    missing_security_headers = [
        hdr
        for hdr in (
            "content-security-policy",
            "strict-transport-security",
            "x-content-type-options",
            "x-frame-options",
        )
        if hdr not in lower_headers
    ]
    cors_wildcard = lower_headers.get("access-control-allow-origin", "").strip() == "*"

    return {
        "technologies": list(detected.values()),
        "missing_security_headers": missing_security_headers,
        "cors_wildcard": cors_wildcard,
        "exposed_banners": {
            k: lower_headers[k]
            for k in ("server", "x-powered-by", "x-aspnet-version")
            if k in lower_headers
        },
    }


class TechnologyFingerprintAdapter:
    """Fingerprints web/API technologies from HTTP observations or WhatWeb JSON."""

    definition = CapabilityDefinition(
        name="web.technology_fingerprint",
        tool_name="apate-whatweb",
        tool_version="0.3.0",
        description="Extracts software technologies, versions, and HTTP config signals.",
        is_active_probe=False,
        default_timeout_seconds=10.0,
    )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        whatweb_raw = request.parameters.get("whatweb_json")
        if isinstance(whatweb_raw, str) and whatweb_raw.strip():
            techs = parse_whatweb_json(whatweb_raw)
            payload = {
                "technologies": techs,
                "missing_security_headers": [],
                "cors_wildcard": False,
            }
            return payload, whatweb_raw

        headers = request.parameters.get("headers", {})
        body = str(request.parameters.get("body", ""))
        cookies = request.parameters.get("cookies", [])
        result = fingerprint_http_response(
            headers=headers if isinstance(headers, dict) else {},
            body=body,
            cookies=cookies if isinstance(cookies, list) else [],
        )
        return result, json.dumps(result, sort_keys=True)
