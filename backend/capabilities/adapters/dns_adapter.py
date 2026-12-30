"""DNS observation collection adapter (P3-05)."""

from __future__ import annotations

import asyncio
import socket
from collections.abc import Awaitable, Callable
from typing import Any
from urllib.parse import urlparse

from backend.capabilities.registry.capability_registry import (
    CapabilityDefinition,
    CapabilityRequest,
)

DNSResolverFn = Callable[[str], Awaitable[dict[str, list[str]]]]


class DNSObservationAdapter:
    """Collects A/AAAA/canonical hostname observations for authorized targets."""

    definition = CapabilityDefinition(
        name="dns.observation",
        tool_name="apate-dns",
        tool_version="0.3.0",
        description="Resolves authorized hostnames to IPv4/IPv6 addresses and canonical names.",
        is_active_probe=False,
        default_timeout_seconds=10.0,
    )

    def __init__(self, *, resolver: DNSResolverFn | None = None) -> None:
        self._resolver = resolver

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        hostname = self._extract_hostname(request.target)
        if self._resolver is not None:
            records = await self._resolver(hostname)
        else:
            records = await self._system_resolve(hostname)

        normalized: dict[str, Any] = {
            "hostname": hostname,
            "a_records": sorted(set(records.get("A", []))),
            "aaaa_records": sorted(set(records.get("AAAA", []))),
            "cname_records": sorted(set(records.get("CNAME", []))),
            "txt_records": list(records.get("TXT", [])),
        }
        raw = (
            f"DNS {hostname}: A={normalized['a_records']} "
            f"AAAA={normalized['aaaa_records']} CNAME={normalized['cname_records']}"
        )
        return normalized, raw

    @staticmethod
    def _extract_hostname(target: str) -> str:
        if "://" in target:
            parsed = urlparse(target)
            return (parsed.hostname or target).lower()
        return target.split("/")[0].lower()

    @staticmethod
    async def _system_resolve(hostname: str) -> dict[str, list[str]]:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        a_records: list[str] = []
        aaaa_records: list[str] = []
        for family, _socktype, _proto, _canonname, sockaddr in infos:
            ip = str(sockaddr[0])
            if family == socket.AF_INET:
                a_records.append(ip)
            elif family == socket.AF_INET6:
                aaaa_records.append(ip)
        return {"A": a_records, "AAAA": aaaa_records, "CNAME": [], "TXT": []}
