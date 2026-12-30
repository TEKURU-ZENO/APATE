"""Nmap discovery adapter with safe XML parsing and allowlisted execution (P3-03, P3-07)."""

from __future__ import annotations

import asyncio
import shutil
from typing import Any, Literal
from urllib.parse import urlparse

from defusedxml import ElementTree as DefusedET

from backend.capabilities.registry.capability_registry import (
    CapabilityDefinition,
    CapabilityRequest,
)
from backend.config.secrets import build_isolated_worker_env

_ALLOWED_PROFILES: dict[str, list[str]] = {
    "quick_connect": ["-sT", "-sV", "-Pn", "-T3", "--open"],
    "service_version": ["-sT", "-sV", "--version-light", "-Pn", "--open"],
}


def parse_nmap_xml(xml_text: str) -> dict[str, Any]:
    """Deterministically parse Nmap XML output with defusedxml (hardened against XXE)."""
    root = DefusedET.fromstring(xml_text)
    hosts: list[dict[str, Any]] = []

    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        state = status_el.attrib.get("state", "unknown") if status_el is not None else "unknown"
        addresses = [
            {"addr": addr.attrib.get("addr", ""), "addrtype": addr.attrib.get("addrtype", "")}
            for addr in host_el.findall("address")
        ]
        hostnames = [
            hn.attrib.get("name", "")
            for hn in host_el.findall("./hostnames/hostname")
            if hn.attrib.get("name")
        ]

        services: list[dict[str, Any]] = []
        for port_el in host_el.findall("./ports/port"):
            port_state_el = port_el.find("state")
            port_state = (
                port_state_el.attrib.get("state", "unknown")
                if port_state_el is not None
                else "unknown"
            )
            if port_state != "open":
                continue
            service_el = port_el.find("service")
            cpes = [cpe.text for cpe in port_el.findall("./service/cpe") if cpe.text]
            services.append(
                {
                    "port": int(port_el.attrib["portid"]),
                    "protocol": port_el.attrib.get("protocol", "tcp"),
                    "state": port_state,
                    "service": service_el.attrib.get("name", "unknown")
                    if service_el is not None
                    else "unknown",
                    "product": service_el.attrib.get("product", "")
                    if service_el is not None
                    else "",
                    "version": service_el.attrib.get("version", "")
                    if service_el is not None
                    else "",
                    "extrainfo": service_el.attrib.get("extrainfo", "")
                    if service_el is not None
                    else "",
                    "cpes": cpes,
                }
            )

        hosts.append(
            {
                "state": state,
                "addresses": addresses,
                "hostnames": hostnames,
                "services": services,
            }
        )

    return {"hosts": hosts, "host_count": len(hosts)}


class NmapDiscoveryAdapter:
    """Isolated Nmap network & service discovery adapter (zero shell invocation)."""

    definition = CapabilityDefinition(
        name="network.service_discovery",
        tool_name="nmap",
        tool_version="7.95",
        description="Discovers open ports, services, products, versions, and CPEs via Nmap XML.",
        is_active_probe=False,
        default_timeout_seconds=60.0,
    )

    def __init__(self, *, fixture_xml_by_target: dict[str, str] | None = None) -> None:
        self._fixtures = fixture_xml_by_target or {}
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if self._fixtures else "live"
        )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        target_host = self._extract_host(request.target)
        if self.execution_mode == "fixture":
            if target_host in self._fixtures:
                xml_text = self._fixtures[target_host]
                return parse_nmap_xml(xml_text), xml_text
            if request.target in self._fixtures:
                xml_text = self._fixtures[request.target]
                return parse_nmap_xml(xml_text), xml_text
            raise KeyError(f"No Nmap fixture registered for target '{request.target}'.")

        nmap_bin = shutil.which("nmap")
        if not nmap_bin:
            raise FileNotFoundError(
                "nmap binary not found on PATH; configure Docker lab runner or fixture XML."
            )

        profile = str(request.parameters.get("profile", "quick_connect"))
        flags = _ALLOWED_PROFILES.get(profile)
        if flags is None:
            raise ValueError(f"Unsupported Nmap profile '{profile}'.")

        ports_param = request.parameters.get("ports")
        args = [nmap_bin, *flags, "-oX", "-"]
        if isinstance(ports_param, list) and ports_param:
            clean_ports = ",".join(str(int(p)) for p in ports_param if 1 <= int(p) <= 65535)
            if clean_ports:
                args.extend(["-p", clean_ports])
        args.append(target_host)

        proc = await asyncio.create_subprocess_exec(
            *args,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=build_isolated_worker_env(),
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            raise RuntimeError(f"nmap exited with code {proc.returncode}: {stderr.decode()}")

        xml_output = stdout.decode("utf-8", errors="replace")
        return parse_nmap_xml(xml_output), xml_output

    @staticmethod
    def _extract_host(target: str) -> str:
        if "://" in target:
            parsed = urlparse(target)
            return (parsed.hostname or target).lower()
        return target.lower()
