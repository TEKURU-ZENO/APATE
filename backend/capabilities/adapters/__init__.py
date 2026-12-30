"""All planned APATE capability adapters (Nmap, httpx, DNS, WhatWeb, Semgrep, Trivy, Syft, ZAP)."""

from backend.capabilities.adapters.dns_adapter import DNSObservationAdapter
from backend.capabilities.adapters.fingerprint_adapter import (
    TechnologyFingerprintAdapter,
    fingerprint_http_response,
    parse_whatweb_json,
)
from backend.capabilities.adapters.httpx_adapter import HTTPServiceAdapter
from backend.capabilities.adapters.nmap_adapter import NmapDiscoveryAdapter, parse_nmap_xml
from backend.capabilities.adapters.security_scanners import (
    NucleiTemplateAdapter,
    OWASPZAPBaselineAdapter,
    SemgrepSASTAdapter,
    SyftSBOMAdapter,
    TrivyContainerScanAdapter,
    parse_nuclei_jsonl,
    parse_semgrep_json,
    parse_syft_cyclonedx_json,
    parse_trivy_json,
    parse_zap_report_json,
)

__all__ = [
    "DNSObservationAdapter",
    "HTTPServiceAdapter",
    "NmapDiscoveryAdapter",
    "NucleiTemplateAdapter",
    "OWASPZAPBaselineAdapter",
    "SemgrepSASTAdapter",
    "SyftSBOMAdapter",
    "TechnologyFingerprintAdapter",
    "TrivyContainerScanAdapter",
    "fingerprint_http_response",
    "parse_nmap_xml",
    "parse_nuclei_jsonl",
    "parse_semgrep_json",
    "parse_syft_cyclonedx_json",
    "parse_trivy_json",
    "parse_whatweb_json",
    "parse_zap_report_json",
]
