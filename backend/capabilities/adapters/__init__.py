"""Discovery and enumeration capability adapters (Nmap, httpx, DNS, Technology Fingerprint)."""

from backend.capabilities.adapters.dns_adapter import DNSObservationAdapter
from backend.capabilities.adapters.fingerprint_adapter import (
    TechnologyFingerprintAdapter,
    fingerprint_http_response,
    parse_whatweb_json,
)
from backend.capabilities.adapters.httpx_adapter import HTTPServiceAdapter
from backend.capabilities.adapters.nmap_adapter import NmapDiscoveryAdapter, parse_nmap_xml

__all__ = [
    "DNSObservationAdapter",
    "HTTPServiceAdapter",
    "NmapDiscoveryAdapter",
    "TechnologyFingerprintAdapter",
    "fingerprint_http_response",
    "parse_nmap_xml",
    "parse_whatweb_json",
]
