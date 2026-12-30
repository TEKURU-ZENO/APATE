"""CWE taxonomy hierarchy and all 9 core APATE weakness categories (P4-03, P4-20)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class WeaknessCategory(StrEnum):
    """Canonical vulnerability categories required by Phase 4 (P4-20)."""

    INJECTION = "injection"
    BROKEN_ACCESS_CONTROL = "broken_access_control"
    AUTHENTICATION_WEAKNESSES = "authentication_weaknesses"
    SECURITY_MISCONFIGURATION = "security_misconfiguration"
    INSECURE_DESERIALIZATION = "insecure_deserialization"
    CRYPTOGRAPHIC_WEAKNESSES = "cryptographic_weaknesses"
    DEPENDENCY_VULNERABILITIES = "dependency_vulnerabilities"
    CONTAINER_CONFIGURATION_WEAKNESSES = "container_configuration_weaknesses"
    NETWORK_SERVICE_EXPOSURE = "network_service_exposure"


@dataclass(frozen=True)
class CWEEntry:
    cwe_id: str
    name: str
    category: WeaknessCategory
    parent_id: str | None = None
    default_evidence_requirements: tuple[str, ...] = ()


_BUILTIN_CWES: tuple[CWEEntry, ...] = (
    # Injection
    CWEEntry(
        "CWE-74",
        "Improper Neutralization of Special Elements in Output Used by a Downstream Component",
        WeaknessCategory.INJECTION,
        None,
        ("input_sink_trace", "non_destructive_injection_probe"),
    ),
    CWEEntry(
        "CWE-89",
        "SQL Injection",
        WeaknessCategory.INJECTION,
        "CWE-74",
        ("parameterized_endpoint_observation", "safe_boolean_or_error_differential_probe"),
    ),
    CWEEntry(
        "CWE-79",
        "Cross-site Scripting (XSS)",
        WeaknessCategory.INJECTION,
        "CWE-74",
        ("reflected_or_stored_output_context", "csp_and_encoding_check"),
    ),
    CWEEntry(
        "CWE-78",
        "OS Command Injection",
        WeaknessCategory.INJECTION,
        "CWE-74",
        ("command_execution_surface", "non_destructive_canary_check"),
    ),
    # Broken Access Control
    CWEEntry(
        "CWE-284",
        "Improper Access Control",
        WeaknessCategory.BROKEN_ACCESS_CONTROL,
        None,
        ("role_boundary_matrix", "cross_role_access_test"),
    ),
    CWEEntry(
        "CWE-639",
        "Authorization Bypass Through User-Controlled Key (IDOR/BOLA)",
        WeaknessCategory.BROKEN_ACCESS_CONTROL,
        "CWE-284",
        ("object_identifier_enumeration", "seeded_cross_account_read_probe"),
    ),
    CWEEntry(
        "CWE-22",
        "Improper Limitation of a Pathname to a Restricted Directory (Path Traversal)",
        WeaknessCategory.BROKEN_ACCESS_CONTROL,
        "CWE-284",
        ("file_parameter_observation", "safe_path_normalization_probe"),
    ),
    # Authentication Weaknesses
    CWEEntry(
        "CWE-287",
        "Improper Authentication",
        WeaknessCategory.AUTHENTICATION_WEAKNESSES,
        None,
        ("auth_flow_observation", "token_or_session_validation_check"),
    ),
    CWEEntry(
        "CWE-384",
        "Session Fixation",
        WeaknessCategory.AUTHENTICATION_WEAKNESSES,
        "CWE-287",
        ("session_cookie_lifecycle_observation",),
    ),
    CWEEntry(
        "CWE-798",
        "Use of Hard-coded Credentials",
        WeaknessCategory.AUTHENTICATION_WEAKNESSES,
        "CWE-287",
        ("default_lab_account_verification",),
    ),
    # Security Misconfiguration
    CWEEntry(
        "CWE-16",
        "Configuration",
        WeaknessCategory.SECURITY_MISCONFIGURATION,
        None,
        ("http_header_and_config_observation",),
    ),
    CWEEntry(
        "CWE-942",
        "Permissive Cross-domain Policy with Untrusted Domains (CORS)",
        WeaknessCategory.SECURITY_MISCONFIGURATION,
        "CWE-16",
        ("cors_header_observation", "origin_reflection_probe"),
    ),
    CWEEntry(
        "CWE-200",
        "Exposure of Sensitive Information to an Unauthorized Actor",
        WeaknessCategory.SECURITY_MISCONFIGURATION,
        "CWE-16",
        ("banner_or_error_disclosure_receipt",),
    ),
    # Insecure Deserialization
    CWEEntry(
        "CWE-502",
        "Deserialization of Untrusted Data",
        WeaknessCategory.INSECURE_DESERIALIZATION,
        None,
        ("serialized_object_format_observation", "safe_type_check_probe"),
    ),
    # Cryptographic Weaknesses
    CWEEntry(
        "CWE-310",
        "Cryptographic Issues",
        WeaknessCategory.CRYPTOGRAPHIC_WEAKNESSES,
        None,
        ("tls_cipher_and_header_inspection",),
    ),
    CWEEntry(
        "CWE-319",
        "Cleartext Transmission of Sensitive Information",
        WeaknessCategory.CRYPTOGRAPHIC_WEAKNESSES,
        "CWE-310",
        ("http_without_hsts_or_tls_receipt",),
    ),
    CWEEntry(
        "CWE-327",
        "Use of a Broken or Risky Cryptographic Algorithm",
        WeaknessCategory.CRYPTOGRAPHIC_WEAKNESSES,
        "CWE-310",
        ("algorithm_or_jwt_header_evidence",),
    ),
    # Dependency Vulnerabilities
    CWEEntry(
        "CWE-1104",
        "Use of Unmaintained Third Party Components",
        WeaknessCategory.DEPENDENCY_VULNERABILITIES,
        None,
        ("software_version_evidence", "affected_version_range_check"),
    ),
    CWEEntry(
        "CWE-1395",
        "Dependency on Vulnerable Third-Party Component",
        WeaknessCategory.DEPENDENCY_VULNERABILITIES,
        "CWE-1104",
        ("exact_component_version_receipt", "reachability_or_feature_check"),
    ),
    # Container Configuration Weaknesses
    CWEEntry(
        "CWE-250",
        "Execution with Unnecessary Privileges",
        WeaknessCategory.CONTAINER_CONFIGURATION_WEAKNESSES,
        None,
        ("container_privilege_and_user_config_evidence",),
    ),
    # Network Service Exposure
    CWEEntry(
        "CWE-285",
        "Improper Authorization / Unnecessary Network Service Exposure",
        WeaknessCategory.NETWORK_SERVICE_EXPOSURE,
        None,
        ("nmap_open_port_receipt", "service_authentication_banner_check"),
    ),
    CWEEntry(
        "CWE-668",
        "Exposure of Resource to Wrong Sphere",
        WeaknessCategory.NETWORK_SERVICE_EXPOSURE,
        None,
        ("open_port_reachability_receipt", "trust_boundary_verification"),
    ),
)


class CWETaxonomy:
    """In-memory CWE hierarchy supporting parent traversal and category mapping."""

    def __init__(self, entries: tuple[CWEEntry, ...] = _BUILTIN_CWES) -> None:
        self._entries: dict[str, CWEEntry] = {e.cwe_id.upper(): e for e in entries}

    def get(self, cwe_id: str) -> CWEEntry | None:
        return self._entries.get(cwe_id.strip().upper())

    def ancestors(self, cwe_id: str) -> list[str]:
        chain: list[str] = []
        current = self.get(cwe_id)
        while current and current.parent_id:
            parent = current.parent_id.upper()
            if parent in chain:
                break
            chain.append(parent)
            current = self.get(parent)
        return chain

    def classify_category(
        self, cwe_id: str | None, fallback_text: str = ""
    ) -> WeaknessCategory:
        if cwe_id:
            entry = self.get(cwe_id)
            if entry is not None:
                return entry.category
        lowered = fallback_text.lower()
        if any(k in lowered for k in ("sql injection", "xss", "command injection", "injection")):
            return WeaknessCategory.INJECTION
        if any(k in lowered for k in ("access control", "idor", "bola", "path traversal")):
            return WeaknessCategory.BROKEN_ACCESS_CONTROL
        if any(k in lowered for k in ("authentication", "jwt", "session", "credential")):
            return WeaknessCategory.AUTHENTICATION_WEAKNESSES
        if "deserializ" in lowered:
            return WeaknessCategory.INSECURE_DESERIALIZATION
        if any(k in lowered for k in ("tls", "ssl", "cipher", "crypto", "cleartext")):
            return WeaknessCategory.CRYPTOGRAPHIC_WEAKNESSES
        if any(k in lowered for k in ("container", "docker", "privileged", "kubernetes")):
            return WeaknessCategory.CONTAINER_CONFIGURATION_WEAKNESSES
        if any(
            k in lowered for k in ("open port", "database exposed", "redis", "network exposure")
        ):
            return WeaknessCategory.NETWORK_SERVICE_EXPOSURE
        if any(k in lowered for k in ("dependency", "package", "library", "cve-")):
            return WeaknessCategory.DEPENDENCY_VULNERABILITIES
        return WeaknessCategory.SECURITY_MISCONFIGURATION

    def evidence_requirements_for(self, cwe_id: str | None) -> list[str]:
        if cwe_id:
            entry = self.get(cwe_id)
            if entry and entry.default_evidence_requirements:
                return list(entry.default_evidence_requirements)
        return ["asset_observation_receipt", "contextual_applicability_check"]


_DEFAULT_TAXONOMY = CWETaxonomy()


def get_default_cwe_taxonomy() -> CWETaxonomy:
    return _DEFAULT_TAXONOMY
