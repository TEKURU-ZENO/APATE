"""Deterministic fail-closed target and authorization scope validator (P1-10, L1).

Enforces:
- Non-expired authorization window.
- Explicit rejection of cloud metadata/link-local ranges (e.g., 169.254.0.0/16, fe80::/10).
- Explicit rejection of overly broad CIDRs (e.g., 0.0.0.0/0, /8).
- In Research Simulation Mode (default), restricts targets strictly to isolated
  laboratory hostnames (*.apate.lab, *.local, localhost) or RFC1918/loopback IPs/CIDRs
  unless `allow_external_targets=True` is explicitly enabled in config.
- Exclusions always take precedence over allowlists.
"""

from __future__ import annotations

import ipaddress
import re
from datetime import UTC, datetime
from urllib.parse import urlparse

from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)

_LAB_HOST_SUFFIXES: tuple[str, ...] = (".lab", ".apate.lab", ".local", ".internal", ".test")
_LAB_EXACT_HOSTS: frozenset[str] = frozenset(
    {"localhost", "juice-shop", "dvwa", "webgoat", "apate-lab-api", "apate-lab-infra"}
)
_FORBIDDEN_HOSTNAMES: frozenset[str] = frozenset(
    {
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "metadata.azure.com",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_FORBIDDEN_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("169.254.0.0/16"),  # AWS/GCP/Azure link-local metadata
    ipaddress.ip_network("100.64.0.0/10"),   # Carrier-grade NAT
    ipaddress.ip_network("fe80::/10"),       # IPv6 link-local
    ipaddress.ip_network("ff00::/8"),        # IPv6 multicast
    ipaddress.ip_network("224.0.0.0/4"),     # IPv4 multicast
)


class ScopeValidationError(ValueError):
    """Raised when an assessment scope or target violates L1 safety policy."""

    def __init__(self, message: str, violations: list[str] | None = None) -> None:
        super().__init__(message)
        self.violations = violations or [message]


class ScopeValidator:
    """Deterministic validator for assessment scope creation and runtime target checks."""

    def __init__(self, allow_external_targets: bool = False) -> None:
        self._allow_external_targets = allow_external_targets

    def validate_assessment_scope(
        self,
        scope: TargetScope,
        auth_record: AuthorizationRecord,
        mode: OperatingMode,
        now: datetime | None = None,
    ) -> None:
        """Validate scope, authorization window, and operating mode invariants."""
        current_time = now or datetime.now(tz=UTC)
        violations: list[str] = []

        valid_until = auth_record.valid_until
        if valid_until.tzinfo is None:
            valid_until = valid_until.replace(tzinfo=UTC)
        if valid_until <= current_time:
            violations.append("Authorization window has already expired (valid_until <= now).")

        if (
            mode in {OperatingMode.SUPERVISED_AUTONOMOUS, OperatingMode.ASSISTED}
            and scope.allow_active_validation
            and not auth_record.require_human_approval_for_validation
        ):
            violations.append(
                f"Operating mode '{mode.value}' requires "
                "require_human_approval_for_validation=True when active validation is enabled."
            )

        normalized_exclusions = {self._extract_host_or_cidr(t) for t in scope.excluded_targets}
        remaining_allowed = 0

        for raw_target in scope.allowed_targets:
            try:
                normalized = self._extract_host_or_cidr(raw_target)
            except ScopeValidationError as exc:
                violations.append(str(exc))
                continue

            if normalized in normalized_exclusions:
                continue

            self._check_target_safety(normalized, mode, violations)
            remaining_allowed += 1

        if remaining_allowed == 0 and not violations:
            violations.append("All allowed_targets are excluded; effective scope is empty.")

        if violations:
            raise ScopeValidationError(
                f"Scope policy validation failed with {len(violations)} violation(s).",
                violations=violations,
            )

    def is_target_in_scope(self, candidate: str, scope: TargetScope) -> bool:
        """Check at runtime whether a single target/IP/URL falls inside authorized scope."""
        try:
            norm_candidate = self._extract_host_or_cidr(candidate)
        except ScopeValidationError:
            return False

        # Exclusions always win
        for excl in scope.excluded_targets:
            if self._matches(norm_candidate, self._extract_host_or_cidr(excl)):
                return False

        for allowed in scope.allowed_targets:
            if self._matches(norm_candidate, self._extract_host_or_cidr(allowed)):
                return True
        return False

    def _extract_host_or_cidr(self, raw: str) -> str:
        text = raw.strip()
        if not text or any(ch.isspace() for ch in text):
            raise ScopeValidationError(f"Invalid target syntax (blank or whitespace): {raw!r}")
        if "*" in text or ";" in text or "|" in text or "`" in text or "$" in text:
            raise ScopeValidationError(
                f"Wildcard or shell metacharacters forbidden in target: {raw!r}"
            )

        if "://" in text:
            parsed = urlparse(text)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                raise ScopeValidationError(
                    f"Only http(s) URLs with valid host are allowed: {raw!r}"
                )
            return parsed.hostname.lower()

        return text.lower()

    def _check_target_safety(
        self, target: str, mode: OperatingMode, violations: list[str]
    ) -> None:
        # Try IP address or CIDR network first
        try:
            net = ipaddress.ip_network(target, strict=False)
            if (isinstance(net, ipaddress.IPv4Network) and net.prefixlen < 16) or (
                isinstance(net, ipaddress.IPv6Network) and net.prefixlen < 64
            ):
                violations.append(
                    f"Target CIDR '{target}' is excessively broad (min /16 IPv4 or /64 IPv6)."
                )
                return

            for forbidden in _FORBIDDEN_NETWORKS:
                if net.version == forbidden.version and net.overlaps(forbidden):
                    violations.append(
                        f"Target '{target}' overlaps forbidden link-local/metadata/multicast range "
                        f"{forbidden}."
                    )
                    return

            if (
                mode == OperatingMode.RESEARCH_SIMULATION or not self._allow_external_targets
            ) and not (net.is_private or net.is_loopback):
                violations.append(
                    f"Target '{target}' is a public/external network, prohibited in "
                    f"'{mode.value}' mode when allow_external_targets=False."
                )
            return
        except ValueError:
            pass

        # Otherwise validate as hostname
        if not _HOSTNAME_RE.match(target):
            violations.append(f"Invalid hostname or IP/CIDR target: {target!r}")
            return

        if target in _FORBIDDEN_HOSTNAMES or target.endswith(".google.internal"):
            violations.append(
                f"Target hostname '{target}' is a forbidden cloud metadata endpoint."
            )
            return

        if mode == OperatingMode.RESEARCH_SIMULATION or not self._allow_external_targets:
            is_lab_host = target in _LAB_EXACT_HOSTS or target.endswith(_LAB_HOST_SUFFIXES)
            if not is_lab_host:
                violations.append(
                    f"External hostname '{target}' is prohibited in '{mode.value}' mode. "
                    "Use isolated lab hostnames (*.apate.lab, *.local, localhost) or private IPs."
                )

    def _matches(self, candidate: str, rule: str) -> bool:
        if candidate == rule:
            return True
        try:
            cand_net = ipaddress.ip_network(candidate, strict=False)
            rule_net = ipaddress.ip_network(rule, strict=False)
            if isinstance(cand_net, ipaddress.IPv4Network) and isinstance(
                rule_net, ipaddress.IPv4Network
            ):
                return cand_net.subnet_of(rule_net)
            if isinstance(cand_net, ipaddress.IPv6Network) and isinstance(
                rule_net, ipaddress.IPv6Network
            ):
                return cand_net.subnet_of(rule_net)
        except ValueError:
            return False
        return False
