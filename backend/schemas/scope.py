"""Strict target scope, authorization record, and execution budget schemas (P1-10)."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum

from pydantic import Field, field_validator

from backend.schemas.common import StrictModel


class OperatingMode(StrEnum):
    """APATE assessment operating modes defined in PRD §3."""

    RESEARCH_SIMULATION = "research_simulation"
    SUPERVISED_AUTONOMOUS = "supervised_autonomous"
    ASSISTED = "assisted"


class TargetScope(StrictModel):
    """Explicit allowlist and exclusion boundaries for an authorized assessment."""

    allowed_targets: list[str] = Field(
        ...,
        min_length=1,
        max_length=100,
        description="Allowed lab hostnames, IP addresses, CIDRs, or http(s) base URLs.",
    )
    excluded_targets: list[str] = Field(
        default_factory=list,
        max_length=100,
        description="Targets explicitly excluded from testing (overrides allowlist).",
    )
    allowed_ports: list[int] = Field(
        default_factory=lambda: [80, 443, 3000, 8000, 8080, 8443],
        max_length=128,
    )
    allow_active_validation: bool = Field(
        default=True,
        description="Whether approved non-destructive validation adapters may run.",
    )

    @field_validator("allowed_ports")
    @classmethod
    def validate_ports(cls, ports: list[int]) -> list[int]:
        for port in ports:
            if not (1 <= port <= 65535):
                raise ValueError(f"Port out of valid TCP/UDP range (1-65535): {port}")
        return sorted(set(ports))


class AuthorizationRecord(StrictModel):
    """Auditable authorization metadata required to create an assessment."""

    authorized_by: str = Field(..., min_length=2, max_length=255)
    authorization_reference: str = Field(
        ...,
        min_length=3,
        max_length=255,
        description="Ticket ID, lab scenario approval code, or signed scope reference.",
    )
    valid_until: datetime = Field(
        ...,
        description="UTC expiration timestamp after which execution MUST stop.",
    )
    require_human_approval_for_validation: bool = Field(
        default=False,
        description=(
            "Mandatory human interrupt before validation steps (enforced for non-simulation)."
        ),
    )


class BudgetConfig(StrictModel):
    """Hard resource and execution ceilings enforced by Orchestrator and Policy Engine."""

    max_wall_clock_seconds: int = Field(default=1800, ge=30, le=86400)
    max_tool_calls: int = Field(default=100, ge=1, le=5000)
    max_tokens: int = Field(default=250000, ge=1000, le=10000000)
    max_graph_steps: int = Field(default=50, ge=1, le=1000)
