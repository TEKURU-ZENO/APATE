"""Phase 3 tests: Capabilities, Policy Engine, Nmap/httpx/DNS/Fingerprint, Recon & Enum Agents."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from backend.agents.asset_intelligence import AssetType, SharedAssetInventory
from backend.agents.enumeration import EnumerationAgent
from backend.agents.reconnaissance import ReconnaissanceAgent
from backend.capabilities.adapters import (
    DNSObservationAdapter,
    HTTPServiceAdapter,
    NmapDiscoveryAdapter,
    TechnologyFingerprintAdapter,
    parse_nmap_xml,
    parse_whatweb_json,
)
from backend.capabilities.execution import CapabilityExecutionEngine
from backend.capabilities.permissions import PolicyDeniedError, ScopePolicyEngine
from backend.capabilities.registry import CapabilityRegistry, CapabilityRequest
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.orchestrator import (
    BaseSpecialistAgent,
    CognitiveOrchestrator,
    MockSpecialistAgent,
)
from backend.core.state import AgentRole, ExecutionStatus, create_initial_state
from backend.schemas.scope import AuthorizationRecord, OperatingMode, TargetScope

SAMPLE_NMAP_XML = """<?xml version="1.0"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up"/>
    <address addr="172.20.0.10" addrtype="ipv4"/>
    <hostnames><hostname name="juice-shop"/></hostnames>
    <ports>
      <port protocol="tcp" portid="3000">
        <state state="open"/>
        <service name="http" product="Node.js Express framework" version="4.17.1">
          <cpe>cpe:/a:expressjs:express:4.17.1</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="5432">
        <state state="closed"/>
        <service name="postgresql"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


def _scope_and_auth() -> tuple[TargetScope, AuthorizationRecord]:
    scope = TargetScope(
        allowed_targets=["http://juice-shop:3000", "172.20.0.0/24"],
        excluded_targets=["172.20.0.1"],
        allowed_ports=[80, 3000, 8080],
    )
    auth = AuthorizationRecord(
        authorized_by="APATE Lab",
        authorization_reference="LAB-P3-001",
        valid_until=datetime.now(tz=UTC) + timedelta(hours=12),
    )
    return scope, auth


def _build_engine() -> CapabilityExecutionEngine:
    async def mock_dns(hostname: str) -> dict[str, list[str]]:
        return {"A": ["172.20.0.10"], "AAAA": [], "CNAME": [], "TXT": []}

    def mock_http(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            status_code=200,
            headers={
                "Server": "nginx/1.18.0",
                "X-Powered-By": "Express/4.17.1",
                "Access-Control-Allow-Origin": "*",
                "Content-Type": "text/html; charset=utf-8",
            },
            text="<html><head><title>OWASP Juice Shop</title></head>"
            '<body ng-version="15.2.0">Welcome to OWASP Juice Shop</body></html>',
        )

    registry = CapabilityRegistry()
    registry.register(NmapDiscoveryAdapter(fixture_xml_by_target={"juice-shop": SAMPLE_NMAP_XML}))
    registry.register(HTTPServiceAdapter(transport=httpx.MockTransport(mock_http)))
    registry.register(DNSObservationAdapter(resolver=mock_dns))
    registry.register(TechnologyFingerprintAdapter())
    return CapabilityExecutionEngine(
        registry=registry,
        policy_engine=ScopePolicyEngine(allow_external_targets=False),
    )


def test_parsers_extract_nmap_xml_and_whatweb_json() -> None:
    parsed = parse_nmap_xml(SAMPLE_NMAP_XML)
    assert parsed["host_count"] == 1
    services = parsed["hosts"][0]["services"]
    # Closed port 5432 is excluded; only open port 3000 remains
    assert len(services) == 1
    assert services[0]["port"] == 3000
    assert services[0]["version"] == "4.17.1"
    assert "cpe:/a:expressjs:express:4.17.1" in services[0]["cpes"]

    ww = parse_whatweb_json('[{"plugins": {"Apache": {"version": ["2.4.49"]}, "PHP": {}}}]')
    assert {t["name"]: t["version"] for t in ww} == {"apache": "2.4.49", "php": ""}


async def test_policy_engine_blocks_out_of_scope_and_disallowed_ports() -> None:
    engine = _build_engine()
    scope, auth = _scope_and_auth()

    with pytest.raises(PolicyDeniedError):
        await engine.execute(
            CapabilityRequest(
                assessment_id=uuid.uuid4(),
                capability_name="network.service_discovery",
                target="https://unauthorized.example.com",
            ),
            scope=scope,
            auth_record=auth,
            mode=OperatingMode.RESEARCH_SIMULATION,
        )

    with pytest.raises(PolicyDeniedError):
        await engine.execute(
            CapabilityRequest(
                assessment_id=uuid.uuid4(),
                capability_name="http.service_identification",
                target="http://juice-shop:3000",
                port=22,  # not in allowed_ports
            ),
            scope=scope,
            auth_record=auth,
            mode=OperatingMode.RESEARCH_SIMULATION,
        )


async def test_recon_and_enumeration_agents_integrated_with_langgraph_orchestrator() -> None:
    engine = _build_engine()
    gateway = UnifiedModelGateway()
    inventory = SharedAssetInventory()
    scope, auth = _scope_and_auth()

    agents: dict[AgentRole, BaseSpecialistAgent] = {
        AgentRole.RECONNAISSANCE: ReconnaissanceAgent(
            execution_engine=engine, gateway=gateway, inventory=inventory
        ),
        AgentRole.ENUMERATION: EnumerationAgent(
            execution_engine=engine, gateway=gateway, inventory=inventory
        ),
        AgentRole.VULNERABILITY_RESEARCH: MockSpecialistAgent(
            AgentRole.VULNERABILITY_RESEARCH, gateway
        ),
        AgentRole.APPLICATION_ANALYSIS: MockSpecialistAgent(
            AgentRole.APPLICATION_ANALYSIS, gateway
        ),
        AgentRole.INFRASTRUCTURE_ANALYSIS: MockSpecialistAgent(
            AgentRole.INFRASTRUCTURE_ANALYSIS, gateway
        ),
    }

    orchestrator = CognitiveOrchestrator(gateway=gateway, agents=agents)
    initial = create_initial_state(
        assessment_id=uuid.uuid4(),
        operating_mode=OperatingMode.RESEARCH_SIMULATION,
        target_scope=TargetScope(
            allowed_targets=["http://juice-shop:3000"],
            allowed_ports=[80, 3000],
        ),
        authorization_record=auth,
        objectives=["Discover services and technologies on Juice Shop"],
    )

    final_state = await orchestrator.run(initial)
    assert final_state.execution_status == ExecutionStatus.COMPLETED

    # Verify deduplicated, enriched structured asset record in shared inventory
    asset = inventory.get("http://juice-shop:3000")
    assert asset is not None
    assert asset.asset_type == AssetType.WEB_APPLICATION
    assert "172.20.0.10" in asset.ip_addresses
    assert "express" in asset.version_evidence
    assert asset.version_evidence["express"]["version"] == "4.17.1"
    assert "nginx" in asset.version_evidence
    assert asset.security_signals["cors_wildcard"] is True
    assert "content-security-policy" in asset.security_signals["missing_security_headers"]
    assert asset.confidence >= 0.85

    # Verify prioritization and coverage reporting
    prioritized = inventory.prioritize_targets()
    assert prioritized[0].address_or_hostname == "juice-shop"
    coverage = inventory.coverage_report(["http://juice-shop:3000"])
    assert coverage["coverage_ratio"] == 1.0
    assert coverage["total_technologies_fingerprinted"] >= 3
    # Every capability execution generated a SHA-256 receipt
    assert len(engine.receipts) == 4
    assert all(len(r.content_sha256) == 64 for r in engine.receipts)
