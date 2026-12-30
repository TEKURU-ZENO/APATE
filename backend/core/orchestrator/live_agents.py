"""Live specialist agent factory wiring all 10 production agents + signed scope + validation."""

from __future__ import annotations

from backend.agents.application_analysis.agent import ApplicationAnalysisAgent
from backend.agents.asset_intelligence import SharedAssetInventory
from backend.agents.attack_graph.agent import AttackGraphAgent
from backend.agents.enumeration.agent import EnumerationAgent
from backend.agents.evidence.agent import EvidenceCollectionAgent
from backend.agents.impact_assessment.agent import ImpactAssessmentAgent
from backend.agents.infrastructure_analysis.agent import InfrastructureAnalysisAgent
from backend.agents.reconnaissance.agent import ReconnaissanceAgent
from backend.agents.reporting.agent import ReportingAgent
from backend.agents.validation.agent import ValidationAgent
from backend.agents.vulnerability_research.agent import VulnerabilityResearchAgent
from backend.capabilities.execution.engine import CapabilityExecutionEngine
from backend.core.model_gateway import UnifiedModelGateway
from backend.core.orchestrator.mock_agents import BaseSpecialistAgent
from backend.core.state.contracts import AgentRole
from backend.evidence.store import EvidenceObjectStore
from backend.intelligence.advisories.ingestion import VulnerabilityKnowledgeStore
from backend.memory.episodic.store import EpisodicMemoryStore
from backend.validation_lab.adapters.validators import (
    AuthzBoundaryValidationAdapter,
    ConfigHeaderValidationAdapter,
    ServiceExposureValidationAdapter,
)
from backend.validation_lab.environments.orchestrator import LabEnvironmentOrchestrator
from backend.validation_lab.recovery.engine import ControlledValidationEngine


def build_live_validation_engine() -> ControlledValidationEngine:
    """Instantiate ControlledValidationEngine with all live non-destructive validation adapters."""
    cfg_adapter = ConfigHeaderValidationAdapter()
    authz_adapter = AuthzBoundaryValidationAdapter()
    svc_adapter = ServiceExposureValidationAdapter()
    return ControlledValidationEngine(
        adapters={
            cfg_adapter.test_case.test_case_id: cfg_adapter,
            authz_adapter.test_case.test_case_id: authz_adapter,
            svc_adapter.test_case.test_case_id: svc_adapter,
        },
        lab_orchestrator=LabEnvironmentOrchestrator(),
    )


class LiveOrchestratorContext:
    """Shared live execution context across all 10 production APATE agents."""

    def __init__(
        self,
        *,
        execution_engine: CapabilityExecutionEngine,
        knowledge_store: VulnerabilityKnowledgeStore,
        gateway: UnifiedModelGateway | None = None,
        validation_engine: ControlledValidationEngine | None = None,
        evidence_store: EvidenceObjectStore | None = None,
        inventory: SharedAssetInventory | None = None,
        scope_token: str | None = None,
        use_shared_memory: bool = True,
        attach_live_validation: bool = False,
    ) -> None:
        self.execution_engine = execution_engine
        self.knowledge_store = knowledge_store
        self.gateway = gateway or UnifiedModelGateway()
        self.validation_engine = validation_engine or (
            build_live_validation_engine() if attach_live_validation else None
        )
        self.evidence_store = evidence_store or EvidenceObjectStore()
        self.inventory = inventory or SharedAssetInventory()
        self.scope_token = scope_token
        self.episodic_memory: EpisodicMemoryStore | None = (
            EpisodicMemoryStore() if use_shared_memory else None
        )


def build_live_specialist_agents(
    ctx: LiveOrchestratorContext,
) -> dict[AgentRole, BaseSpecialistAgent]:
    """Wire production APATE agents directly into LangGraph with signed scope & validation."""
    agents: dict[AgentRole, BaseSpecialistAgent] = {
        AgentRole.RECONNAISSANCE: ReconnaissanceAgent(
            execution_engine=ctx.execution_engine,
            gateway=ctx.gateway,
            inventory=ctx.inventory,
            scope_token=ctx.scope_token,
        ),
        AgentRole.ENUMERATION: EnumerationAgent(
            execution_engine=ctx.execution_engine,
            gateway=ctx.gateway,
            inventory=ctx.inventory,
            scope_token=ctx.scope_token,
        ),
        AgentRole.VULNERABILITY_RESEARCH: VulnerabilityResearchAgent(
            knowledge_store=ctx.knowledge_store,
            gateway=ctx.gateway,
            inventory=ctx.inventory,
        ),
        AgentRole.APPLICATION_ANALYSIS: ApplicationAnalysisAgent(
            gateway=ctx.gateway,
            inventory=ctx.inventory,
        ),
        AgentRole.INFRASTRUCTURE_ANALYSIS: InfrastructureAnalysisAgent(
            gateway=ctx.gateway,
            inventory=ctx.inventory,
        ),
        AgentRole.ATTACK_GRAPH: AttackGraphAgent(gateway=ctx.gateway),
        AgentRole.IMPACT_ASSESSMENT: ImpactAssessmentAgent(gateway=ctx.gateway),
        AgentRole.EVIDENCE: EvidenceCollectionAgent(
            evidence_store=ctx.evidence_store,
            gateway=ctx.gateway,
        ),
        AgentRole.REPORTING: ReportingAgent(gateway=ctx.gateway),
    }
    if ctx.validation_engine is not None:
        agents[AgentRole.VALIDATION] = ValidationAgent(
            validation_engine=ctx.validation_engine,
            gateway=ctx.gateway,
        )
    return agents


__all__ = [
    "LiveOrchestratorContext",
    "build_live_specialist_agents",
    "build_live_validation_engine",
]
