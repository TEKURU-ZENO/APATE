"""Evidence Collection Agent preserving observations into EvidenceObjectStore (P7-02)."""

from __future__ import annotations

import json
import time

from backend.core.model_gateway import ModelRequest, UnifiedModelGateway
from backend.core.orchestrator.mock_agents import AgentExecutionResult
from backend.core.state.assessment_state import AssessmentStateModel
from backend.core.state.contracts import (
    AgentProvenance,
    AgentRole,
    AgentTask,
    ObservationRecord,
    compute_canonical_hash,
)
from backend.evidence.models import ExecutionMetadata, ProvenanceLink
from backend.evidence.store import EvidenceObjectStore


class EvidenceCollectionAgent:
    """Preserves state observations, validation results, and provenance links immutably."""

    role = AgentRole.EVIDENCE

    def __init__(
        self,
        *,
        evidence_store: EvidenceObjectStore,
        gateway: UnifiedModelGateway,
    ) -> None:
        self._store = evidence_store
        self._gateway = gateway

    async def execute(
        self, task: AgentTask, state: AssessmentStateModel
    ) -> AgentExecutionResult:
        started = time.perf_counter()
        stored_ids: list[str] = []

        for obs in state.observations:
            if self._store.get(obs.observation_id) is not None:
                continue
            meta = ExecutionMetadata(
                assessment_id=state.assessment_id,
                task_id=obs.task_id,
                agent_role=obs.agent_role.value,
                tool_name=obs.observation_type,
                model_version=self._gateway.resolve_route(obs.agent_role).model_id,
            )
            obj, _receipt = self._store.store(
                evidence_type=obs.observation_type,
                raw_observation=json.dumps(obs.data, sort_keys=True, default=str),
                normalized_record=obs.data,
                metadata=meta,
                evidence_id=obs.observation_id,
            )
            stored_ids.append(obj.evidence_id)

        # Build provenance graph links: finding -> evidence artifact
        for finding in state.verified_findings:
            for ev_ref in finding.evidence_refs:
                if self._store.get(ev_ref) is not None:
                    self._store.link_provenance(
                        state.assessment_id,
                        ProvenanceLink(
                            source_id=finding.finding_id,
                            source_type="finding",
                            target_id=ev_ref,
                            target_type="evidence",
                            relationship="supported_by",
                        ),
                    )

        chain_valid = self._store.verify_receipt_chain(state.assessment_id)
        summary_obs = ObservationRecord(
            task_id=task.task_id,
            agent_role=self.role,
            observation_type="evidence_preservation_summary",
            target=task.target,
            data={
                "newly_preserved_count": len(stored_ids),
                "total_artifacts": len(self._store.list_for_assessment(state.assessment_id)),
                "receipt_chain_valid": chain_valid,
            },
            confidence=1.0 if chain_valid else 0.0,
        )

        model_resp = await self._gateway.invoke(
            ModelRequest(
                agent_role=self.role,
                prompt=f"Audit evidence preservation for assessment {state.assessment_id}",
                context={"preserved": len(stored_ids), "chain_valid": chain_valid},
            )
        )
        duration_ms = round((time.perf_counter() - started) * 1000.0, 2)
        provenance = AgentProvenance(
            agent_id="evidence-collection-agent",
            agent_role=self.role,
            model_id=model_resp.model_id,
            prompt_version="evidence-v1",
            input_sha256=compute_canonical_hash([o.observation_id for o in state.observations]),
            output_sha256=compute_canonical_hash(stored_ids),
            tokens_used=model_resp.total_tokens,
            duration_ms=duration_ms,
        )
        return AgentExecutionResult(
            observations=[summary_obs],
            evidence_refs=stored_ids,
            tokens_used=model_resp.total_tokens,
            tool_calls_used=0,
            provenance=provenance,
        )
