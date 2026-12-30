"""Content-addressed EvidenceObjectStore, SHA-256 receipt chain, & provenance graph (P7-02..06)."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC
from pathlib import Path
from typing import Any

from backend.config.secrets import redact_secrets
from backend.db.base import utcnow
from backend.evidence.models import (
    EvidenceObject,
    ExecutionMetadata,
    ExecutionReceipt,
    ProvenanceGraph,
    ProvenanceLink,
)


def compute_evidence_sha256(
    *,
    raw_observation: str,
    normalized_record: dict[str, Any],
    metadata: ExecutionMetadata,
) -> str:
    canonical = json.dumps(
        {
            "raw_observation": raw_observation,
            "normalized_record": normalized_record,
            "assessment_id": str(metadata.assessment_id),
            "task_id": metadata.task_id,
            "tool_name": metadata.tool_name,
            "tool_version": metadata.tool_version,
            "model_version": metadata.model_version,
        },
        sort_keys=True,
        separators=(",", ":"),
        default=str,
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def compute_receipt_hash(
    *,
    receipt_id: str,
    assessment_id: uuid.UUID,
    evidence_id: str,
    content_sha256: str,
    prev_receipt_hash: str | None,
    issued_at_iso: str,
) -> str:
    canonical = json.dumps(
        {
            "receipt_id": receipt_id,
            "assessment_id": str(assessment_id),
            "evidence_id": evidence_id,
            "content_sha256": content_sha256,
            "prev_receipt_hash": prev_receipt_hash,
            "issued_at": issued_at_iso,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class EvidenceObjectStore:
    """Immutable object store with optional filesystem backing and SHA-256 receipt chains."""

    def __init__(self, storage_root: Path | None = None) -> None:
        self._storage_root = storage_root
        self._objects: dict[str, EvidenceObject] = {}
        self._receipts_by_assessment: dict[uuid.UUID, list[ExecutionReceipt]] = {}
        self._provenance: dict[uuid.UUID, list[ProvenanceLink]] = {}

    def store(
        self,
        *,
        evidence_type: str,
        raw_observation: str,
        normalized_record: dict[str, Any],
        metadata: ExecutionMetadata,
        evidence_id: str | None = None,
    ) -> tuple[EvidenceObject, ExecutionReceipt]:
        """Store redacted raw + normalized evidence and append tamper-evident receipt."""
        safe_raw = str(redact_secrets(raw_observation))
        safe_norm: dict[str, Any] = redact_secrets(normalized_record)
        digest = compute_evidence_sha256(
            raw_observation=safe_raw,
            normalized_record=safe_norm,
            metadata=metadata,
        )
        ev_id = evidence_id or str(uuid.uuid4())
        artifact_uri = f"evidence://{metadata.assessment_id}/{digest[:16]}/{ev_id}.json"

        obj = EvidenceObject(
            evidence_id=ev_id,
            evidence_type=evidence_type,
            raw_observation=safe_raw,
            normalized_record=safe_norm,
            metadata=metadata,
            content_sha256=digest,
            artifact_uri=artifact_uri,
        )
        self._objects[ev_id] = obj

        if self._storage_root is not None:
            target_dir = self._storage_root / str(metadata.assessment_id)
            target_dir.mkdir(parents=True, exist_ok=True)
            file_path = target_dir / f"{ev_id}.json"
            file_path.write_text(obj.model_dump_json(indent=2), encoding="utf-8")

        chain = self._receipts_by_assessment.setdefault(metadata.assessment_id, [])
        prev_hash = chain[-1].receipt_hash if chain else None
        receipt_id = str(uuid.uuid4())
        issued_at = utcnow()
        r_hash = compute_receipt_hash(
            receipt_id=receipt_id,
            assessment_id=metadata.assessment_id,
            evidence_id=ev_id,
            content_sha256=digest,
            prev_receipt_hash=prev_hash,
            issued_at_iso=issued_at.astimezone(UTC).isoformat(),
        )
        receipt = ExecutionReceipt(
            receipt_id=receipt_id,
            assessment_id=metadata.assessment_id,
            evidence_id=ev_id,
            content_sha256=digest,
            prev_receipt_hash=prev_hash,
            receipt_hash=r_hash,
            issued_at=issued_at,
        )
        chain.append(receipt)
        return obj, receipt

    def get(self, evidence_id: str) -> EvidenceObject | None:
        return self._objects.get(evidence_id)

    def list_for_assessment(self, assessment_id: uuid.UUID) -> list[EvidenceObject]:
        return [
            obj for obj in self._objects.values() if obj.metadata.assessment_id == assessment_id
        ]

    def verify_object_integrity(self, evidence_id: str) -> bool:
        """Recompute SHA-256 over stored artifact and verify against recorded digest (P7-05)."""
        obj = self._objects.get(evidence_id)
        if obj is None:
            return False
        recomputed = compute_evidence_sha256(
            raw_observation=obj.raw_observation,
            normalized_record=obj.normalized_record,
            metadata=obj.metadata,
        )
        if recomputed != obj.content_sha256:
            return False

        if self._storage_root is not None:
            file_path = self._storage_root / str(obj.metadata.assessment_id) / f"{evidence_id}.json"
            if not file_path.exists():
                return False
            disk_obj = EvidenceObject.model_validate_json(file_path.read_text(encoding="utf-8"))
            disk_digest = compute_evidence_sha256(
                raw_observation=disk_obj.raw_observation,
                normalized_record=disk_obj.normalized_record,
                metadata=disk_obj.metadata,
            )
            if disk_digest != disk_obj.content_sha256 or disk_digest != obj.content_sha256:
                return False
        return True

    def verify_receipt_chain(self, assessment_id: uuid.UUID) -> bool:
        """Verify cryptographic chain continuity across all execution receipts (P7-05)."""
        chain = self._receipts_by_assessment.get(assessment_id, [])
        expected_prev: str | None = None
        for receipt in chain:
            if receipt.prev_receipt_hash != expected_prev:
                return False
            ts_utc = (
                receipt.issued_at.replace(tzinfo=UTC)
                if receipt.issued_at.tzinfo is None
                else receipt.issued_at.astimezone(UTC)
            )
            recomputed = compute_receipt_hash(
                receipt_id=receipt.receipt_id,
                assessment_id=receipt.assessment_id,
                evidence_id=receipt.evidence_id,
                content_sha256=receipt.content_sha256,
                prev_receipt_hash=receipt.prev_receipt_hash,
                issued_at_iso=ts_utc.isoformat(),
            )
            if recomputed != receipt.receipt_hash:
                return False
            if not self.verify_object_integrity(receipt.evidence_id):
                return False
            expected_prev = receipt.receipt_hash
        return True

    def get_receipts(self, assessment_id: uuid.UUID) -> list[ExecutionReceipt]:
        return list(self._receipts_by_assessment.get(assessment_id, ()))

    def link_provenance(self, assessment_id: uuid.UUID, link: ProvenanceLink) -> None:
        links = self._provenance.setdefault(assessment_id, [])
        if link not in links:
            links.append(link)

    def get_provenance_graph(self, assessment_id: uuid.UUID) -> ProvenanceGraph:
        return ProvenanceGraph(
            assessment_id=assessment_id,
            links=list(self._provenance.get(assessment_id, ())),
        )
