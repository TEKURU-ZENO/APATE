"""Content-addressed EvidenceObjectStore with Local & S3/MinIO blob backends (P7-02..06)."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import UTC
from pathlib import Path
from typing import Any, Protocol

import httpx

from backend.config.secrets import redact_secrets
from backend.db.base import utcnow
from backend.evidence.models import (
    EvidenceObject,
    ExecutionMetadata,
    ExecutionReceipt,
    ProvenanceGraph,
    ProvenanceLink,
)


class EvidenceBlobBackend(Protocol):
    """Pluggable immutable object storage interface (local filesystem or S3/MinIO)."""

    def put_object(self, key: str, payload_json: str) -> str: ...
    def get_object(self, key: str) -> str | None: ...


class LocalFileObjectStore:
    """Content-addressed local filesystem blob backend surviving process restarts."""

    def __init__(self, root: Path) -> None:
        self.root = root

    def put_object(self, key: str, payload_json: str) -> str:
        safe_path = (self.root / key).resolve()
        root_resolved = self.root.resolve()
        if root_resolved not in safe_path.parents and safe_path != root_resolved:
            raise ValueError(f"Path traversal blocked for evidence key '{key}'.")
        safe_path.parent.mkdir(parents=True, exist_ok=True)
        safe_path.write_text(payload_json, encoding="utf-8")
        return f"file://{safe_path.as_posix()}"

    def get_object(self, key: str) -> str | None:
        safe_path = (self.root / key).resolve()
        root_resolved = self.root.resolve()
        if root_resolved not in safe_path.parents:
            return None
        if not safe_path.exists():
            return None
        return safe_path.read_text(encoding="utf-8")


class S3CompatibleObjectStore:
    """S3 / MinIO HTTP object-storage backend for immutable evidence artifacts (P7-02)."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        bearer_token: str = "",
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url.rstrip("/")
        self.bucket = bucket.strip("/")
        self._bearer_token = bearer_token
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        return headers

    def put_object(self, key: str, payload_json: str) -> str:
        url = f"{self.endpoint_url}/{self.bucket}/{key.lstrip('/')}"
        with httpx.Client(transport=self._transport, trust_env=False, timeout=15.0) as client:
            resp = client.put(url, content=payload_json.encode("utf-8"), headers=self._headers())
            resp.raise_for_status()
        return f"s3://{self.bucket}/{key.lstrip('/')}"

    def get_object(self, key: str) -> str | None:
        url = f"{self.endpoint_url}/{self.bucket}/{key.lstrip('/')}"
        with httpx.Client(transport=self._transport, trust_env=False, timeout=15.0) as client:
            resp = client.get(url, headers=self._headers())
            if resp.status_code == 404:
                return None
            resp.raise_for_status()
            return resp.text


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
    """Immutable object store with Local/S3 blob backends and SHA-256 receipt chains."""

    def __init__(
        self,
        storage_root: Path | None = None,
        blob_backend: EvidenceBlobBackend | None = None,
    ) -> None:
        self._storage_root = storage_root
        self._blob_backend: EvidenceBlobBackend | None = blob_backend or (
            LocalFileObjectStore(storage_root) if storage_root is not None else None
        )
        self._objects: dict[str, EvidenceObject] = {}
        self._blob_keys: dict[str, str] = {}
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
        blob_key = f"{metadata.assessment_id}/{ev_id}.json"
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

        if self._blob_backend is not None:
            stored_uri = self._blob_backend.put_object(blob_key, obj.model_dump_json(indent=2))
            obj = obj.model_copy(update={"artifact_uri": stored_uri})
            self._blob_keys[ev_id] = blob_key

        self._objects[ev_id] = obj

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

    def get(
        self,
        evidence_id: str,
        *,
        assessment_id: uuid.UUID | None = None,
    ) -> EvidenceObject | None:
        obj = self._objects.get(evidence_id)
        if obj is not None:
            return obj
        if self._blob_backend is not None and assessment_id is not None:
            key = f"{assessment_id}/{evidence_id}.json"
            raw = self._blob_backend.get_object(key)
            if raw is not None:
                loaded = EvidenceObject.model_validate_json(raw)
                self._objects[evidence_id] = loaded
                self._blob_keys[evidence_id] = key
                return loaded
        return None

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

        if self._blob_backend is not None:
            key = self._blob_keys.get(
                evidence_id, f"{obj.metadata.assessment_id}/{evidence_id}.json"
            )
            raw_blob = self._blob_backend.get_object(key)
            if raw_blob is None:
                return False
            disk_obj = EvidenceObject.model_validate_json(raw_blob)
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
