"""Write-gated persistent Semantic Memory with hybrid vector search (P8-18,20)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.memory.base import (
    MemoryRecord,
    MemoryTier,
    MemoryWriteDeniedError,
    token_similarity,
)
from backend.memory.vector_store import LocalCosineVectorStore


class SemanticMemoryStore:
    """Stores verified security knowledge; deterministically blocks unverified hypotheses."""

    def __init__(
        self,
        *,
        min_confidence: float = 0.65,
        storage_path: Path | None = None,
    ) -> None:
        self._min_confidence = min_confidence
        self._storage_path = storage_path
        self._by_hash: dict[str, MemoryRecord] = {}
        self._vector_index = LocalCosineVectorStore(dim=128)
        if self._storage_path is not None and self._storage_path.exists():
            self._load_from_disk()

    def _load_from_disk(self) -> None:
        if self._storage_path is None or not self._storage_path.exists():
            return
        raw = json.loads(self._storage_path.read_text(encoding="utf-8"))
        for entry in raw:
            rec = MemoryRecord.model_validate(entry)
            if rec.verified and rec.provenance_ref.strip():
                digest = rec.ensure_hash()
                self._by_hash[digest] = rec
                self._vector_index.upsert(digest, f"{rec.key} {rec.content}", {"hash": digest})

    def _persist(self) -> None:
        if self._storage_path is None:
            return
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = [rec.model_dump(mode="json") for rec in self._by_hash.values()]
        self._storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def promote_verified_knowledge(
        self,
        *,
        key: str,
        concept: str,
        verified: bool,
        confidence: float,
        provenance_ref: str,
        metadata: dict[str, Any] | None = None,
    ) -> MemoryRecord:
        if not verified:
            raise MemoryWriteDeniedError(
                f"Refusing to write unverified hypothesis '{key}' into trusted Semantic Memory."
            )
        if not provenance_ref.strip():
            raise MemoryWriteDeniedError(
                f"Refusing to write '{key}' into Semantic Memory without provenance_ref."
            )
        if confidence < self._min_confidence:
            raise MemoryWriteDeniedError(
                f"Confidence {confidence} below Semantic Memory gate ({self._min_confidence})."
            )

        rec = MemoryRecord(
            tier=MemoryTier.SEMANTIC,
            key=key,
            content=concept,
            confidence=confidence,
            verified=True,
            provenance_ref=provenance_ref,
            metadata=metadata or {},
        )
        digest = rec.ensure_hash()
        if digest not in self._by_hash:
            self._by_hash[digest] = rec
            self._vector_index.upsert(digest, f"{rec.key} {rec.content}", {"hash": digest})
            self._persist()
        return self._by_hash[digest]

    def query(self, text: str, *, top_k: int = 5) -> list[MemoryRecord]:
        vec_scores = {
            pid: sim
            for pid, sim, _ in self._vector_index.search(
                text, top_k=max(top_k * 3, 10), min_score=0.0
            )
        }
        scored: list[tuple[float, MemoryRecord]] = []
        for digest, rec in self._by_hash.items():
            lex = token_similarity(text, f"{rec.key} {rec.content}")
            vec = max(0.0, vec_scores.get(digest, 0.0))
            score = 0.55 * lex + 0.45 * vec
            if score > 0.0:
                scored.append((score, rec))
        scored.sort(key=lambda pair: (pair[0], pair[1].confidence), reverse=True)
        return [r for _, r in scored[:top_k]]

    def count(self) -> int:
        return len(self._by_hash)
