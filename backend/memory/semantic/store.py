"""Write-gated Semantic Memory for Critic-verified security concepts & relationships (P8-18,20)."""

from __future__ import annotations

from typing import Any

from backend.memory.base import (
    MemoryRecord,
    MemoryTier,
    MemoryWriteDeniedError,
    token_similarity,
)


class SemanticMemoryStore:
    """Stores verified security knowledge; deterministically blocks unverified hypotheses."""

    def __init__(self, *, min_confidence: float = 0.65) -> None:
        self._min_confidence = min_confidence
        self._by_hash: dict[str, MemoryRecord] = {}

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
        self._by_hash.setdefault(digest, rec)
        return self._by_hash[digest]

    def query(self, text: str, *, top_k: int = 5) -> list[MemoryRecord]:
        scored = [
            (token_similarity(text, f"{r.key} {r.content}"), r)
            for r in self._by_hash.values()
        ]
        scored = [(s, r) for s, r in scored if s > 0.0]
        scored.sort(key=lambda pair: (pair[0], pair[1].confidence), reverse=True)
        return [r for _, r in scored[:top_k]]

    def count(self) -> int:
        return len(self._by_hash)
