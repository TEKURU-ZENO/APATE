"""Episodic Memory storing deduplicated historical investigations & results (P8-17)."""

from __future__ import annotations

from typing import Any

from backend.memory.base import MemoryRecord, MemoryTier, token_similarity


class EpisodicMemoryStore:
    """Indexes historical assessment episodes with deduplication and semantic search."""

    def __init__(self) -> None:
        self._by_hash: dict[str, MemoryRecord] = {}

    def record_episode(
        self,
        *,
        key: str,
        summary: str,
        provenance_ref: str,
        confidence: float = 0.75,
        verified: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> MemoryRecord:
        item = MemoryRecord(
            tier=MemoryTier.EPISODIC,
            key=key,
            content=summary,
            confidence=confidence,
            verified=verified,
            provenance_ref=provenance_ref,
            metadata=metadata or {},
        )
        digest = item.ensure_hash()
        if digest in self._by_hash:
            existing = self._by_hash[digest]
            if confidence > existing.confidence:
                existing.confidence = confidence
            return existing
        self._by_hash[digest] = item
        return item

    def retrieve(
        self, query: str, *, top_k: int = 5, min_score: float = 0.05
    ) -> list[MemoryRecord]:
        scored = [
            (
                token_similarity(query, f"{rec.key} {rec.content}")
                * (0.6 + 0.4 * rec.confidence),
                rec,
            )
            for rec in self._by_hash.values()
        ]
        filtered = [(s, r) for s, r in scored if s >= min_score]
        filtered.sort(key=lambda pair: pair[0], reverse=True)
        return [r for _, r in filtered[:top_k]]

    def count(self) -> int:
        return len(self._by_hash)
