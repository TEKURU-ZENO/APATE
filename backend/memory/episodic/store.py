"""Persistent Episodic Memory with deduplication & hybrid cosine vector search (P8-17)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from backend.memory.base import MemoryRecord, MemoryTier, token_similarity
from backend.memory.vector_store import LocalCosineVectorStore


class EpisodicMemoryStore:
    """Indexes historical assessment episodes with disk persistence & hybrid semantic retrieval."""

    def __init__(self, storage_path: Path | None = None) -> None:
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
            digest = rec.ensure_hash()
            self._by_hash[digest] = rec
            self._vector_index.upsert(digest, f"{rec.key} {rec.content}", {"hash": digest})

    def _persist(self) -> None:
        if self._storage_path is None:
            return
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = [rec.model_dump(mode="json") for rec in self._by_hash.values()]
        self._storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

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
                self._persist()
            return existing
        self._by_hash[digest] = item
        self._vector_index.upsert(digest, f"{item.key} {item.content}", {"hash": digest})
        self._persist()
        return item

    def retrieve(
        self, query: str, *, top_k: int = 5, min_score: float = 0.05
    ) -> list[MemoryRecord]:
        vec_scores = {
            pid: sim
            for pid, sim, _ in self._vector_index.search(
                query, top_k=max(top_k * 3, 10), min_score=0.0
            )
        }
        scored: list[tuple[float, MemoryRecord]] = []
        for digest, rec in self._by_hash.items():
            lex = token_similarity(query, f"{rec.key} {rec.content}")
            vec = max(0.0, vec_scores.get(digest, 0.0))
            hybrid = (0.55 * lex + 0.45 * vec) * (0.6 + 0.4 * rec.confidence)
            if hybrid >= min_score:
                scored.append((hybrid, rec))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [r for _, r in scored[:top_k]]

    def count(self) -> int:
        return len(self._by_hash)
