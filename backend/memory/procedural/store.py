"""Write-gated persistent Procedural Memory for validated workflows & policies (P8-19,20)."""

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


class ProceduralMemoryStore:
    """Stores proven investigation playbooks gated by verified validation yield."""

    def __init__(self, storage_path: Path | None = None) -> None:
        self._storage_path = storage_path
        self._playbooks: dict[str, MemoryRecord] = {}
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
                rec.ensure_hash()
                self._playbooks[rec.key] = rec
                self._vector_index.upsert(rec.key, f"{rec.key} {rec.content}", {"key": rec.key})

    def _persist(self) -> None:
        if self._storage_path is None:
            return
        self._storage_path.parent.mkdir(parents=True, exist_ok=True)
        payload = [rec.model_dump(mode="json") for rec in self._playbooks.values()]
        self._storage_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def register_playbook(
        self,
        *,
        playbook_name: str,
        target_profile: str,
        steps: list[str],
        verified: bool,
        provenance_ref: str,
        success_rate: float = 0.8,
        metadata: dict[str, Any] | None = None,
    ) -> MemoryRecord:
        if not verified or not provenance_ref.strip():
            raise MemoryWriteDeniedError(
                f"Procedural playbook '{playbook_name}' requires verified=True and provenance_ref."
            )
        rec = MemoryRecord(
            tier=MemoryTier.PROCEDURAL,
            key=playbook_name,
            content=f"{target_profile} | steps: {' -> '.join(steps)}",
            confidence=min(1.0, max(0.0, success_rate)),
            verified=True,
            provenance_ref=provenance_ref,
            metadata={"steps": steps, "target_profile": target_profile, **(metadata or {})},
        )
        rec.ensure_hash()
        self._playbooks[playbook_name] = rec
        self._vector_index.upsert(playbook_name, f"{rec.key} {rec.content}", {"key": playbook_name})
        self._persist()
        return rec

    def recommend_playbooks(self, target_context: str, *, top_k: int = 3) -> list[MemoryRecord]:
        vec_scores = {
            pid: sim
            for pid, sim, _ in self._vector_index.search(
                target_context, top_k=max(top_k * 3, 10), min_score=0.0
            )
        }
        scored: list[tuple[float, MemoryRecord]] = []
        for key, rec in self._playbooks.items():
            lex = token_similarity(target_context, f"{rec.key} {rec.content}")
            vec = max(0.0, vec_scores.get(key, 0.0))
            score = (0.55 * lex + 0.45 * vec) * rec.confidence
            if score > 0.0:
                scored.append((score, rec))
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [r for _, r in scored[:top_k]]
