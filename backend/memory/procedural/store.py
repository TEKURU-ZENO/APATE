"""Write-gated Procedural Memory storing validated workflows & tool-usage policies (P8-19,20)."""

from __future__ import annotations

from typing import Any

from backend.memory.base import (
    MemoryRecord,
    MemoryTier,
    MemoryWriteDeniedError,
    token_similarity,
)


class ProceduralMemoryStore:
    """Stores proven investigation playbooks gated by verified validation yield."""

    def __init__(self) -> None:
        self._playbooks: dict[str, MemoryRecord] = {}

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
        return rec

    def recommend_playbooks(self, target_context: str, *, top_k: int = 3) -> list[MemoryRecord]:
        scored = [
            (token_similarity(target_context, f"{r.key} {r.content}") * r.confidence, r)
            for r in self._playbooks.values()
        ]
        scored = [(s, r) for s, r in scored if s > 0.0]
        scored.sort(key=lambda pair: pair[0], reverse=True)
        return [r for _, r in scored[:top_k]]
