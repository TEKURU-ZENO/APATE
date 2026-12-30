"""Shared memory schemas, deduplication, provenance, write-gating, & retrieval eval (P8-20)."""

from __future__ import annotations

import hashlib
import math
import re
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel

_WORD_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,}")


class MemoryTier(StrEnum):
    WORKING = "working"
    EPISODIC = "episodic"
    SEMANTIC = "semantic"
    PROCEDURAL = "procedural"


class MemoryWriteDeniedError(PermissionError):
    """Raised when an unverified hypothesis attempts to write into Semantic/Procedural memory."""


class MemoryRecord(StrictModel):
    """Canonical provenance-tracked memory item across all four tiers."""

    memory_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    tier: MemoryTier
    key: str
    content: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    confidence: float = Field(default=0.7, ge=0.0, le=1.0)
    verified: bool = False
    provenance_ref: str = ""
    content_hash: str = ""
    created_at: datetime = Field(default_factory=utcnow)

    def ensure_hash(self) -> str:
        if not self.content_hash:
            norm = f"{self.tier.value}:{self.key.strip().lower()}:{self.content.strip().lower()}"
            self.content_hash = hashlib.sha256(norm.encode("utf-8")).hexdigest()[:24]
        return self.content_hash


def token_similarity(query: str, text: str) -> float:
    """Fast deterministic Jaccard-cosine hybrid token overlap for offline/vector retrieval."""
    q_toks = set(_WORD_RE.findall(query.lower()))
    t_toks = set(_WORD_RE.findall(text.lower()))
    if not q_toks or not t_toks:
        return 0.0
    inter = len(q_toks & t_toks)
    return round(float(inter) / math.sqrt(len(q_toks) * len(t_toks)), 4)


def evaluate_retrieval_precision(
    retrieved_ids: list[str], relevant_ids: set[str], k: int = 5
) -> float:
    """Evaluate precision@k of memory retrieval (P8-20)."""
    top_k = retrieved_ids[:k]
    if not top_k:
        return 0.0
    hits = sum(1 for rid in top_k if rid in relevant_ids)
    return round(hits / len(top_k), 4)
