"""Deterministic dense vector embeddings, local cosine index, & Qdrant REST client (P4-13, P8)."""

from __future__ import annotations

import hashlib
import math
import re
from typing import Any

import httpx

_TOK_RE = re.compile(r"[a-z0-9][a-z0-9._-]{1,}")


def hash_text_embedding(text: str, *, dim: int = 128) -> list[float]:
    """Deterministic L2-normalized feature-hashing embedding with unigrams & bigrams."""
    vec = [0.0] * dim
    tokens = _TOK_RE.findall(text.lower())
    if not tokens:
        return vec
    features = list(tokens) + [f"{tokens[i]}_{tokens[i + 1]}" for i in range(len(tokens) - 1)]
    for feat in features:
        digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
        idx = int.from_bytes(digest[:4], "big") % dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec]


def cosine_similarity(a: list[float], b: list[float]) -> float:
    if len(a) != len(b):
        return 0.0
    dot = sum(x * y for x, y in zip(a, b, strict=True))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0.0 or nb == 0.0:
        return 0.0
    return round(dot / (na * nb), 6)


class LocalCosineVectorStore:
    """Zero-dependency dense cosine vector index for offline/embedded semantic retrieval."""

    def __init__(self, *, dim: int = 128) -> None:
        self.dim = dim
        self._vectors: dict[str, list[float]] = {}
        self._payloads: dict[str, dict[str, Any]] = {}

    def upsert(self, point_id: str, text: str, payload: dict[str, Any]) -> None:
        self._vectors[point_id] = hash_text_embedding(text, dim=self.dim)
        self._payloads[point_id] = dict(payload)

    def search(
        self, query_text: str, *, top_k: int = 5, min_score: float = 0.05
    ) -> list[tuple[str, float, dict[str, Any]]]:
        qvec = hash_text_embedding(query_text, dim=self.dim)
        scored: list[tuple[str, float, dict[str, Any]]] = []
        for pid, vec in self._vectors.items():
            sim = cosine_similarity(qvec, vec)
            if sim >= min_score:
                scored.append((pid, sim, self._payloads[pid]))
        scored.sort(key=lambda item: item[1], reverse=True)
        return scored[:top_k]


class QdrantVectorStore:
    """HTTP REST client for Qdrant vector collections (P4-13, P8-17, P8-18)."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:6333",
        collection_name: str = "apate_security_knowledge",
        dim: int = 128,
        api_key: str = "",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.collection_name = collection_name
        self.dim = dim
        self._api_key = api_key
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self._api_key:
            headers["api-key"] = self._api_key
        return headers

    async def ensure_collection(self) -> None:
        url = f"{self.base_url}/collections/{self.collection_name}"
        payload = {"vectors": {"size": self.dim, "distance": "Cosine"}}
        async with httpx.AsyncClient(
            transport=self._transport, trust_env=False, timeout=10.0
        ) as client:
            resp = await client.put(url, json=payload, headers=self._headers())
            resp.raise_for_status()

    async def upsert(self, point_id: str, text: str, payload: dict[str, Any]) -> None:
        url = f"{self.base_url}/collections/{self.collection_name}/points?wait=true"
        vec = hash_text_embedding(text, dim=self.dim)
        body = {"points": [{"id": point_id, "vector": vec, "payload": payload}]}
        async with httpx.AsyncClient(
            transport=self._transport, trust_env=False, timeout=10.0
        ) as client:
            resp = await client.put(url, json=body, headers=self._headers())
            resp.raise_for_status()

    async def search(
        self, query_text: str, *, top_k: int = 5
    ) -> list[tuple[str, float, dict[str, Any]]]:
        url = f"{self.base_url}/collections/{self.collection_name}/points/search"
        vec = hash_text_embedding(query_text, dim=self.dim)
        body = {"vector": vec, "limit": top_k, "with_payload": True}
        async with httpx.AsyncClient(
            transport=self._transport, trust_env=False, timeout=10.0
        ) as client:
            resp = await client.post(url, json=body, headers=self._headers())
            resp.raise_for_status()
            data = resp.json()
        results: list[tuple[str, float, dict[str, Any]]] = []
        for hit in data.get("result", []):
            results.append(
                (
                    str(hit.get("id", "")),
                    float(hit.get("score", 0.0)),
                    dict(hit.get("payload") or {}),
                )
            )
        return results
