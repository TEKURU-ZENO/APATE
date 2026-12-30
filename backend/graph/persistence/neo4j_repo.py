"""Neo4j HTTP Transactional Cypher repository for Attack Graph persistence (P5-11)."""

from __future__ import annotations

import base64
import uuid
from typing import Any

import httpx

from backend.graph.schema.models import AttackGraphSnapshot


class Neo4jAttackGraphRepository:
    """Persists and queries APATE attack graphs via Neo4j HTTP Cypher API with bound params."""

    def __init__(
        self,
        *,
        base_url: str = "http://127.0.0.1:7474",
        database: str = "neo4j",
        username: str = "neo4j",
        password: str = "",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.database = database
        self._username = username
        self._password = password
        self._transport = transport

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self._username and self._password:
            token = base64.b64encode(f"{self._username}:{self._password}".encode()).decode("ascii")
            headers["Authorization"] = f"Basic {token}"
        return headers

    def build_persist_statements(self, snapshot: AttackGraphSnapshot) -> list[dict[str, Any]]:
        """Compile parameterized Cypher MERGE statements (zero string interpolation of data)."""
        statements: list[dict[str, Any]] = []
        aid = str(snapshot.assessment_id)
        for node in snapshot.nodes:
            statements.append(
                {
                    "statement": (
                        "MERGE (n:ApateNode {node_id: $node_id, assessment_id: $assessment_id}) "
                        "SET n.node_type = $node_type, n.label = $label, "
                        "n.confidence = $confidence, n.severity = $severity, "
                        "n.validated = $validated"
                    ),
                    "parameters": {
                        "node_id": node.node_id,
                        "assessment_id": aid,
                        "node_type": node.node_type.value,
                        "label": node.label,
                        "confidence": node.confidence,
                        "severity": node.severity.value,
                        "validated": node.validated,
                    },
                }
            )
        for edge in snapshot.edges:
            statements.append(
                {
                    "statement": (
                        "MATCH (s:ApateNode {node_id: $source_id, assessment_id: $assessment_id}), "
                        "(t:ApateNode {node_id: $target_id, assessment_id: $assessment_id}) "
                        "MERGE (s)-[r:APATE_EDGE {edge_id: $edge_id}]->(t) "
                        "SET r.edge_type = $edge_type, r.confidence = $confidence, "
                        "r.weight = $weight, r.evidence_refs = $evidence_refs"
                    ),
                    "parameters": {
                        "assessment_id": aid,
                        "edge_id": edge.edge_id,
                        "source_id": edge.source_id,
                        "target_id": edge.target_id,
                        "edge_type": edge.edge_type.value,
                        "confidence": edge.confidence,
                        "weight": edge.weight,
                        "evidence_refs": list(edge.evidence_refs),
                    },
                }
            )
        return statements

    async def persist_snapshot(self, snapshot: AttackGraphSnapshot) -> dict[str, Any]:
        """Commit nodes and edges to Neo4j inside a single HTTP transaction."""
        url = f"{self.base_url}/db/{self.database}/tx/commit"
        statements = self.build_persist_statements(snapshot)
        async with httpx.AsyncClient(
            transport=self._transport, trust_env=False, timeout=20.0
        ) as client:
            resp = await client.post(url, json={"statements": statements}, headers=self._headers())
            resp.raise_for_status()
            payload: dict[str, Any] = resp.json()
        if payload.get("errors"):
            raise RuntimeError(f"Neo4j Cypher commit errors: {payload['errors']}")
        return {
            "statements_committed": len(statements),
            "assessment_id": str(snapshot.assessment_id),
        }

    async def fetch_node_count(self, assessment_id: uuid.UUID) -> int:
        url = f"{self.base_url}/db/{self.database}/tx/commit"
        body = {
            "statements": [
                {
                    "statement": (
                        "MATCH (n:ApateNode {assessment_id: $assessment_id}) RETURN count(n) AS cnt"
                    ),
                    "parameters": {"assessment_id": str(assessment_id)},
                }
            ]
        }
        async with httpx.AsyncClient(
            transport=self._transport, trust_env=False, timeout=15.0
        ) as client:
            resp = await client.post(url, json=body, headers=self._headers())
            resp.raise_for_status()
            payload = resp.json()
        results = payload.get("results") or []
        if results and results[0].get("data"):
            return int(results[0]["data"][0]["row"][0])
        return 0
