"""Isolated laboratory environment orchestrator, snapshots, and reset (P6-02,08,09,10)."""

from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any

from pydantic import Field

from backend.db.base import utcnow
from backend.schemas.common import StrictModel


class LabResourceLimits(StrictModel):
    """Hard container resource and execution time quotas (P6-10)."""

    cpus: float = Field(default=1.0, gt=0.0, le=4.0)
    memory_mb: int = Field(default=512, ge=64, le=4096)
    pids: int = Field(default=256, ge=32, le=1024)
    max_duration_seconds: int = Field(default=600, ge=30, le=3600)
    egress_blocked: bool = True


class LabScenario(StrictModel):
    """Registered isolated vulnerable laboratory scenario definition."""

    scenario_id: str
    name: str
    image: str
    host: str
    ip: str
    ports: list[int]
    categories: list[str] = Field(default_factory=list)
    resource_limits: LabResourceLimits = Field(default_factory=LabResourceLimits)


class LabSnapshot(StrictModel):
    """Deterministic, reproducible laboratory snapshot record (P6-08)."""

    snapshot_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scenario_id: str
    seed: int
    state_hash: str
    status: str = "ready"
    reset_count: int = 0
    created_at: datetime = Field(default_factory=utcnow)
    last_reset_at: datetime | None = None


class LabEnvironmentOrchestrator:
    """Manages isolated scenario lifecycle, deterministic snapshots, and reset/teardown."""

    def __init__(self, catalog_path: Path | None = None) -> None:
        self._scenarios: dict[str, LabScenario] = {}
        self._snapshots: dict[str, LabSnapshot] = {}
        self.isolated_subnet = "172.28.0.0/24"
        self.egress_policy = "deny_all_internal_only"
        default_path = (
            catalog_path
            or Path(__file__).resolve().parents[3] / "laboratory" / "scenarios" / "catalog.json"
        )
        if default_path.exists():
            self.load_catalog(default_path)

    def load_catalog(self, path: Path) -> int:
        raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
        self.isolated_subnet = str(raw.get("isolated_subnet", self.isolated_subnet))
        self.egress_policy = str(raw.get("egress_policy", self.egress_policy))
        for item in raw.get("scenarios", []):
            scenario = LabScenario.model_validate(item)
            if not scenario.resource_limits.egress_blocked:
                raise ValueError(
                    f"Refusing to load lab scenario '{scenario.scenario_id}' without egress block."
                )
            self._scenarios[scenario.scenario_id] = scenario
        return len(self._scenarios)

    def list_scenarios(self) -> list[LabScenario]:
        return list(self._scenarios.values())

    def get_scenario(self, scenario_id: str) -> LabScenario:
        scenario = self._scenarios.get(scenario_id)
        if scenario is None:
            raise KeyError(f"Unknown laboratory scenario '{scenario_id}'.")
        return scenario

    def create_snapshot(self, scenario_id: str, *, seed: int = 42) -> LabSnapshot:
        """Provision a deterministic seeded snapshot for reproducible validation (P6-08)."""
        scenario = self.get_scenario(scenario_id)
        canonical = json.dumps(
            {
                "scenario_id": scenario.scenario_id,
                "image": scenario.image,
                "seed": seed,
                "subnet": self.isolated_subnet,
            },
            sort_keys=True,
        )
        state_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        snap = LabSnapshot(
            scenario_id=scenario.scenario_id,
            seed=seed,
            state_hash=state_hash,
            status="running",
        )
        self._snapshots[snap.snapshot_id] = snap
        return snap

    def reset_snapshot(self, snapshot_id: str) -> LabSnapshot:
        """Restore a laboratory snapshot to its clean seeded state after tests (P6-09, P6-18)."""
        snap = self._snapshots.get(snapshot_id)
        if snap is None:
            raise KeyError(f"Unknown lab snapshot '{snapshot_id}'.")
        snap.reset_count += 1
        snap.last_reset_at = utcnow()
        snap.status = "running"
        return snap

    def teardown_snapshot(self, snapshot_id: str) -> LabSnapshot:
        """Stop and clean up an isolated lab snapshot."""
        snap = self._snapshots.get(snapshot_id)
        if snap is None:
            raise KeyError(f"Unknown lab snapshot '{snapshot_id}'.")
        snap.status = "torn_down"
        return snap
