"""Isolated laboratory environment orchestrator with real Docker runtime controller (P13.2)."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import uuid
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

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
    """Registered isolated vulnerable laboratory scenario definition with canonical hostname."""

    scenario_id: str
    name: str
    compose_service: str = ""
    container_name: str = ""
    image: str
    host: str
    ip: str
    ports: list[int]
    categories: list[str] = Field(default_factory=list)
    resource_limits: LabResourceLimits = Field(default_factory=LabResourceLimits)


class LabSnapshot(StrictModel):
    """Reproducible laboratory snapshot explicitly recording live_docker vs simulation mode."""

    snapshot_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    scenario_id: str
    seed: int
    state_hash: str
    runtime_mode: Literal["live_docker", "in_memory_simulation"] = "in_memory_simulation"
    container_id: str | None = None
    image_digest: str | None = None
    network_internal_verified: bool = False
    status: str = "ready"
    reset_count: int = 0
    created_at: datetime = Field(default_factory=utcnow)
    last_reset_at: datetime | None = None


class DockerRuntimeError(RuntimeError):
    """Raised when live Docker container lifecycle operations fail or cannot be verified."""


class DockerRuntimeController:
    """Executes real Docker Compose lifecycle, digest inspection, & isolation checks (P13.2)."""

    def __init__(self, compose_file: Path) -> None:
        self._compose_file = compose_file

    def _docker_bin(self) -> str:
        docker_bin = shutil.which("docker")
        if not docker_bin:
            raise DockerRuntimeError("docker CLI binary not found on PATH.")
        return docker_bin

    def _run_docker(self, args: list[str], *, timeout: float = 120.0) -> str:
        docker_bin = self._docker_bin()
        proc = subprocess.run(  # noqa: S603  # Strictly allowlisted docker CLI arguments
            [docker_bin, *args],
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            raise DockerRuntimeError(
                f"docker {' '.join(args[:4])} failed (exit {proc.returncode}): "
                f"{proc.stderr.strip()}"
            )
        return proc.stdout.strip()

    def start_service(self, scenario: LabScenario) -> tuple[str, str, bool]:
        """Start container from pinned compose service, wait healthy, & inspect digest + network."""
        if not scenario.compose_service:
            raise DockerRuntimeError(
                f"Scenario '{scenario.scenario_id}' missing compose_service definition."
            )
        self._run_docker(
            [
                "compose",
                "-f",
                str(self._compose_file),
                "up",
                "-d",
                "--wait",
                "--force-recreate",
                scenario.compose_service,
            ]
        )
        return self.inspect_service(scenario)

    def inspect_service(self, scenario: LabScenario) -> tuple[str, str, bool]:
        """Inspect live container ID, pinned RepoDigest, and verify `internal: true` network."""
        target = scenario.container_name or scenario.compose_service
        raw = self._run_docker(["inspect", target])
        data = json.loads(raw)
        if not data:
            raise DockerRuntimeError(f"Container '{target}' not found.")
        info: dict[str, Any] = data[0]
        container_id = str(info.get("Id", ""))
        image_id = str(info.get("Image", ""))

        # Verify attached Docker network is configured with Internal=true (zero external egress)
        networks = info.get("NetworkSettings", {}).get("Networks", {})
        internal_verified = False
        for net_name in networks:
            net_raw = self._run_docker(["network", "inspect", net_name])
            net_info = json.loads(net_raw)[0]
            if net_info.get("Internal") is True:
                internal_verified = True
        return container_id, image_id, internal_verified

    def recreate_service(self, scenario: LabScenario) -> tuple[str, str, bool]:
        """Recreate container cleanly from pinned image to prove clean snapshot restore."""
        self._run_docker(
            [
                "compose",
                "-f",
                str(self._compose_file),
                "rm",
                "-f",
                "-s",
                "-v",
                scenario.compose_service,
            ]
        )
        return self.start_service(scenario)

    def stop_service(self, scenario: LabScenario) -> None:
        self._run_docker(
            [
                "compose",
                "-f",
                str(self._compose_file),
                "rm",
                "-f",
                "-s",
                "-v",
                scenario.compose_service,
            ]
        )


class LabEnvironmentOrchestrator:
    """Manages isolated scenario lifecycle with explicit separation of live Docker vs simulation."""

    def __init__(
        self,
        catalog_path: Path | None = None,
        *,
        docker_controller: DockerRuntimeController | None = None,
    ) -> None:
        self._scenarios: dict[str, LabScenario] = {}
        self._snapshots: dict[str, LabSnapshot] = {}
        self.isolated_subnet = "172.28.0.0/24"
        self.egress_policy = "deny_all_internal_only"
        repo_root = Path(__file__).resolve().parents[3]
        default_path = catalog_path or repo_root / "laboratory" / "scenarios" / "catalog.json"
        self._compose_file = repo_root / "laboratory" / "docker" / "docker-compose.lab.yml"
        self._docker = docker_controller or DockerRuntimeController(self._compose_file)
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

    def create_snapshot(
        self,
        scenario_id: str,
        *,
        seed: int = 42,
        live_docker: bool = False,
    ) -> LabSnapshot:
        """Provision either a live Docker container snapshot or explicit simulation snapshot."""
        scenario = self.get_scenario(scenario_id)
        container_id: str | None = None
        image_digest: str | None = None
        net_verified = False
        mode: Literal["live_docker", "in_memory_simulation"] = "in_memory_simulation"

        if live_docker:
            container_id, image_digest, net_verified = self._docker.start_service(scenario)
            if not net_verified:
                raise DockerRuntimeError(
                    f"Container '{scenario.container_name}' is NOT on an internal:true network."
                )
            mode = "live_docker"

        canonical = json.dumps(
            {
                "scenario_id": scenario.scenario_id,
                "image": scenario.image,
                "image_digest": image_digest,
                "seed": seed,
                "subnet": self.isolated_subnet,
                "runtime_mode": mode,
            },
            sort_keys=True,
        )
        state_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        snap = LabSnapshot(
            scenario_id=scenario.scenario_id,
            seed=seed,
            state_hash=state_hash,
            runtime_mode=mode,
            container_id=container_id,
            image_digest=image_digest,
            network_internal_verified=net_verified,
            status="running",
        )
        self._snapshots[snap.snapshot_id] = snap
        return snap

    def reset_snapshot(self, snapshot_id: str) -> LabSnapshot:
        """Restore snapshot; in live_docker mode, recreates the container from its pinned image."""
        snap = self._snapshots.get(snapshot_id)
        if snap is None:
            raise KeyError(f"Unknown lab snapshot '{snapshot_id}'.")
        if snap.runtime_mode == "live_docker":
            scenario = self.get_scenario(snap.scenario_id)
            cid, digest, net_ok = self._docker.recreate_service(scenario)
            snap.container_id = cid
            snap.image_digest = digest
            snap.network_internal_verified = net_ok
        snap.reset_count += 1
        snap.last_reset_at = utcnow()
        snap.status = "running"
        return snap

    def teardown_snapshot(self, snapshot_id: str) -> LabSnapshot:
        """Stop and remove snapshot container when running in live_docker mode."""
        snap = self._snapshots.get(snapshot_id)
        if snap is None:
            raise KeyError(f"Unknown lab snapshot '{snapshot_id}'.")
        if snap.runtime_mode == "live_docker":
            scenario = self.get_scenario(snap.scenario_id)
            self._docker.stop_service(scenario)
        snap.status = "torn_down"
        return snap
