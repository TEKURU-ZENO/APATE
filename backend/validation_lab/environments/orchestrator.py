"""Isolated lab orchestrator with immutable RepoDigest & health verification (P13.2, P13.7)."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import uuid
from dataclasses import dataclass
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
    """Registered isolated vulnerable laboratory scenario with expected immutable RepoDigest."""

    scenario_id: str
    name: str
    compose_service: str = ""
    container_name: str = ""
    image: str
    expected_repo_digest: str = ""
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
    image_config_id: str | None = None
    image_digest: str | None = None  # Immutable registry RepoDigest (repo@sha256:...)
    compose_sha256: str | None = None
    observed_ip: str | None = None
    health_status: str = "unverified"
    network_internal_verified: bool = False
    status: str = "ready"
    reset_count: int = 0
    created_at: datetime = Field(default_factory=utcnow)
    last_reset_at: datetime | None = None


@dataclass(frozen=True)
class DockerInspectionResult:
    """Verified runtime metadata extracted from `docker inspect` + `docker image inspect`."""

    container_id: str
    image_config_id: str
    repo_digest: str
    health_status: str
    observed_ip: str
    network_internal_verified: bool
    compose_sha256: str


class DockerRuntimeError(RuntimeError):
    """Raised when live Docker container lifecycle or digest/health verification fails."""


class DockerRuntimeController:
    """Executes Docker Compose lifecycle with fail-closed RepoDigest & isolation checks."""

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

    def compose_sha256(self) -> str:
        if not self._compose_file.exists():
            return ""
        return hashlib.sha256(self._compose_file.read_bytes()).hexdigest()

    @staticmethod
    def parse_inspection_payloads(
        *,
        container_info: dict[str, Any],
        image_info: dict[str, Any],
        network_infos: dict[str, dict[str, Any]],
        scenario: LabScenario,
        compose_sha256: str,
        require_expected_digest: bool = True,
    ) -> DockerInspectionResult:
        """Fail-closed parser verifying RepoDigest, health status, IP, and Internal=true."""
        container_id = str(container_info.get("Id", "")).strip()
        image_config_id = str(container_info.get("Image", "")).strip()
        if not container_id or not image_config_id:
            raise DockerRuntimeError("Container inspect payload missing Id or Image config ID.")

        # 1. Extract immutable registry RepoDigest (NOT local Image config ID!)
        repo_digests = [str(d) for d in (image_info.get("RepoDigests") or []) if "@sha256:" in d]
        if not repo_digests:
            raise DockerRuntimeError(
                f"No immutable registry RepoDigests found for image '{scenario.image}' "
                f"(config ID {image_config_id}); failing closed."
            )
        matched_digest = repo_digests[0]
        if scenario.expected_repo_digest:
            if scenario.expected_repo_digest not in repo_digests:
                raise DockerRuntimeError(
                    f"Image RepoDigest mismatch for '{scenario.scenario_id}': "
                    f"expected '{scenario.expected_repo_digest}', observed {repo_digests}."
                )
            matched_digest = scenario.expected_repo_digest
        elif require_expected_digest:
            raise DockerRuntimeError(
                f"Scenario '{scenario.scenario_id}' has no pinned expected_repo_digest configured; "
                "refusing unpinned live run."
            )

        # 2. Verify actual container health status
        state_obj = container_info.get("State") or {}
        health_obj = state_obj.get("Health") or {}
        health_status = str(health_obj.get("Status") or state_obj.get("Status") or "unknown")
        if health_status != "healthy":
            raise DockerRuntimeError(
                f"Container '{scenario.container_name}' health_status is '{health_status}', "
                "expected 'healthy'."
            )

        # 3. Verify internal-only Docker network AND canonical IP assignment
        networks = (container_info.get("NetworkSettings") or {}).get("Networks") or {}
        internal_verified = False
        observed_ip = ""
        for net_name, net_attach in networks.items():
            net_meta = network_infos.get(net_name) or {}
            if net_meta.get("Internal") is True:
                internal_verified = True
                observed_ip = str(net_attach.get("IPAddress", "")).strip()
        if not internal_verified:
            raise DockerRuntimeError(
                f"Container '{scenario.container_name}' is NOT attached to an Internal=true "
                "zero-egress Docker network."
            )
        if scenario.ip and observed_ip != scenario.ip:
            raise DockerRuntimeError(
                f"Container '{scenario.container_name}' IP mismatch: "
                f"expected '{scenario.ip}', observed '{observed_ip}'."
            )

        return DockerInspectionResult(
            container_id=container_id,
            image_config_id=image_config_id,
            repo_digest=matched_digest,
            health_status=health_status,
            observed_ip=observed_ip,
            network_internal_verified=internal_verified,
            compose_sha256=compose_sha256,
        )

    def start_service(
        self, scenario: LabScenario, *, require_expected_digest: bool = True
    ) -> DockerInspectionResult:
        """Start container from compose service, wait healthy, & verify RepoDigest + network."""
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
        return self.inspect_service(
            scenario, require_expected_digest=require_expected_digest
        )

    def inspect_service(
        self, scenario: LabScenario, *, require_expected_digest: bool = True
    ) -> DockerInspectionResult:
        """Inspect container, image RepoDigests, health state, IP, and Internal=true network."""
        target = scenario.container_name or scenario.compose_service
        raw = self._run_docker(["inspect", target])
        data = json.loads(raw)
        if not data:
            raise DockerRuntimeError(f"Container '{target}' not found.")
        container_info: dict[str, Any] = data[0]
        image_config_id = str(container_info.get("Image", ""))

        img_raw = self._run_docker(["image", "inspect", image_config_id])
        img_data = json.loads(img_raw)
        image_info: dict[str, Any] = img_data[0] if img_data else {}

        networks = (container_info.get("NetworkSettings") or {}).get("Networks") or {}
        network_infos: dict[str, dict[str, Any]] = {}
        for net_name in networks:
            net_raw = self._run_docker(["network", "inspect", net_name])
            net_list = json.loads(net_raw)
            if net_list:
                network_infos[net_name] = net_list[0]

        return self.parse_inspection_payloads(
            container_info=container_info,
            image_info=image_info,
            network_infos=network_infos,
            scenario=scenario,
            compose_sha256=self.compose_sha256(),
            require_expected_digest=require_expected_digest,
        )

    def recreate_service(
        self, scenario: LabScenario, *, require_expected_digest: bool = True
    ) -> DockerInspectionResult:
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
        return self.start_service(
            scenario, require_expected_digest=require_expected_digest
        )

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
        require_expected_digest: bool = True,
    ) -> LabSnapshot:
        """Provision either a live Docker container snapshot or explicit simulation snapshot."""
        scenario = self.get_scenario(scenario_id)
        container_id: str | None = None
        image_config_id: str | None = None
        image_digest: str | None = None
        compose_sha: str | None = None
        observed_ip: str | None = None
        health_status = "simulated"
        net_verified = False
        mode: Literal["live_docker", "in_memory_simulation"] = "in_memory_simulation"

        if live_docker:
            insp = self._docker.start_service(
                scenario, require_expected_digest=require_expected_digest
            )
            container_id = insp.container_id
            image_config_id = insp.image_config_id
            image_digest = insp.repo_digest
            compose_sha = insp.compose_sha256
            observed_ip = insp.observed_ip
            health_status = insp.health_status
            net_verified = insp.network_internal_verified
            mode = "live_docker"

        canonical = json.dumps(
            {
                "scenario_id": scenario.scenario_id,
                "image": scenario.image,
                "image_digest": image_digest,
                "image_config_id": image_config_id,
                "compose_sha256": compose_sha,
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
            image_config_id=image_config_id,
            image_digest=image_digest,
            compose_sha256=compose_sha,
            observed_ip=observed_ip,
            health_status=health_status,
            network_internal_verified=net_verified,
            status="running",
        )
        self._snapshots[snap.snapshot_id] = snap
        return snap

    def reset_snapshot(
        self, snapshot_id: str, *, require_expected_digest: bool = True
    ) -> LabSnapshot:
        """Restore snapshot; in live_docker mode, recreates the container from its pinned image."""
        snap = self._snapshots.get(snapshot_id)
        if snap is None:
            raise KeyError(f"Unknown lab snapshot '{snapshot_id}'.")
        if snap.runtime_mode == "live_docker":
            scenario = self.get_scenario(snap.scenario_id)
            insp = self._docker.recreate_service(
                scenario, require_expected_digest=require_expected_digest
            )
            snap.container_id = insp.container_id
            snap.image_config_id = insp.image_config_id
            snap.image_digest = insp.repo_digest
            snap.compose_sha256 = insp.compose_sha256
            snap.observed_ip = insp.observed_ip
            snap.health_status = insp.health_status
            snap.network_internal_verified = insp.network_internal_verified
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
