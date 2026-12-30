"""Live Docker laboratory verifier: digests, zero-egress proof, DNS, smoke checks & reset (P13.2).

Run outside sandbox against a live Docker daemon:
    python -m laboratory.scripts.verify_live_lab --services custom-api redis-infra
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import shutil
import subprocess
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from backend.validation_lab.environments.orchestrator import (
    DockerRuntimeController,
    LabEnvironmentOrchestrator,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_COMPOSE_PATH = _REPO_ROOT / "laboratory" / "docker" / "docker-compose.lab.yml"


def _run_docker_exec(container_id: str, cmd: list[str], timeout: float = 15.0) -> tuple[int, str]:
    docker_bin = shutil.which("docker") or "docker"
    proc = subprocess.run(  # noqa: S603  # Bounded read-only container diagnostic exec
        [docker_bin, "exec", container_id, *cmd],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, (proc.stdout + "\n" + proc.stderr).strip()


def verify_live_lab(
    *,
    services: list[str],
    teardown: bool = True,
    receipt_output: Path | None = None,
) -> dict[str, Any]:
    """Provision live isolated containers, pin digests, verify zero egress & smoke checks."""
    started = time.perf_counter()
    controller = DockerRuntimeController(compose_file=_COMPOSE_PATH)
    orch = LabEnvironmentOrchestrator(docker_controller=controller)
    by_service = {s.compose_service: s for s in orch.list_scenarios()}

    results: dict[str, Any] = {
        "verified_at": datetime.now(tz=UTC).isoformat(),
        "compose_file": str(_COMPOSE_PATH.relative_to(_REPO_ROOT)),
        "services": {},
        "all_checks_passed": True,
    }

    started_scenarios = []
    try:
        for svc in services:
            if svc not in by_service:
                raise KeyError(
                    f"Unknown compose service '{svc}'. Available: {sorted(by_service)}"
                )
            scenario = by_service[svc]
            svc_started = time.perf_counter()
            container_id, image_digest, internal_ok = controller.start_service(scenario)
            started_scenarios.append(scenario)

            # 1. Verify zero external egress from inside container (must fail!)
            if svc == "lab-api-vuln":
                rc, out = _run_docker_exec(
                    container_id,
                    [
                        "python",
                        "-c",
                        (
                            "import socket; "
                            "socket.create_connection(('1.1.1.1', 53), timeout=2)"
                        ),
                    ],
                )
            else:
                rc, out = _run_docker_exec(
                    container_id,
                    ["sh", "-c", "nc -z -w 2 1.1.1.1 53"],
                )
            egress_blocked = rc != 0
            egress_detail = out[:200]

            # 2. Live service response smoke test inside isolated network
            if svc == "lab-api-vuln":
                rc_s, out_s = _run_docker_exec(
                    container_id,
                    [
                        "python",
                        "-c",
                        (
                            "import urllib.request; "
                            "print(urllib.request.urlopen('http://127.0.0.1:8080/health', "
                            "timeout=3).read().decode())"
                        ),
                    ],
                )
                smoke_passed = rc_s == 0 and "api.apate.lab" in out_s
                smoke_detail = out_s[:200]
            elif svc == "lab-infra-redis":
                rc_s, out_s = _run_docker_exec(container_id, ["redis-cli", "PING"])
                smoke_passed = rc_s == 0 and "PONG" in out_s
                smoke_detail = out_s[:200]
            else:
                smoke_passed = bool(container_id)
                smoke_detail = "container_started_and_healthy"

            # 3. Verify snapshot reset (container recreated cleanly from pinned image)
            reset_cid, reset_digest, reset_internal = controller.recreate_service(scenario)
            reset_verified = (
                bool(reset_cid)
                and reset_cid != container_id
                and reset_digest == image_digest
                and reset_internal
            )

            svc_ok = internal_ok and egress_blocked and smoke_passed and reset_verified
            if not svc_ok:
                results["all_checks_passed"] = False

            results["services"][svc] = {
                "scenario_id": scenario.scenario_id,
                "canonical_host": scenario.hostname,
                "container_id_initial": container_id[:12],
                "container_id_after_reset": reset_cid[:12],
                "image_digest": reset_digest,
                "network_internal_verified": internal_ok,
                "zero_egress_verified": egress_blocked,
                "zero_egress_detail": egress_detail,
                "smoke_test_passed": smoke_passed,
                "smoke_detail": smoke_detail,
                "reset_recreation_verified": reset_verified,
                "duration_seconds": round(time.perf_counter() - svc_started, 2),
                "passed": svc_ok,
            }
    finally:
        if teardown:
            for scenario in started_scenarios:
                with contextlib.suppress(Exception):
                    controller.stop_service(scenario)

    results["total_duration_seconds"] = round(time.perf_counter() - started, 2)
    canonical = json.dumps(results, sort_keys=True, separators=(",", ":"))
    results["receipt_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    if receipt_output is not None:
        receipt_output.parent.mkdir(parents=True, exist_ok=True)
        receipt_output.write_text(json.dumps(results, indent=2), encoding="utf-8")
    return results


def main() -> None:
    parser = argparse.ArgumentParser(description="Verify live APATE Docker laboratory runtime.")
    parser.add_argument(
        "--services",
        nargs="+",
        default=["lab-api-vuln", "lab-infra-redis"],
        help="Docker Compose lab services to verify.",
    )
    parser.add_argument("--no-teardown", action="store_true", help="Leave containers running.")
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON receipt output.")
    args = parser.parse_args()

    report = verify_live_lab(
        services=args.services,
        teardown=not args.no_teardown,
        receipt_output=args.out,
    )
    print(json.dumps(report, indent=2))
    if not report["all_checks_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
