"""Fail-closed live Docker lab verifier with egress self-test & real HTTP health probes (P13.7).

Addresses Audit Findings A & B:
  - Verifies immutable registry RepoDigests + container health state + IP + Internal=true.
  - Never classifies a missing binary (rc=127 / 'not found') as proof of egress isolation.
  - Includes a local control self-test proving the egress probe detects reachable vs blocked ports.
  - Executes real application HTTP/protocol availability checks for every service.
  - Verifies canonical *.apate.lab DNS resolution matches expected lab IP.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import shutil
import socket
import subprocess
import time
from datetime import UTC, datetime
from enum import StrEnum
from pathlib import Path
from typing import Any

from backend.validation_lab.environments.orchestrator import (
    DockerRuntimeController,
    LabEnvironmentOrchestrator,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_COMPOSE_PATH = _REPO_ROOT / "laboratory" / "docker" / "docker-compose.lab.yml"


class EgressProbeStatus(StrEnum):
    """Strictly distinguishes proven isolation from missing binaries or allowed egress."""

    EGRESS_BLOCKED = "egress_blocked"
    EGRESS_ALLOWED = "egress_allowed"
    PROBE_TOOL_MISSING = "probe_tool_missing"
    PROBE_ERROR = "probe_error"


def classify_egress_probe(rc: int, output: str) -> EgressProbeStatus:
    """Classify egress probe exit code & explicit marker without false positives."""
    lowered = output.lower()
    if rc == 127 or "not found" in lowered or "no such file or directory" in lowered:
        return EgressProbeStatus.PROBE_TOOL_MISSING
    if "EGRESS_ALLOWED" in output:
        return EgressProbeStatus.EGRESS_ALLOWED
    if "EGRESS_BLOCKED" in output:
        return EgressProbeStatus.EGRESS_BLOCKED
    return EgressProbeStatus.PROBE_ERROR


def probe_tcp_egress_python(host: str, port: int, timeout: float = 1.5) -> tuple[int, str]:
    """Deterministic socket probe emitting explicit EGRESS_ALLOWED vs EGRESS_BLOCKED markers."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return 0, f"EGRESS_ALLOWED:{host}:{port}"
    except OSError as exc:
        return 1, f"EGRESS_BLOCKED:{type(exc).__name__}:{exc}"


def self_test_egress_verifier() -> dict[str, Any]:
    """Verify the egress probe itself detects reachable, blocked, and missing-binary cases."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    open_port = srv.getsockname()[1]
    try:
        rc_open, out_open = probe_tcp_egress_python("127.0.0.1", open_port, timeout=1.0)
        reachable_status = classify_egress_probe(rc_open, out_open)
    finally:
        srv.close()

    # After closing socket, connecting to that local port is deterministically refused/blocked
    rc_closed, out_closed = probe_tcp_egress_python("127.0.0.1", open_port, timeout=1.0)
    blocked_status = classify_egress_probe(rc_closed, out_closed)

    # Missing executable (rc=127) MUST NEVER classify as EGRESS_BLOCKED
    missing_status = classify_egress_probe(127, "sh: 1: nc: not found")

    passed = (
        reachable_status == EgressProbeStatus.EGRESS_ALLOWED
        and blocked_status == EgressProbeStatus.EGRESS_BLOCKED
        and missing_status == EgressProbeStatus.PROBE_TOOL_MISSING
    )
    return {
        "passed": passed,
        "reachable_control_status": reachable_status.value,
        "blocked_control_status": blocked_status.value,
        "missing_binary_status": missing_status.value,
    }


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


def _container_egress_probe(svc: str, container_id: str) -> tuple[EgressProbeStatus, str]:
    """Run an explicit marker-emitting egress probe inside the container."""
    if svc == "lab-api-vuln":
        py_code = (
            "import socket\n"
            "try:\n"
            "    s = socket.create_connection(('1.1.1.1', 53), timeout=2)\n"
            "    s.close()\n"
            "    print('EGRESS_ALLOWED')\n"
            "except OSError as e:\n"
            "    print(f'EGRESS_BLOCKED:{type(e).__name__}:{e}')\n"
        )
        rc, out = _run_docker_exec(container_id, ["python", "-c", py_code])
        return classify_egress_probe(rc, out), out[:240]

    # Use POSIX sh /dev/tcp or curl/wget with explicit binary check so missing tools fail closed
    shell_probe = (
        "if command -v curl >/dev/null 2>&1; then "
        "  curl -sS --max-time 2 http://1.1.1.1 >/dev/null 2>&1 "
        "    && echo EGRESS_ALLOWED || echo EGRESS_BLOCKED:curl_failed; "
        "elif command -v wget >/dev/null 2>&1; then "
        "  wget -q -T 2 -O /dev/null http://1.1.1.1 >/dev/null 2>&1 "
        "    && echo EGRESS_ALLOWED || echo EGRESS_BLOCKED:wget_failed; "
        "elif command -v nc >/dev/null 2>&1; then "
        "  nc -z -w 2 1.1.1.1 53 >/dev/null 2>&1 "
        "    && echo EGRESS_ALLOWED || echo EGRESS_BLOCKED:nc_failed; "
        "else exit 127; fi"
    )
    rc, out = _run_docker_exec(container_id, ["sh", "-c", shell_probe])
    return classify_egress_probe(rc, out), out[:240]


def _container_app_smoke_probe(svc: str, container_id: str) -> tuple[bool, str]:
    """Run real application-level HTTP or protocol availability checks for all 5 lab services."""
    if svc == "lab-api-vuln":
        cmd = [
            "python",
            "-c",
            (
                "import urllib.request; "
                "print(urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3)"
                ".read().decode())"
            ),
        ]
        rc, out = _run_docker_exec(container_id, cmd)
        return rc == 0 and "api.apate.lab" in out, out[:200]

    if svc == "lab-infra-redis":
        rc, out = _run_docker_exec(container_id, ["redis-cli", "PING"])
        return rc == 0 and "PONG" in out, out[:200]

    if svc == "juice-shop":
        rc, out = _run_docker_exec(
            container_id,
            ["wget", "-qO-", "http://127.0.0.1:3000/rest/admin/application-version"],
        )
        return rc == 0 and "version" in out.lower(), out[:200]

    if svc == "dvwa":
        rc, out = _run_docker_exec(
            container_id,
            ["curl", "-fsS", "http://127.0.0.1/login.php"],
        )
        return rc == 0 and "dvwa" in out.lower(), out[:200]

    if svc == "webgoat":
        rc, out = _run_docker_exec(
            container_id,
            ["curl", "-fsS", "http://127.0.0.1:8080/WebGoat/login"],
        )
        return rc == 0 and "webgoat" in out.lower(), out[:200]

    return False, f"No application smoke check defined for unknown service '{svc}'."


def _container_dns_probe(
    container_id: str, canonical_host: str, expected_ip: str
) -> tuple[bool, str]:
    """Verify canonical *.apate.lab hostname resolves strictly to expected isolated lab IP."""
    rc, out = _run_docker_exec(container_id, ["getent", "hosts", canonical_host])
    resolved_ok = rc == 0 and expected_ip in out.split()
    return resolved_ok, out[:200]


def verify_live_lab(
    *,
    services: list[str],
    teardown: bool = True,
    require_expected_digest: bool = True,
    receipt_output: Path | None = None,
) -> dict[str, Any]:
    """Provision live isolated containers, verify RepoDigests, health, DNS, egress & reset."""
    started = time.perf_counter()
    egress_self_test = self_test_egress_verifier()
    controller = DockerRuntimeController(compose_file=_COMPOSE_PATH)
    orch = LabEnvironmentOrchestrator(docker_controller=controller)
    by_service = {s.compose_service: s for s in orch.list_scenarios()}

    results: dict[str, Any] = {
        "verified_at": datetime.now(tz=UTC).isoformat(),
        "compose_file": str(_COMPOSE_PATH.relative_to(_REPO_ROOT)),
        "compose_sha256": controller.compose_sha256(),
        "egress_verifier_self_test": egress_self_test,
        "services": {},
        "all_checks_passed": bool(egress_self_test["passed"]),
    }

    started_scenarios = []
    try:
        for svc in services:
            if svc not in by_service:
                raise KeyError(f"Unknown compose service '{svc}'. Available: {sorted(by_service)}")
            scenario = by_service[svc]
            svc_started = time.perf_counter()
            insp = controller.start_service(
                scenario, require_expected_digest=require_expected_digest
            )
            started_scenarios.append(scenario)

            egress_status, egress_detail = _container_egress_probe(svc, insp.container_id)
            egress_blocked = egress_status == EgressProbeStatus.EGRESS_BLOCKED

            smoke_passed, smoke_detail = _container_app_smoke_probe(svc, insp.container_id)
            dns_passed, dns_detail = _container_dns_probe(
                insp.container_id, scenario.host, scenario.ip
            )

            reset_insp = controller.recreate_service(
                scenario, require_expected_digest=require_expected_digest
            )
            reset_verified = (
                bool(reset_insp.container_id)
                and reset_insp.container_id != insp.container_id
                and reset_insp.repo_digest == insp.repo_digest
                and reset_insp.health_status == "healthy"
                and reset_insp.network_internal_verified
            )

            svc_ok = (
                insp.network_internal_verified
                and insp.health_status == "healthy"
                and egress_blocked
                and smoke_passed
                and dns_passed
                and reset_verified
            )
            if not svc_ok:
                results["all_checks_passed"] = False

            results["services"][svc] = {
                "scenario_id": scenario.scenario_id,
                "canonical_host": scenario.host,
                "expected_ip": scenario.ip,
                "observed_ip": reset_insp.observed_ip,
                "container_id_initial": insp.container_id[:12],
                "container_id_after_reset": reset_insp.container_id[:12],
                "image_config_id": reset_insp.image_config_id,
                "repo_digest": reset_insp.repo_digest,
                "health_status": reset_insp.health_status,
                "network_internal_verified": insp.network_internal_verified,
                "egress_probe_status": egress_status.value,
                "zero_egress_verified": egress_blocked,
                "zero_egress_detail": egress_detail,
                "dns_resolution_verified": dns_passed,
                "dns_detail": dns_detail,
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
    parser.add_argument(
        "--allow-unpinned-digest",
        action="store_true",
        help="Allow containers without catalog expected_repo_digest (for initial digest capture).",
    )
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON receipt output.")
    args = parser.parse_args()

    report = verify_live_lab(
        services=args.services,
        teardown=not args.no_teardown,
        require_expected_digest=not args.allow_unpinned_digest,
        receipt_output=args.out,
    )
    print(json.dumps(report, indent=2))
    if not report["all_checks_passed"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
