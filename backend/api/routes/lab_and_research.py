"""Laboratory readiness & live research ledger endpoints (/api/v1/lab, /api/v1/research)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

from fastapi import APIRouter

router = APIRouter(tags=["laboratory", "research"])

_REPO_ROOT = Path(__file__).resolve().parents[3]
_CATALOG_PATH = _REPO_ROOT / "laboratory" / "scenarios" / "catalog.json"
_LEDGER_PATH = _REPO_ROOT / "research" / "results" / "experiment_ledger.json"


def _probe_docker_daemon() -> dict[str, Any]:
    """Honestly probe Docker CLI & daemon availability without fabricating readiness."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return {"cli_available": False, "daemon_reachable": False, "detail": "docker CLI not found"}
    try:
        proc = subprocess.run(  # noqa: S603  # Fixed read-only docker info check
            [docker_bin, "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            text=True,
            timeout=3.0,
            check=False,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return {
                "cli_available": True,
                "daemon_reachable": True,
                "server_version": proc.stdout.strip(),
            }
        return {
            "cli_available": True,
            "daemon_reachable": False,
            "detail": (proc.stderr or proc.stdout).strip()[:200] or "Docker daemon unreachable",
        }
    except Exception as exc:
        return {"cli_available": True, "daemon_reachable": False, "detail": str(exc)[:200]}


@router.get("/lab/readiness", summary="Report isolated Docker laboratory readiness & catalog")
async def get_lab_readiness() -> dict[str, Any]:
    catalog: dict[str, Any] = {}
    if _CATALOG_PATH.exists():
        catalog = json.loads(_CATALOG_PATH.read_text(encoding="utf-8"))
    docker_status = _probe_docker_daemon()
    return {
        "ready_for_live_runs": bool(docker_status.get("daemon_reachable")),
        "network_name": catalog.get("network_name", "apate-lab-net"),
        "network_cidr": catalog.get("network_cidr", "172.28.0.0/24"),
        "zero_egress_required": True,
        "docker": docker_status,
        "scenarios": catalog.get("scenarios", []),
    }


@router.get(
    "/research/ledger",
    summary="Return the live-only research experiment ledger (synthetic records excluded)",
)
async def get_research_ledger() -> dict[str, Any]:
    if not _LEDGER_PATH.exists():
        return {
            "schema_version": "2.0.0",
            "synthetic_records_permitted": False,
            "live_experiments": [],
        }
    data: dict[str, Any] = json.loads(_LEDGER_PATH.read_text(encoding="utf-8"))
    return data
