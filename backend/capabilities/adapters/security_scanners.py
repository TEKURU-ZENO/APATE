"""Security analysis capability adapters: Semgrep, Trivy, Syft, Nuclei & OWASP ZAP (P4-06).

Every adapter enforces:
  - Explicit execution_mode ('live' vs 'fixture') with zero silent fallback.
  - Strict argument allowlists and non-destructive passive/baseline execution flags only.
  - Isolated worker environment (secrets stripped via build_isolated_worker_env).
  - Deterministic structured output parsers.
"""

from __future__ import annotations

import asyncio
import json
import shutil
import tempfile
from pathlib import Path
from typing import Any, Literal

from backend.capabilities.registry.capability_registry import (
    CapabilityDefinition,
    CapabilityRequest,
)
from backend.config.secrets import build_isolated_worker_env


def parse_semgrep_json(raw_json: str) -> dict[str, Any]:
    """Deterministically parse Semgrep --json SAST output."""
    data = json.loads(raw_json) if raw_json.strip() else {}
    findings: list[dict[str, Any]] = []
    for item in data.get("results", []):
        extra = item.get("extra") or {}
        meta = extra.get("metadata") or {}
        cwe_raw = meta.get("cwe", [])
        cwe_ids = cwe_raw if isinstance(cwe_raw, list) else ([str(cwe_raw)] if cwe_raw else [])
        findings.append(
            {
                "rule_id": str(item.get("check_id", "")),
                "path": str(item.get("path", "")),
                "line": int((item.get("start") or {}).get("line", 0)),
                "severity": str(extra.get("severity", "INFO")).lower(),
                "message": str(extra.get("message", "")),
                "cwe_ids": [str(c) for c in cwe_ids],
            }
        )
    return {
        "scanner": "semgrep",
        "finding_count": len(findings),
        "findings": findings,
        "errors": data.get("errors", []),
    }


def parse_trivy_json(raw_json: str) -> dict[str, Any]:
    """Deterministically parse Trivy --format json vulnerability & misconfig output."""
    data = json.loads(raw_json) if raw_json.strip() else {}
    vulnerabilities: list[dict[str, Any]] = []
    misconfigurations: list[dict[str, Any]] = []

    for result in data.get("Results", []):
        target_name = str(result.get("Target", ""))
        for vuln in result.get("Vulnerabilities") or []:
            vulnerabilities.append(
                {
                    "target": target_name,
                    "cve_id": str(vuln.get("VulnerabilityID", "")),
                    "package": str(vuln.get("PkgName", "")),
                    "installed_version": str(vuln.get("InstalledVersion", "")),
                    "fixed_version": str(vuln.get("FixedVersion", "")),
                    "severity": str(vuln.get("Severity", "UNKNOWN")).lower(),
                    "cwe_ids": [str(c) for c in (vuln.get("CweIDs") or [])],
                    "title": str(vuln.get("Title", "")),
                }
            )
        for mis in result.get("Misconfigurations") or []:
            misconfigurations.append(
                {
                    "target": target_name,
                    "id": str(mis.get("ID", "")),
                    "title": str(mis.get("Title", "")),
                    "severity": str(mis.get("Severity", "UNKNOWN")).lower(),
                    "status": str(mis.get("Status", "")),
                }
            )

    return {
        "scanner": "trivy",
        "vulnerability_count": len(vulnerabilities),
        "misconfiguration_count": len(misconfigurations),
        "vulnerabilities": vulnerabilities,
        "misconfigurations": misconfigurations,
    }


def parse_syft_cyclonedx_json(raw_json: str) -> dict[str, Any]:
    """Deterministically parse Syft CycloneDX JSON SBOM components."""
    data = json.loads(raw_json) if raw_json.strip() else {}
    components: list[dict[str, Any]] = []
    for comp in data.get("components") or []:
        components.append(
            {
                "name": str(comp.get("name", "")),
                "version": str(comp.get("version", "")),
                "type": str(comp.get("type", "library")),
                "purl": str(comp.get("purl", "")),
                "cpe": str(comp.get("cpe", "")),
            }
        )
    return {
        "scanner": "syft",
        "bom_format": str(data.get("bomFormat", "CycloneDX")),
        "component_count": len(components),
        "components": components,
    }


def parse_nuclei_jsonl(raw_jsonl: str) -> dict[str, Any]:
    """Deterministically parse Nuclei JSONL findings."""
    findings: list[dict[str, Any]] = []
    for line in raw_jsonl.splitlines():
        stripped = line.strip()
        if not stripped.startswith("{"):
            continue
        item = json.loads(stripped)
        info = item.get("info") or {}
        classification = info.get("classification") or {}
        findings.append(
            {
                "template_id": str(item.get("template-id", "")),
                "name": str(info.get("name", "")),
                "severity": str(info.get("severity", "info")).lower(),
                "matched_at": str(item.get("matched-at", "")),
                "cve_ids": [str(c) for c in (classification.get("cve-id") or [])],
                "cwe_ids": [str(c) for c in (classification.get("cwe-id") or [])],
            }
        )
    return {"scanner": "nuclei", "finding_count": len(findings), "findings": findings}


def parse_zap_report_json(raw_json: str) -> dict[str, Any]:
    """Deterministically parse OWASP ZAP JSON baseline/passive report alerts."""
    data = json.loads(raw_json) if raw_json.strip() else {}
    alerts: list[dict[str, Any]] = []
    for site in data.get("site") or []:
        site_name = str(site.get("@name", ""))
        for alert in site.get("alerts") or []:
            cwe_id = str(alert.get("cweid", "")).strip()
            alerts.append(
                {
                    "site": site_name,
                    "plugin_id": str(alert.get("pluginid", "")),
                    "name": str(alert.get("name", alert.get("alert", ""))),
                    "risk_desc": str(alert.get("riskdesc", "")),
                    "cwe_id": f"CWE-{cwe_id}" if cwe_id and cwe_id.isdigit() else "",
                    "count": int(alert.get("count", 1)),
                }
            )
    return {"scanner": "owasp_zap", "alert_count": len(alerts), "alerts": alerts}


class SemgrepSASTAdapter:
    """Static application security analysis adapter via Semgrep (Plan §4.2)."""

    definition = CapabilityDefinition(
        name="sast.semgrep_scan",
        tool_name="semgrep",
        tool_version="1.x",
        description="Runs bounded read-only Semgrep static analysis on an authorized source path.",
        is_active_probe=False,
        default_timeout_seconds=120.0,
    )

    def __init__(self, *, fixture_json_by_target: dict[str, str] | None = None) -> None:
        self._fixtures = fixture_json_by_target
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if fixture_json_by_target is not None else "live"
        )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        if self._fixtures is not None:
            if request.target not in self._fixtures:
                raise RuntimeError(f"No Semgrep fixture registered for '{request.target}'.")
            raw = self._fixtures[request.target]
            return parse_semgrep_json(raw), raw

        binary = shutil.which("semgrep")
        if not binary:
            raise RuntimeError("semgrep binary not installed on PATH; live SAST scan failed.")
        target_path = str(request.parameters.get("source_path", request.target))
        config = str(request.parameters.get("config", "auto"))
        if config not in {"auto", "p/default", "p/owasp-top-ten", "p/security-audit"}:
            raise ValueError(f"Semgrep config '{config}' not in approved allowlist.")

        proc = await asyncio.create_subprocess_exec(
            binary,
            "scan",
            "--config",
            config,
            "--json",
            "--quiet",
            target_path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=build_isolated_worker_env(),
        )
        stdout_b, stderr_b = await proc.communicate()
        raw = stdout_b.decode("utf-8", errors="replace")
        if proc.returncode not in {0, 1}:
            raise RuntimeError(f"semgrep exited {proc.returncode}: {stderr_b.decode()[:400]}")
        return parse_semgrep_json(raw), raw


class TrivyContainerScanAdapter:
    """Container & dependency vulnerability/misconfig analysis via Trivy (Plan §4.2)."""

    definition = CapabilityDefinition(
        name="sca.trivy_scan",
        tool_name="trivy",
        tool_version="0.x",
        description="Scans an authorized filesystem or pinned container image with Trivy.",
        is_active_probe=False,
        default_timeout_seconds=120.0,
    )

    def __init__(self, *, fixture_json_by_target: dict[str, str] | None = None) -> None:
        self._fixtures = fixture_json_by_target
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if fixture_json_by_target is not None else "live"
        )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        if self._fixtures is not None:
            if request.target not in self._fixtures:
                raise RuntimeError(f"No Trivy fixture registered for '{request.target}'.")
            raw = self._fixtures[request.target]
            return parse_trivy_json(raw), raw

        binary = shutil.which("trivy")
        if not binary:
            raise RuntimeError("trivy binary not installed on PATH; live container scan failed.")
        scan_type = str(request.parameters.get("scan_type", "fs"))
        if scan_type not in {"fs", "image", "config"}:
            raise ValueError(f"Trivy scan_type '{scan_type}' not in approved allowlist.")
        scan_target = str(request.parameters.get("scan_target", request.target))

        proc = await asyncio.create_subprocess_exec(
            binary,
            scan_type,
            "--format",
            "json",
            "--quiet",
            scan_target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=build_isolated_worker_env(),
        )
        stdout_b, stderr_b = await proc.communicate()
        raw = stdout_b.decode("utf-8", errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(f"trivy exited {proc.returncode}: {stderr_b.decode()[:400]}")
        return parse_trivy_json(raw), raw


class SyftSBOMAdapter:
    """Software Bill of Materials (SBOM) generation via Syft (Plan §4.2)."""

    definition = CapabilityDefinition(
        name="sbom.syft_generate",
        tool_name="syft",
        tool_version="1.x",
        description="Generates a CycloneDX JSON SBOM for an authorized image or directory.",
        is_active_probe=False,
        default_timeout_seconds=120.0,
    )

    def __init__(self, *, fixture_json_by_target: dict[str, str] | None = None) -> None:
        self._fixtures = fixture_json_by_target
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if fixture_json_by_target is not None else "live"
        )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        if self._fixtures is not None:
            if request.target not in self._fixtures:
                raise RuntimeError(f"No Syft fixture registered for '{request.target}'.")
            raw = self._fixtures[request.target]
            return parse_syft_cyclonedx_json(raw), raw

        binary = shutil.which("syft")
        if not binary:
            raise RuntimeError("syft binary not installed on PATH; live SBOM generation failed.")
        source = str(request.parameters.get("source", request.target))

        proc = await asyncio.create_subprocess_exec(
            binary,
            source,
            "-o",
            "cyclonedx-json",
            "-q",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=build_isolated_worker_env(),
        )
        stdout_b, stderr_b = await proc.communicate()
        raw = stdout_b.decode("utf-8", errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(f"syft exited {proc.returncode}: {stderr_b.decode()[:400]}")
        return parse_syft_cyclonedx_json(raw), raw


class NucleiTemplateAdapter:
    """Non-destructive misconfig/exposure template checker via Nuclei (Plan §4.2)."""

    definition = CapabilityDefinition(
        name="vuln.nuclei_passive_check",
        tool_name="nuclei",
        tool_version="3.x",
        description="Runs bounded non-destructive Nuclei passive/misconfig checks in labs.",
        is_active_probe=True,
        default_timeout_seconds=120.0,
    )

    _ALLOWED_TAG_SETS = {"misconfig,exposure,tech", "headers,cors,tech", "exposure"}

    def __init__(self, *, fixture_jsonl_by_target: dict[str, str] | None = None) -> None:
        self._fixtures = fixture_jsonl_by_target
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if fixture_jsonl_by_target is not None else "live"
        )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        if self._fixtures is not None:
            if request.target not in self._fixtures:
                raise RuntimeError(f"No Nuclei fixture registered for '{request.target}'.")
            raw = self._fixtures[request.target]
            return parse_nuclei_jsonl(raw), raw

        binary = shutil.which("nuclei")
        if not binary:
            raise RuntimeError("nuclei binary not installed on PATH; live scan failed.")
        tags = str(request.parameters.get("tags", "misconfig,exposure,tech"))
        if tags not in self._ALLOWED_TAG_SETS:
            raise ValueError(f"Nuclei tag set '{tags}' is not in the non-destructive allowlist.")

        proc = await asyncio.create_subprocess_exec(
            binary,
            "-u",
            request.target,
            "-tags",
            tags,
            "-severity",
            "info,low,medium,high",
            "-jsonl",
            "-silent",
            "-nc",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=build_isolated_worker_env(),
        )
        stdout_b, stderr_b = await proc.communicate()
        raw = stdout_b.decode("utf-8", errors="replace")
        if proc.returncode != 0:
            raise RuntimeError(f"nuclei exited {proc.returncode}: {stderr_b.decode()[:400]}")
        return parse_nuclei_jsonl(raw), raw


class OWASPZAPBaselineAdapter:
    """Passive baseline web application security check via OWASP ZAP (Plan §4.2)."""

    definition = CapabilityDefinition(
        name="web.owasp_zap_baseline",
        tool_name="owasp_zap",
        tool_version="2.x",
        description="Runs non-destructive passive OWASP ZAP baseline inspection against lab URLs.",
        is_active_probe=False,
        default_timeout_seconds=180.0,
    )

    def __init__(self, *, fixture_json_by_target: dict[str, str] | None = None) -> None:
        self._fixtures = fixture_json_by_target
        self.execution_mode: Literal["live", "fixture"] = (
            "fixture" if fixture_json_by_target is not None else "live"
        )

    async def execute(self, request: CapabilityRequest) -> tuple[dict[str, Any], str]:
        if self._fixtures is not None:
            if request.target not in self._fixtures:
                raise RuntimeError(f"No OWASP ZAP fixture registered for '{request.target}'.")
            raw = self._fixtures[request.target]
            return parse_zap_report_json(raw), raw

        binary = shutil.which("zap-baseline.py")
        if not binary:
            raise RuntimeError("zap-baseline.py not installed on PATH; live ZAP baseline failed.")

        with tempfile.TemporaryDirectory(prefix="apate-zap-") as tmpdir:
            report_path = Path(tmpdir) / "zap_report.json"
            proc = await asyncio.create_subprocess_exec(
                binary,
                "-t",
                request.target,
                "-J",
                str(report_path),
                "-I",
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=build_isolated_worker_env(),
            )
            _, stderr_b = await proc.communicate()
            if not report_path.exists():
                raise RuntimeError(
                    f"OWASP ZAP did not emit report JSON (exit {proc.returncode}): "
                    f"{stderr_b.decode()[:400]}"
                )
            raw = report_path.read_text(encoding="utf-8")
        return parse_zap_report_json(raw), raw
