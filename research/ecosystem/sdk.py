"""Phase 20: APATE Research Ecosystem SDK — plugin registry & reproducible bundle exporter."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol


class ResearchPlugin(Protocol):
    """Contract implemented by third-party APATE research agents or benchmark evaluators."""

    plugin_id: str
    version: str
    category: str

    def metadata(self) -> dict[str, Any]: ...


class ResearchEcosystemRegistry:
    """Registry enabling extensible community agents & benchmark modules (Phase 20)."""

    def __init__(self) -> None:
        self._plugins: dict[str, ResearchPlugin] = {}

    def register(self, plugin: ResearchPlugin) -> None:
        if plugin.plugin_id in self._plugins:
            raise ValueError(f"Plugin '{plugin.plugin_id}' already registered.")
        self._plugins[plugin.plugin_id] = plugin

    def list_plugins(self) -> list[dict[str, Any]]:
        return [
            {
                "plugin_id": p.plugin_id,
                "version": p.version,
                "category": p.category,
                **p.metadata(),
            }
            for p in self._plugins.values()
        ]


def export_reproducible_artifact_bundle(
    *,
    bundle_dir: Path,
    artifact_files: list[Path],
    experiment_id: str,
    git_commit: str,
) -> dict[str, Any]:
    """Export a self-contained checksummed artifact bundle manifest for peer review."""
    bundle_dir.mkdir(parents=True, exist_ok=True)
    file_hashes: dict[str, str] = {}
    for src in artifact_files:
        if not src.exists():
            raise FileNotFoundError(f"Artifact file not found: {src}")
        raw = src.read_bytes()
        digest = hashlib.sha256(raw).hexdigest()
        dest = bundle_dir / src.name
        dest.write_bytes(raw)
        file_hashes[src.name] = digest

    manifest: dict[str, Any] = {
        "schema": "apate-reproducible-bundle/1.0",
        "experiment_id": experiment_id,
        "git_commit": git_commit,
        "exported_at": datetime.now(tz=UTC).isoformat(),
        "files_sha256": file_hashes,
    }
    (bundle_dir / "bundle_manifest.json").write_text(
        json.dumps(manifest, indent=2), encoding="utf-8"
    )
    return manifest
