"""Asset Intelligence: records, deduplication, classification, scoring, coverage (P3-08..18)."""

from __future__ import annotations

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any
from urllib.parse import urlparse

from pydantic import Field

from backend.core.state.contracts import ObservationRecord
from backend.db.base import utcnow
from backend.schemas.common import StrictModel


class AssetType(StrEnum):
    WEB_APPLICATION = "web_application"
    API_SERVICE = "api_service"
    DATABASE = "database"
    CONTAINER = "container"
    HOST = "host"
    NETWORK_SERVICE = "network_service"


class StructuredAssetRecord(StrictModel):
    """Canonical structured asset record required by Phase 3 (P3-12)."""

    asset_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    asset_type: AssetType = AssetType.HOST
    address_or_hostname: str
    ip_addresses: list[str] = Field(default_factory=list)
    ports_and_services: list[dict[str, Any]] = Field(default_factory=list)
    technology_stack: list[dict[str, Any]] = Field(default_factory=list)
    version_evidence: dict[str, dict[str, Any]] = Field(default_factory=dict)
    security_signals: dict[str, Any] = Field(default_factory=dict)
    discovery_timestamp: datetime = Field(default_factory=utcnow)
    discovery_sources: list[str] = Field(default_factory=list)
    confidence: float = Field(default=0.5, ge=0.0, le=1.0)
    scope_status: str = "in_scope"


class AssetClassifier:
    """Deterministic multi-signal classifier for discovered assets (P3-09)."""

    _DB_PORTS = frozenset({3306, 5432, 6379, 27017, 1433, 9200})
    _HTTP_PORTS = frozenset({80, 443, 3000, 5000, 8000, 8080, 8443})

    @classmethod
    def classify(cls, asset: StructuredAssetRecord) -> AssetType:
        tech_names = {str(t.get("name", "")).lower() for t in asset.technology_stack}
        ports = {int(s["port"]) for s in asset.ports_and_services if "port" in s}
        service_names = {str(s.get("service", "")).lower() for s in asset.ports_and_services}
        content_type = str(asset.security_signals.get("content_type", "")).lower()

        if ports & cls._DB_PORTS or any(
            db in service_names for db in ("postgresql", "mysql", "redis", "mongodb")
        ):
            return AssetType.DATABASE
        if (
            "swagger-ui" in tech_names
            or "application/json" in content_type
            or "api" in asset.address_or_hostname
        ):
            return AssetType.API_SERVICE
        if ports & cls._HTTP_PORTS or any("http" in s for s in service_names):
            return AssetType.WEB_APPLICATION
        if any(tok in asset.address_or_hostname for tok in ("docker", "k8s", "pod", "container")):
            return AssetType.CONTAINER
        if ports:
            return AssetType.NETWORK_SERVICE
        return AssetType.HOST


class AssetConfidenceScorer:
    """Computes calibrated asset confidence from source corroboration & version evidence (P3-11)."""

    @staticmethod
    def score(asset: StructuredAssetRecord) -> float:
        base = 0.4
        # Corroboration across independent tools boosts confidence
        base += min(0.25, 0.1 * len(set(asset.discovery_sources)))
        if asset.ports_and_services:
            base += 0.15
        if asset.technology_stack:
            base += 0.1
        if asset.version_evidence:
            base += 0.1
        return round(min(0.99, base), 3)


class ObservationVerifier:
    """Validates raw capability observations before promoting them into shared inventory (P3-15)."""

    @staticmethod
    def verify(observation: ObservationRecord) -> tuple[bool, list[str]]:
        issues: list[str] = []
        if not observation.target.strip():
            issues.append("Observation missing target identifier.")
        if not observation.evidence_ref:
            issues.append("Observation missing immutable capability receipt reference.")
        if not observation.data:
            issues.append("Observation carries empty payload.")
        if observation.confidence < 0.2:
            issues.append(f"Observation confidence {observation.confidence} below minimum 0.2.")
        return len(issues) == 0, issues


class SharedAssetInventory:
    """Deduplicating shared asset store with prioritization and coverage (P3-08,16,17,18)."""

    def __init__(self) -> None:
        self._assets: dict[str, StructuredAssetRecord] = {}

    @staticmethod
    def normalize_key(address_or_url: str) -> str:
        raw = address_or_url.strip().lower()
        if "://" in raw:
            parsed = urlparse(raw)
            return (parsed.hostname or raw).lower()
        return raw.split("/")[0]

    def upsert(
        self,
        *,
        address_or_hostname: str,
        source: str,
        ip_addresses: list[str] | None = None,
        services: list[dict[str, Any]] | None = None,
        technologies: list[dict[str, Any]] | None = None,
        security_signals: dict[str, Any] | None = None,
    ) -> StructuredAssetRecord:
        """Merge and deduplicate observations across tools into a single asset record (P3-08)."""
        key = self.normalize_key(address_or_hostname)
        asset = self._assets.get(key)
        if asset is None:
            asset = StructuredAssetRecord(address_or_hostname=key)
            self._assets[key] = asset

        if source not in asset.discovery_sources:
            asset.discovery_sources.append(source)

        if ip_addresses:
            asset.ip_addresses = sorted(set(asset.ip_addresses) | set(ip_addresses))

        if services:
            existing_ports: dict[tuple[int, str], dict[str, Any]] = {
                (int(s["port"]), str(s.get("protocol", "tcp"))): s
                for s in asset.ports_and_services
                if "port" in s
            }
            for svc in services:
                port_key = (int(svc["port"]), str(svc.get("protocol", "tcp")))
                merged = dict(existing_ports.get(port_key, {}))
                for k, v in svc.items():
                    if v not in ("", [], None):
                        merged[k] = v
                existing_ports[port_key] = merged
                # Capture version evidence from service banners
                if svc.get("product") and svc.get("version"):
                    prod_key = str(svc["product"]).lower()
                    asset.version_evidence[prod_key] = {
                        "version": str(svc["version"]),
                        "source": source,
                        "cpes": list(svc.get("cpes", [])),
                    }
            asset.ports_and_services = list(existing_ports.values())

        if technologies:
            existing_tech = {
                str(t["name"]).lower(): t for t in asset.technology_stack if "name" in t
            }
            for tech in technologies:
                tname = str(tech["name"]).lower()
                prior = existing_tech.get(tname, {})
                merged_tech = dict(prior)
                for k, v in tech.items():
                    if v not in ("", [], None):
                        merged_tech[k] = v
                existing_tech[tname] = merged_tech
                if merged_tech.get("version"):
                    asset.version_evidence[tname] = {
                        "version": str(merged_tech["version"]),
                        "source": str(merged_tech.get("evidence_source", source)),
                        "raw": str(merged_tech.get("raw_evidence", "")),
                    }
            asset.technology_stack = list(existing_tech.values())

        if security_signals:
            asset.security_signals.update(security_signals)

        asset.asset_type = AssetClassifier.classify(asset)
        asset.confidence = AssetConfidenceScorer.score(asset)
        return asset

    def get(self, address_or_url: str) -> StructuredAssetRecord | None:
        return self._assets.get(self.normalize_key(address_or_url))

    def list_assets(self) -> list[StructuredAssetRecord]:
        return list(self._assets.values())

    def prioritize_targets(self) -> list[StructuredAssetRecord]:
        """Rank assets by exposure (services, web/API, version evidence) (P3-17)."""
        type_weight = {
            AssetType.API_SERVICE: 30,
            AssetType.WEB_APPLICATION: 25,
            AssetType.DATABASE: 20,
            AssetType.CONTAINER: 15,
            AssetType.NETWORK_SERVICE: 10,
            AssetType.HOST: 5,
        }
        return sorted(
            self._assets.values(),
            key=lambda a: (
                type_weight.get(a.asset_type, 0)
                + len(a.ports_and_services) * 5
                + len(a.version_evidence) * 4
                + (10 if a.security_signals.get("cors_wildcard") else 0)
            ),
            reverse=True,
        )

    def coverage_report(self, planned_targets: list[str]) -> dict[str, Any]:
        """Report discovery coverage over authorized scope (P3-18)."""
        normalized_planned = {self.normalize_key(t) for t in planned_targets}
        discovered_keys = set(self._assets.keys())
        covered = normalized_planned & discovered_keys
        total_services = sum(len(a.ports_and_services) for a in self._assets.values())
        total_tech = sum(len(a.technology_stack) for a in self._assets.values())
        ratio = round(len(covered) / len(normalized_planned), 3) if normalized_planned else 1.0
        return {
            "planned_targets": len(normalized_planned),
            "discovered_assets": len(self._assets),
            "covered_planned_targets": len(covered),
            "coverage_ratio": ratio,
            "uncovered_targets": sorted(normalized_planned - discovered_keys),
            "total_services_enumerated": total_services,
            "total_technologies_fingerprinted": total_tech,
        }
