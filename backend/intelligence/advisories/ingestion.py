"""NVD 2.0, OSV, and security advisory ingestion with caching & update tracking (P4-01,05,06,09)."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

import httpx
from pydantic import Field

from backend.db.base import utcnow
from backend.intelligence.cve.models import (
    AffectedVersionRange,
    NormalizedVulnerabilityRecord,
    deduplicate_vulnerabilities,
)
from backend.intelligence.cvss.parser import CVSSMetadata, parse_cvss_vector
from backend.intelligence.cwe.taxonomy import get_default_cwe_taxonomy
from backend.memory.vector_store import LocalCosineVectorStore
from backend.schemas.common import StrictModel
from backend.schemas.domain import Severity


class FeedUpdateWatermark(StrictModel):
    """Tracks incremental ingestion watermarks & source provenance per feed (P4-09, P13-16)."""

    feed_name: str
    source_mode: Literal["live_api", "local_cache", "fixture"] = "fixture"
    last_synced_at: datetime = Field(default_factory=utcnow)
    records_ingested: int = 0
    cursor_or_etag: str = ""


def parse_nvd_response(payload: dict[str, Any]) -> list[NormalizedVulnerabilityRecord]:
    """Parse an NVD CVE API v2.0 JSON payload into normalized vulnerability records (P4-01,02)."""
    taxonomy = get_default_cwe_taxonomy()
    records: list[NormalizedVulnerabilityRecord] = []

    for item in payload.get("vulnerabilities", []):
        cve = item.get("cve", item)
        cve_id = str(cve.get("id", "")).upper()
        if not cve_id:
            continue

        descriptions = cve.get("descriptions", [])
        description = next(
            (str(d.get("value", "")) for d in descriptions if d.get("lang") == "en"),
            str(descriptions[0].get("value", "")) if descriptions else "",
        )

        # Extract CWE IDs
        cwe_ids: list[str] = []
        for weakness in cve.get("weaknesses", []):
            for desc in weakness.get("description", []):
                val = str(desc.get("value", ""))
                if val.startswith("CWE-"):
                    cwe_ids.append(val)

        # Extract CVSS v4.0 or v3.1 metrics
        cvss_meta: CVSSMetadata | None = None
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key)
            if isinstance(entries, list) and entries:
                cvss_data = entries[0].get("cvssData", {})
                vector = str(cvss_data.get("vectorString", ""))
                score = cvss_data.get("baseScore")
                if vector and score is not None:
                    cvss_meta = parse_cvss_vector(vector, float(score))
                    break

        # Extract affected CPE version ranges
        ranges: list[AffectedVersionRange] = []
        for config in cve.get("configurations", []):
            for node in config.get("nodes", []):
                for match in node.get("cpeMatch", []):
                    if not match.get("vulnerable", True):
                        continue
                    criteria = str(match.get("criteria", ""))
                    vendor, product = _parse_cpe_vendor_product(criteria)
                    if not product:
                        continue
                    ranges.append(
                        AffectedVersionRange(
                            product=product,
                            vendor=vendor,
                            cpe_prefix=criteria,
                            version_start_including=match.get("versionStartIncluding"),
                            version_start_excluding=match.get("versionStartExcluding"),
                            version_end_including=match.get("versionEndIncluding"),
                            version_end_excluding=match.get("versionEndExcluding"),
                        )
                    )

        category = taxonomy.classify_category(cwe_ids[0] if cwe_ids else None, description)
        refs = [str(r.get("url", "")) for r in cve.get("references", []) if r.get("url")]

        records.append(
            NormalizedVulnerabilityRecord(
                canonical_id=cve_id,
                title=f"{cve_id}: {description[:96]}",
                description=description,
                sources=["nvd"],
                cwe_ids=sorted(set(cwe_ids)),
                category=category,
                cvss=cvss_meta,
                severity=cvss_meta.severity if cvss_meta else Severity.MEDIUM,
                affected_ranges=ranges,
                references=refs,
            )
        )
    return records


def parse_osv_record(payload: dict[str, Any]) -> NormalizedVulnerabilityRecord:
    """Parse an OSV (Open Source Vulnerabilities) JSON advisory into normalized format (P4-05)."""
    taxonomy = get_default_cwe_taxonomy()
    osv_id = str(payload.get("id", "")).upper()
    aliases = [str(a).upper() for a in payload.get("aliases", [])]
    summary = str(payload.get("summary") or payload.get("details") or osv_id)
    details = str(payload.get("details") or summary)

    cwe_ids: list[str] = []
    db_specific = payload.get("database_specific", {})
    if isinstance(db_specific, dict):
        for cwe in db_specific.get("cwe_ids", []):
            if str(cwe).startswith("CWE-"):
                cwe_ids.append(str(cwe))

    cvss_meta: CVSSMetadata | None = None
    for sev in payload.get("severity", []):
        if str(sev.get("type", "")).startswith("CVSS_"):
            score_str = str(sev.get("score", ""))
            if score_str.startswith("CVSS:"):
                numeric = float(db_specific.get("cvss_score", 7.5))
                cvss_meta = parse_cvss_vector(score_str, numeric)
                break

    ranges: list[AffectedVersionRange] = []
    for affected in payload.get("affected", []):
        pkg = affected.get("package", {})
        product = str(pkg.get("name", "")).lower()
        ecosystem = str(pkg.get("ecosystem", "")).lower()
        purl = str(pkg.get("purl", ""))
        exact = [str(v) for v in affected.get("versions", [])]

        parsed_any_range = False
        for rng in affected.get("ranges", []):
            start_inc: str | None = None
            end_exc: str | None = None
            end_inc: str | None = None
            for ev in rng.get("events", []):
                if "introduced" in ev and ev["introduced"] != "0":
                    start_inc = str(ev["introduced"])
                if "fixed" in ev:
                    end_exc = str(ev["fixed"])
                if "last_affected" in ev:
                    end_inc = str(ev["last_affected"])
            if product:
                ranges.append(
                    AffectedVersionRange(
                        product=product,
                        ecosystem=ecosystem,
                        purl=purl,
                        version_start_including=start_inc,
                        version_end_excluding=end_exc,
                        version_end_including=end_inc,
                        exact_versions=exact,
                    )
                )
                parsed_any_range = True
        if not parsed_any_range and product:
            ranges.append(
                AffectedVersionRange(
                    product=product,
                    ecosystem=ecosystem,
                    purl=purl,
                    exact_versions=exact,
                )
            )

    category = taxonomy.classify_category(cwe_ids[0] if cwe_ids else None, details)
    refs = [str(r.get("url", "")) for r in payload.get("references", []) if r.get("url")]

    return NormalizedVulnerabilityRecord(
        canonical_id=osv_id,
        aliases=aliases,
        title=f"{osv_id}: {summary[:96]}",
        description=details,
        sources=["osv"],
        cwe_ids=sorted(set(cwe_ids)),
        category=category,
        cvss=cvss_meta,
        severity=cvss_meta.severity if cvss_meta else Severity.MEDIUM,
        affected_ranges=ranges,
        references=refs,
    )


class VulnerabilityKnowledgeStore:
    """Cached, deduplicated vulnerability store with feed provenance & vector search."""

    def __init__(self, cache_path: Path | None = None) -> None:
        self._cache_path = cache_path
        self._records: dict[str, NormalizedVulnerabilityRecord] = {}
        self._watermarks: dict[str, FeedUpdateWatermark] = {}
        self._vector_index = LocalCosineVectorStore(dim=128)
        if self._cache_path is not None and self._cache_path.exists():
            self._load_cache()

    def _index_record(self, rec: NormalizedVulnerabilityRecord) -> None:
        text = (
            f"{rec.canonical_id} {' '.join(rec.cwe_ids)} {rec.title} {rec.description} "
            f"{' '.join(r.product for r in rec.affected_ranges)}"
        )
        self._vector_index.upsert(rec.canonical_id, text, {"canonical_id": rec.canonical_id})

    def _load_cache(self) -> None:
        if self._cache_path is None or not self._cache_path.exists():
            return
        data = json.loads(self._cache_path.read_text(encoding="utf-8"))
        for raw_rec in data.get("records", []):
            rec = NormalizedVulnerabilityRecord.model_validate(raw_rec)
            self._records[rec.canonical_id] = rec
            self._index_record(rec)
        for name, raw_wm in (data.get("watermarks") or {}).items():
            wm = FeedUpdateWatermark.model_validate(raw_wm)
            self._watermarks[name] = wm.model_copy(update={"source_mode": "local_cache"})

    def _persist_cache(self) -> None:
        if self._cache_path is None:
            return
        self._cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "records": [r.model_dump(mode="json") for r in self._records.values()],
            "watermarks": {k: v.model_dump(mode="json") for k, v in self._watermarks.items()},
        }
        self._cache_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def ingest_records(
        self,
        records: list[NormalizedVulnerabilityRecord],
        *,
        feed_name: str,
        cursor: str = "",
        source_mode: Literal["live_api", "local_cache", "fixture"] = "fixture",
    ) -> int:
        combined = deduplicate_vulnerabilities(list(self._records.values()) + records)
        self._records = {r.canonical_id: r for r in combined}
        for rec in self._records.values():
            self._index_record(rec)
        self._watermarks[feed_name] = FeedUpdateWatermark(
            feed_name=feed_name,
            source_mode=source_mode,
            last_synced_at=utcnow(),
            records_ingested=len(records),
            cursor_or_etag=cursor,
        )
        self._persist_cache()
        return len(self._records)

    def ingest_nvd_payload(
        self,
        payload: dict[str, Any],
        *,
        cursor: str = "",
        source_mode: Literal["live_api", "local_cache", "fixture"] = "fixture",
    ) -> int:
        return self.ingest_records(
            parse_nvd_response(payload),
            feed_name="nvd",
            cursor=cursor,
            source_mode=source_mode,
        )

    def ingest_osv_payloads(
        self,
        payloads: list[dict[str, Any]],
        *,
        cursor: str = "",
        source_mode: Literal["live_api", "local_cache", "fixture"] = "fixture",
    ) -> int:
        parsed = [parse_osv_record(p) for p in payloads]
        return self.ingest_records(
            parsed,
            feed_name="osv",
            cursor=cursor,
            source_mode=source_mode,
        )

    async def fetch_nvd_feed(
        self,
        *,
        keyword: str,
        transport: httpx.AsyncBaseTransport | None = None,
        api_key: str | None = None,
    ) -> int:
        """Fetch NVD CVE v2.0 feed over HTTP; explicitly tags live_api vs fixture provenance."""
        mode: Literal["live_api", "fixture"] = (
            "fixture" if isinstance(transport, httpx.MockTransport) else "live_api"
        )
        headers = {"apiKey": api_key} if api_key else {}
        async with httpx.AsyncClient(transport=transport, timeout=20.0, headers=headers) as client:
            resp = await client.get(
                "https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"keywordSearch": keyword},
            )
            resp.raise_for_status()
            return self.ingest_nvd_payload(resp.json(), cursor=keyword, source_mode=mode)

    async def fetch_osv_package(
        self,
        *,
        package_name: str,
        ecosystem: str,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> int:
        """Query OSV REST API for a package & ecosystem; tags live_api vs fixture provenance."""
        mode: Literal["live_api", "fixture"] = (
            "fixture" if isinstance(transport, httpx.MockTransport) else "live_api"
        )
        async with httpx.AsyncClient(transport=transport, timeout=20.0) as client:
            resp = await client.post(
                "https://api.osv.dev/v1/query",
                json={"package": {"name": package_name, "ecosystem": ecosystem}},
            )
            resp.raise_for_status()
            vulns = resp.json().get("vulns", [])
            return self.ingest_osv_payloads(
                vulns, cursor=f"{ecosystem}:{package_name}", source_mode=mode
            )

    def semantic_search(
        self, query: str, *, top_k: int = 5, min_score: float = 0.05
    ) -> list[tuple[NormalizedVulnerabilityRecord, float]]:
        """Retrieve semantically relevant advisories via dense cosine similarity (P4-13)."""
        hits = self._vector_index.search(query, top_k=top_k, min_score=min_score)
        results: list[tuple[NormalizedVulnerabilityRecord, float]] = []
        for cid, score, _ in hits:
            rec = self._records.get(cid)
            if rec is not None:
                results.append((rec, score))
        return results

    def get(self, canonical_id: str) -> NormalizedVulnerabilityRecord | None:
        return self._records.get(canonical_id.upper())

    def all_records(self) -> list[NormalizedVulnerabilityRecord]:
        return list(self._records.values())

    def get_watermark(self, feed_name: str) -> FeedUpdateWatermark | None:
        return self._watermarks.get(feed_name)


def _parse_cpe_vendor_product(cpe_uri: str) -> tuple[str, str]:
    """Parse vendor and product fields from CPE 2.3 (`cpe:2.3:a:vendor:product:...`) or 2.2."""
    parts = cpe_uri.split(":")
    if cpe_uri.startswith("cpe:2.3:") and len(parts) >= 5:
        return parts[3].lower(), parts[4].lower()
    if cpe_uri.startswith("cpe:/") and len(parts) >= 4:
        return parts[2].lower(), parts[3].lower()
    return "", ""
