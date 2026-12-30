"""NVD, OSV, and generic security advisory ingestion and incremental knowledge store."""

from backend.intelligence.advisories.ingestion import (
    FeedUpdateWatermark,
    VulnerabilityKnowledgeStore,
    parse_nvd_response,
    parse_osv_record,
)

__all__ = [
    "FeedUpdateWatermark",
    "VulnerabilityKnowledgeStore",
    "parse_nvd_response",
    "parse_osv_record",
]
