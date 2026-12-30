"""Phase 18: Continuous vulnerability research — feed freshness SLA & advisory snapshot diffing."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from backend.intelligence.advisories.ingestion import FeedUpdateWatermark
from backend.intelligence.cve.models import NormalizedVulnerabilityRecord
from backend.schemas.common import StrictModel


class FeedFreshnessReport(StrictModel):
    feed_name: str
    source_mode: str
    age_hours: float
    is_stale: bool
    sla_hours: float


class AdvisorySnapshotDiff(StrictModel):
    added_ids: list[str]
    removed_ids: list[str]
    severity_changed_ids: list[str]


def check_feed_freshness(
    watermarks: list[FeedUpdateWatermark],
    *,
    sla_hours: float = 24.0,
    now: datetime | None = None,
) -> list[FeedFreshnessReport]:
    """Identify stale vulnerability intelligence feeds exceeding freshness SLA (Phase 18)."""
    ref_now = now or datetime.now(tz=UTC)
    reports: list[FeedFreshnessReport] = []
    for wm in watermarks:
        synced = (
            wm.last_synced_at.replace(tzinfo=UTC)
            if wm.last_synced_at.tzinfo is None
            else wm.last_synced_at.astimezone(UTC)
        )
        delta: timedelta = ref_now - synced
        age_hours = round(max(0.0, delta.total_seconds() / 3600.0), 2)
        reports.append(
            FeedFreshnessReport(
                feed_name=wm.feed_name,
                source_mode=wm.source_mode,
                age_hours=age_hours,
                is_stale=age_hours > sla_hours,
                sla_hours=sla_hours,
            )
        )
    return reports


def diff_advisory_snapshots(
    previous: list[NormalizedVulnerabilityRecord],
    current: list[NormalizedVulnerabilityRecord],
) -> AdvisorySnapshotDiff:
    """Deterministically diff two frozen vulnerability advisory snapshots (Phase 18)."""
    prev_map = {r.canonical_id: r for r in previous}
    curr_map = {r.canonical_id: r for r in current}
    added = sorted(set(curr_map) - set(prev_map))
    removed = sorted(set(prev_map) - set(curr_map))
    sev_changed = sorted(
        cid
        for cid in (set(curr_map) & set(prev_map))
        if curr_map[cid].severity != prev_map[cid].severity
    )
    return AdvisorySnapshotDiff(
        added_ids=added,
        removed_ids=removed,
        severity_changed_ids=sev_changed,
    )
