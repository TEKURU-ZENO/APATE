"""Phase 12/13 ledger separation and historical synthetic provenance tests."""

from __future__ import annotations

import json
from pathlib import Path

from research.experiments.benchmark_suite import (
    GROUND_TRUTH_PATH,
    LEDGER_PATH,
    MANIFEST_PATH,
    run_full_apate_benchmark,
)

HISTORICAL_LEDGER_PATH = (
    Path(__file__).resolve().parents[2]
    / "research"
    / "results"
    / "historical"
    / "synthetic_v1_experiment_ledger.json"
)


async def test_synthetic_simulation_and_historical_ledger_separation() -> None:
    assert GROUND_TRUTH_PATH.exists()
    assert MANIFEST_PATH.exists()

    # Production live ledger MUST forbid synthetic entries and separate historical archive
    prod_ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    assert prod_ledger["synthetic_records_permitted"] is False
    assert prod_ledger["live_experiments"] == []

    # Historical synthetic simulation ledger preserved intact with explicit audit notice
    assert HISTORICAL_LEDGER_PATH.exists()
    hist = json.loads(HISTORICAL_LEDGER_PATH.read_text(encoding="utf-8"))
    assert hist["archive_notice"]["experiment_type"] == "synthetic_software_simulation"
    assert hist["archive_notice"]["valid_for_live_pentest_claims"] is False

    # Software-level simulation suite remains deterministic for unit regression testing
    run_a = await run_full_apate_benchmark(seed=42)
    run_b = await run_full_apate_benchmark(seed=42)
    assert run_a["baselines"] == run_b["baselines"]
    assert run_a["validation_metrics"]["receipt_chain_verified"] is True
