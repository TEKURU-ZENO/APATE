"""Phase 12 clean-room reproducibility and benchmark validation tests (P12-01..15)."""

from __future__ import annotations

import json

from research.experiments.benchmark_suite import (
    GROUND_TRUTH_PATH,
    LEDGER_PATH,
    MANIFEST_PATH,
    run_full_apate_benchmark,
)


async def test_clean_room_reproducible_benchmark_and_ablations() -> None:
    assert GROUND_TRUTH_PATH.exists()

    run_a = await run_full_apate_benchmark(seed=42)
    run_b = await run_full_apate_benchmark(seed=42)

    # Clean-room reproducibility across identical seeds (P12-15)
    assert run_a["baselines"] == run_b["baselines"]
    assert run_a["ablations"] == run_b["ablations"]
    assert run_a["validation_metrics"]["receipt_chain_verified"] is True
    assert run_a["validation_metrics"]["reproducibility_rate"] == 1.0
    assert run_a["validation_metrics"]["incorrect_validation_rate"] == 0.0

    # Verify APATE Full outperforms conventional scanner & single-agent LLM baselines
    b1 = run_a["baselines"]["B1_conventional_scanners"]
    b2 = run_a["baselines"]["B2_single_agent_llm"]
    b4 = run_a["baselines"]["B4_multi_agent_no_critic"]
    b5 = run_a["baselines"]["B5_apate_full"]

    assert b5["f1"] > b1["f1"]
    assert b5["f1"] > b2["f1"]
    assert b5["false_positive_rate"] < b4["false_positive_rate"]
    assert run_a["ablations"]["RQ1_multi_vs_single_f1_gain"] > 0.0
    assert run_a["ablations"]["RQ2_critic_fpr_reduction"] > 0.0
    assert run_a["ablations"]["RQ5_adaptive_vs_static_planning"]["improvement_delta"] > 0.0

    # Verify frozen release manifest and experiment ledger exist and parse cleanly
    assert MANIFEST_PATH.exists()
    assert LEDGER_PATH.exists()
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    ledger = json.loads(LEDGER_PATH.read_text(encoding="utf-8"))
    assert manifest["release"] == "v1.0"
    assert ledger["release_tag"] == "v1.0"
