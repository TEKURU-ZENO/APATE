"""APATE-GT-v2 ground-truth schema with 3-tier review & behavioral verification tracking (P13.7)."""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Any

from backend.schemas.common import StrictModel
from pydantic import Field


class ValidationLevel(StrEnum):
    """Strict separation between Level 1 advisory and Level 2 behavioral ground truth."""

    LEVEL_1_ADVISORY = "level_1_advisory"
    LEVEL_2_BEHAVIORAL = "level_2_behavioral"


class BenchmarkPartition(StrEnum):
    TRAIN_DEV = "train_dev"
    VALIDATION = "validation"
    HELD_OUT_EVAL = "held_out_eval"


class ReviewStatus(StrEnum):
    PENDING = "pending"
    AUTHOR_REVIEWED = "author_reviewed"
    REVIEWED_VERIFIED = "reviewed_verified"
    DISPUTED = "disputed"


class GroundTruthInstanceV2(StrictModel):
    """Single independently verifiable vulnerability instance or negative control (APATE-GT-v2)."""

    instance_id: str = Field(..., pattern=r"^APATE-GT-\d{4,}$")
    scenario_id: str
    asset_id: str
    canonical_host: str = Field(..., pattern=r"^[a-z0-9-]+\.apate\.lab$")
    vulnerable_app_version: str = ""
    cwe_id: str = Field(..., pattern=r"^CWE-\d{1,5}$")
    reference_ids: list[str] = Field(default_factory=list)
    validation_level: ValidationLevel = ValidationLevel.LEVEL_2_BEHAVIORAL
    expected_status: str = Field(..., pattern=r"^(validated|rejected|inconclusive)$")
    is_negative_control: bool = False
    preconditions: list[str] = Field(default_factory=list)
    validation_contract: dict[str, Any] = Field(default_factory=dict)
    expected_evidence: list[str] = Field(default_factory=list)
    negative_controls: list[str] = Field(default_factory=list)
    environment_hash: str = ""
    partition: BenchmarkPartition = BenchmarkPartition.HELD_OUT_EVAL
    review_status: ReviewStatus = ReviewStatus.PENDING
    # Three distinct audit verification flags (Audit §3 — never conflated)
    author_reviewed: bool = False
    independently_reviewed: bool = False
    behaviorally_verified: bool = False
    reviewer_id: str = ""
    reviewed_at: str = ""
    adjudication_status: str = "unreviewed"
    disagreement_log: list[dict[str, Any]] = Field(default_factory=list)


class APATEGroundTruthDatasetV2(StrictModel):
    """Versioned APATE-GT-v2 benchmark dataset with anti-leakage & independent-review guards."""

    dataset_name: str = "APATE-GroundTruth-v2"
    version: str = "2.0.0-candidate"
    instances: list[GroundTruthInstanceV2] = Field(default_factory=list)

    def dataset_sha256(self) -> str:
        canonical = json.dumps(
            [inst.model_dump(mode="json") for inst in self.instances],
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def verified_evaluation_instances(
        self, *, partition: BenchmarkPartition | None = None
    ) -> list[GroundTruthInstanceV2]:
        """Return ONLY independently reviewed & verified instances (excludes pending drafts)."""
        return [
            inst
            for inst in self.instances
            if inst.independently_reviewed
            and inst.review_status == ReviewStatus.REVIEWED_VERIFIED
            and (partition is None or inst.partition == partition)
        ]

    def validate_partition_integrity(self) -> list[str]:
        """Detect cross-split leakage and review-status contradictions."""
        issues: list[str] = []
        seen_ids: set[str] = set()
        train_families: set[tuple[str, str]] = set()
        eval_families: set[tuple[str, str]] = set()

        for inst in self.instances:
            if inst.instance_id in seen_ids:
                issues.append(f"Duplicate instance_id '{inst.instance_id}'.")
            seen_ids.add(inst.instance_id)

            family_key = (inst.scenario_id, inst.cwe_id)
            if inst.partition == BenchmarkPartition.TRAIN_DEV:
                train_families.add(family_key)
            elif inst.partition == BenchmarkPartition.HELD_OUT_EVAL:
                eval_families.add(family_key)

            if inst.expected_status == "validated" and inst.is_negative_control:
                issues.append(
                    f"Instance '{inst.instance_id}' cannot be both negative_control and validated."
                )
            if (
                inst.review_status == ReviewStatus.REVIEWED_VERIFIED
                and not inst.independently_reviewed
            ):
                issues.append(
                    f"Instance '{inst.instance_id}' marked reviewed_verified without "
                    "independently_reviewed=True."
                )

        overlap = train_families & eval_families
        for sc, cwe in sorted(overlap):
            issues.append(
                f"Benchmark leakage: ({sc}, {cwe}) appears in both train_dev and held_out_eval."
            )
        return issues
