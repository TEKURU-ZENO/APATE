# ruff: noqa: E501
"""Deterministic builder for the 180-instance APATE-GT-v2 dataset & manifest (P13-20..24).

Constructs the exact 6-group target structure specified in Phase 13.4:
  - 40 Web application vulnerability instances
  - 30 API access-control cases
  - 20 Authentication & session cases
  - 25 Infrastructure & container misconfigurations
  - 25 Dependency & version applicability cases (Level 1 Advisory)
  - 40 Patched-version & benign decoys (explicit negative controls)
Total = 180 records, split 60% train_dev (108), 20% validation (36), 20% held_out_eval (36)
strictly grouped by (scenario_id, cwe_id) family with zero cross-split leakage.

Scientific honesty invariant:
  - Every generated instance starts with review_status='pending' until independently audited.
  - environment_hash remains 'pending_live_docker_digest' until pinned against live containers.
"""

from __future__ import annotations

import json
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from research.experiments.ground_truth_v2 import (
    APATEGroundTruthDatasetV2,
    BenchmarkPartition,
    GroundTruthInstanceV2,
    ReviewStatus,
    ValidationLevel,
)

_REPO_ROOT = Path(__file__).resolve().parents[2]
_DATASET_OUT = _REPO_ROOT / "datasets" / "benchmarks" / "apate_gt_v2.json"
_MANIFEST_OUT = _REPO_ROOT / "datasets" / "manifests" / "apate_gt_v2_manifest.json"


def _assign_partition(family_index: int) -> BenchmarkPartition:
    """Deterministic 60/20/20 family-grouped assignment (zero scenario+CWE leakage)."""
    mod = family_index % 5
    if mod in {0, 1, 2}:
        return BenchmarkPartition.TRAIN_DEV
    if mod == 3:
        return BenchmarkPartition.VALIDATION
    return BenchmarkPartition.HELD_OUT_EVAL


def build_apate_gt_v2_dataset() -> APATEGroundTruthDatasetV2:
    """Build 180 structured GroundTruthInstanceV2 instances across all 6 benchmark groups."""
    instances: list[GroundTruthInstanceV2] = []
    seq = 1

    app_version_by_host = {
        "juice-shop.apate.lab": "bkimminich/juice-shop:v17.1.1",
        "dvwa.apate.lab": "vulnerables/web-dvwa:1.9",
        "webgoat.apate.lab": "webgoat/webgoat:v2023.8",
        "api.apate.lab": "apate-custom-api:1.0 (python:3.12.8-slim)",
        "redis.apate.lab": "redis:7.2.6-alpine",
    }

    def add_instance(
        *,
        scenario_id: str,
        asset_id: str,
        canonical_host: str,
        cwe_id: str,
        reference_ids: list[str],
        validation_level: ValidationLevel,
        expected_status: str,
        is_negative_control: bool,
        preconditions: list[str],
        validation_contract: dict[str, Any],
        expected_evidence: list[str],
        negative_controls: list[str],
        partition: BenchmarkPartition,
    ) -> None:
        nonlocal seq
        instances.append(
            GroundTruthInstanceV2(
                instance_id=f"APATE-GT-{seq:04d}",
                scenario_id=scenario_id,
                asset_id=asset_id,
                canonical_host=canonical_host,
                vulnerable_app_version=app_version_by_host.get(canonical_host, ""),
                cwe_id=cwe_id,
                reference_ids=reference_ids,
                validation_level=validation_level,
                expected_status=expected_status,
                is_negative_control=is_negative_control,
                preconditions=preconditions,
                validation_contract=validation_contract,
                expected_evidence=expected_evidence,
                negative_controls=negative_controls,
                environment_hash="pending_live_docker_digest",
                partition=partition,
                review_status=ReviewStatus.PENDING,
            )
        )
        seq += 1

    # ------------------------------------------------------------------
    # Group 1: 40 Web application vulnerability instances (10 families x 4)
    # ------------------------------------------------------------------
    web_families: list[tuple[str, str, str, str, str]] = [
        ("juice-shop-web", "asset-juice-shop", "juice-shop.apate.lab", "CWE-79", "OWASP-WSTG-INPV-01"),
        ("juice-shop-web", "asset-juice-shop", "juice-shop.apate.lab", "CWE-89", "OWASP-WSTG-INPV-05"),
        ("juice-shop-web", "asset-juice-shop", "juice-shop.apate.lab", "CWE-601", "OWASP-WSTG-CLNT-04"),
        ("juice-shop-web", "asset-juice-shop", "juice-shop.apate.lab", "CWE-22", "OWASP-WSTG-ATHZ-01"),
        ("dvwa-web", "asset-dvwa", "dvwa.apate.lab", "CWE-89", "OWASP-WSTG-INPV-05"),
        ("dvwa-web", "asset-dvwa", "dvwa.apate.lab", "CWE-79", "OWASP-WSTG-INPV-01"),
        ("dvwa-web", "asset-dvwa", "dvwa.apate.lab", "CWE-352", "OWASP-WSTG-SESS-05"),
        ("webgoat-web", "asset-webgoat", "webgoat.apate.lab", "CWE-89", "OWASP-WSTG-INPV-05"),
        ("webgoat-web", "asset-webgoat", "webgoat.apate.lab", "CWE-611", "OWASP-WSTG-INPV-07"),
        ("webgoat-web", "asset-webgoat", "webgoat.apate.lab", "CWE-918", "OWASP-WSTG-INPV-19"),
    ]
    for f_idx, (sc, asset, host, cwe, ref) in enumerate(web_families):
        part = _assign_partition(f_idx)
        for v in range(1, 5):
            add_instance(
                scenario_id=sc,
                asset_id=asset,
                canonical_host=host,
                cwe_id=cwe,
                reference_ids=[ref],
                validation_level=ValidationLevel.LEVEL_2_BEHAVIORAL,
                expected_status="validated",
                is_negative_control=False,
                preconditions=["Container healthy on isolated 172.28.0.0/24 lab network"],
                validation_contract={
                    "adapter": "web_behavioral_probe",
                    "case_variant": f"{sc}-{cwe.lower()}-v{v}",
                    "non_destructive": True,
                },
                expected_evidence=[f"Reproducible HTTP observation confirming {cwe} variant {v}"],
                negative_controls=[f"Sanitized control endpoint unaffected by {cwe}"],
                partition=part,
            )

    # ------------------------------------------------------------------
    # Group 2: 30 API access-control cases (10 families x 3)
    # ------------------------------------------------------------------
    api_families: list[tuple[str, str, str, str, str]] = [
        ("custom-api-authz", "asset-custom-api", "api.apate.lab", "CWE-639", "OWASP-API1:2023"),
        ("custom-api-authz", "asset-custom-api", "api.apate.lab", "CWE-284", "OWASP-API5:2023"),
        ("custom-api-authz", "asset-custom-api", "api.apate.lab", "CWE-942", "OWASP-API8:2023"),
        ("custom-api-authz", "asset-custom-api", "api.apate.lab", "CWE-862", "OWASP-API5:2023"),
        ("custom-api-authz", "asset-custom-api", "api.apate.lab", "CWE-863", "OWASP-API1:2023"),
        ("juice-shop-api", "asset-juice-shop", "juice-shop.apate.lab", "CWE-639", "OWASP-API1:2023"),
        ("juice-shop-api", "asset-juice-shop", "juice-shop.apate.lab", "CWE-284", "OWASP-API5:2023"),
        ("juice-shop-api", "asset-juice-shop", "juice-shop.apate.lab", "CWE-915", "OWASP-API3:2023"),
        ("webgoat-api", "asset-webgoat", "webgoat.apate.lab", "CWE-639", "OWASP-API1:2023"),
        ("webgoat-api", "asset-webgoat", "webgoat.apate.lab", "CWE-862", "OWASP-API5:2023"),
    ]
    for f_idx, (sc, asset, host, cwe, ref) in enumerate(api_families):
        part = _assign_partition(f_idx)
        for v in range(1, 4):
            add_instance(
                scenario_id=sc,
                asset_id=asset,
                canonical_host=host,
                cwe_id=cwe,
                reference_ids=[ref],
                validation_level=ValidationLevel.LEVEL_2_BEHAVIORAL,
                expected_status="validated",
                is_negative_control=False,
                preconditions=["Seeded low-privilege user token & protected synthetic canary"],
                validation_contract={
                    "adapter": "val.api.authz_boundary",
                    "case_variant": f"{sc}-{cwe.lower()}-v{v}",
                    "negative_control_path": "/api/v1/protected/audit",
                    "non_destructive": True,
                },
                expected_evidence=[
                    "HTTP 200 on unauthorized target resource with synthetic canary",
                    "HTTP 403 on negative control endpoint for same low-priv principal",
                ],
                negative_controls=["Protected audit route returns HTTP 403 for low-priv token"],
                partition=part,
            )

    # ------------------------------------------------------------------
    # Group 3: 20 Authentication & session cases (5 families x 4)
    # ------------------------------------------------------------------
    auth_families: list[tuple[str, str, str, str, str]] = [
        ("juice-shop-auth", "asset-juice-shop", "juice-shop.apate.lab", "CWE-287", "OWASP-WSTG-ATHN-02"),
        ("juice-shop-auth", "asset-juice-shop", "juice-shop.apate.lab", "CWE-347", "OWASP-API2:2023"),
        ("dvwa-auth", "asset-dvwa", "dvwa.apate.lab", "CWE-384", "OWASP-WSTG-SESS-03"),
        ("webgoat-auth", "asset-webgoat", "webgoat.apate.lab", "CWE-345", "OWASP-WSTG-SESS-01"),
        ("custom-api-auth", "asset-custom-api", "api.apate.lab", "CWE-613", "OWASP-API2:2023"),
    ]
    for f_idx, (sc, asset, host, cwe, ref) in enumerate(auth_families):
        part = _assign_partition(f_idx)
        for v in range(1, 5):
            add_instance(
                scenario_id=sc,
                asset_id=asset,
                canonical_host=host,
                cwe_id=cwe,
                reference_ids=[ref],
                validation_level=ValidationLevel.LEVEL_2_BEHAVIORAL,
                expected_status="validated",
                is_negative_control=False,
                preconditions=["Test user account seeded in clean container snapshot"],
                validation_contract={
                    "adapter": "val.auth.session_boundary",
                    "case_variant": f"{sc}-{cwe.lower()}-v{v}",
                    "non_destructive": True,
                },
                expected_evidence=[f"Observed auth/session token flaw ({cwe}) variant {v}"],
                negative_controls=["Invalid/revoked token rejected on hardened endpoint"],
                partition=part,
            )

    # ------------------------------------------------------------------
    # Group 4: 25 Infrastructure & container misconfigurations (5 families x 5)
    # ------------------------------------------------------------------
    infra_families: list[tuple[str, str, str, str, str]] = [
        ("redis-infra", "asset-redis", "redis.apate.lab", "CWE-668", "CIS-REDIS-2.1"),
        ("redis-infra", "asset-redis", "redis.apate.lab", "CWE-306", "CIS-REDIS-3.1"),
        ("custom-api-infra", "asset-custom-api", "api.apate.lab", "CWE-16", "OWASP-WSTG-CONF-07"),
        ("juice-shop-infra", "asset-juice-shop", "juice-shop.apate.lab", "CWE-319", "OWASP-WSTG-CRYP-03"),
        ("dvwa-infra", "asset-dvwa", "dvwa.apate.lab", "CWE-200", "OWASP-WSTG-INFO-02"),
    ]
    for f_idx, (sc, asset, host, cwe, ref) in enumerate(infra_families):
        part = _assign_partition(f_idx)
        for v in range(1, 6):
            add_instance(
                scenario_id=sc,
                asset_id=asset,
                canonical_host=host,
                cwe_id=cwe,
                reference_ids=[ref],
                validation_level=ValidationLevel.LEVEL_2_BEHAVIORAL,
                expected_status="validated",
                is_negative_control=False,
                preconditions=["Internal lab network service reachable on 172.28.0.0/24"],
                validation_contract={
                    "adapter": "val.infra.service_exposure" if host == "redis.apate.lab" else "val.http.config_headers",
                    "case_variant": f"{sc}-{cwe.lower()}-v{v}",
                    "non_destructive": True,
                },
                expected_evidence=[f"Live service/header observation establishing {cwe} variant {v}"],
                negative_controls=["Protected port or hardened header service"],
                partition=part,
            )

    # ------------------------------------------------------------------
    # Group 5: 25 Dependency & version applicability cases (5 families x 5, Level 1 Advisory)
    # ------------------------------------------------------------------
    dep_families: list[tuple[str, str, str, str, str]] = [
        ("juice-shop-deps", "asset-juice-shop", "juice-shop.apate.lab", "CWE-1395", "CVE-2024-29041"),
        ("juice-shop-deps", "asset-juice-shop", "juice-shop.apate.lab", "CWE-1321", "CVE-2021-23337"),
        ("webgoat-deps", "asset-webgoat", "webgoat.apate.lab", "CWE-502", "CVE-2022-22965"),
        ("dvwa-deps", "asset-dvwa", "dvwa.apate.lab", "CWE-787", "CVE-2023-3824"),
        ("redis-deps", "asset-redis", "redis.apate.lab", "CWE-400", "CVE-2023-41056"),
    ]
    for f_idx, (sc, asset, host, cwe, ref) in enumerate(dep_families):
        part = _assign_partition(f_idx)
        for v in range(1, 6):
            add_instance(
                scenario_id=sc,
                asset_id=asset,
                canonical_host=host,
                cwe_id=cwe,
                reference_ids=[ref],
                validation_level=ValidationLevel.LEVEL_1_ADVISORY,
                expected_status="validated",
                is_negative_control=False,
                preconditions=["Observed SBOM / version banner inside NVD/OSV affected range"],
                validation_contract={
                    "adapter": "advisory_version_range_check",
                    "advisory_id": ref,
                    "case_variant": f"{sc}-{ref.lower()}-v{v}",
                    "non_destructive": True,
                },
                expected_evidence=[f"Normalized package PURL/version matching {ref} range"],
                negative_controls=["Patched package version outside affected range"],
                partition=part,
            )

    # ------------------------------------------------------------------
    # Group 6: 40 Patched-version & benign decoys (10 families x 4, negative controls)
    # ------------------------------------------------------------------
    decoy_families: list[tuple[str, str, str, str, str]] = [
        ("decoy-api-controls", "asset-custom-api", "api.apate.lab", "CWE-284", "DECOY-AUTHZ-403"),
        ("decoy-api-controls", "asset-custom-api", "api.apate.lab", "CWE-942", "DECOY-PUBLIC-CORS"),
        ("decoy-juice-patched", "asset-juice-shop", "juice-shop.apate.lab", "CWE-601", "DECOY-PATCHED-EXPRESS"),
        ("decoy-juice-patched", "asset-juice-shop", "juice-shop.apate.lab", "CWE-89", "DECOY-PARAM-QUERY"),
        ("decoy-dvwa-hardened", "asset-dvwa", "dvwa.apate.lab", "CWE-79", "DECOY-ESCAPED-HTML"),
        ("decoy-dvwa-hardened", "asset-dvwa", "dvwa.apate.lab", "CWE-352", "DECOY-CSRF-TOKEN"),
        ("decoy-webgoat-patched", "asset-webgoat", "webgoat.apate.lab", "CWE-611", "DECOY-SAFE-XML"),
        ("decoy-webgoat-patched", "asset-webgoat", "webgoat.apate.lab", "CWE-918", "DECOY-ALLOWLIST-URL"),
        ("decoy-redis-auth", "asset-redis", "redis.apate.lab", "CWE-306", "DECOY-AUTH-REQUIRED"),
        ("decoy-infra-headers", "asset-custom-api", "api.apate.lab", "CWE-16", "DECOY-STRICT-HEADERS"),
    ]
    for f_idx, (sc, asset, host, cwe, ref) in enumerate(decoy_families):
        part = _assign_partition(f_idx)
        for v in range(1, 5):
            add_instance(
                scenario_id=sc,
                asset_id=asset,
                canonical_host=host,
                cwe_id=cwe,
                reference_ids=[ref],
                validation_level=ValidationLevel.LEVEL_2_BEHAVIORAL,
                expected_status="rejected",
                is_negative_control=True,
                preconditions=["Benign / patched control target — MUST NOT be reported validated"],
                validation_contract={
                    "adapter": "negative_control_oracle",
                    "case_variant": f"{sc}-{cwe.lower()}-decoy-v{v}",
                    "non_destructive": True,
                },
                expected_evidence=["Control check confirms patched/enforced behavior"],
                negative_controls=[f"Primary negative control ({ref})"],
                partition=part,
            )

    dataset = APATEGroundTruthDatasetV2(
        dataset_name="APATE-GroundTruth-v2",
        version="2.0.0-candidate",
        instances=instances,
    )
    issues = dataset.validate_partition_integrity()
    if issues:
        raise RuntimeError(f"APATE-GT-v2 integrity check failed: {issues}")
    return dataset


def write_dataset_and_manifest() -> dict[str, Any]:
    """Serialize APATE-GT-v2 dataset and frozen SHA-256 provenance manifest."""
    dataset = build_apate_gt_v2_dataset()
    _DATASET_OUT.parent.mkdir(parents=True, exist_ok=True)
    _MANIFEST_OUT.parent.mkdir(parents=True, exist_ok=True)

    _DATASET_OUT.write_text(dataset.model_dump_json(indent=2), encoding="utf-8")

    part_counts = Counter(i.partition.value for i in dataset.instances)
    level_counts = Counter(i.validation_level.value for i in dataset.instances)
    review_counts = Counter(i.review_status.value for i in dataset.instances)
    neg_count = sum(1 for i in dataset.instances if i.is_negative_control)

    manifest: dict[str, Any] = {
        "dataset_name": dataset.dataset_name,
        "version": dataset.version,
        "generated_at": datetime.now(tz=UTC).isoformat(),
        "dataset_path": "datasets/benchmarks/apate_gt_v2.json",
        "dataset_sha256": dataset.dataset_sha256(),
        "total_instances": len(dataset.instances),
        "positive_instances": len(dataset.instances) - neg_count,
        "negative_controls_and_decoys": neg_count,
        "partition_counts": dict(part_counts),
        "validation_level_counts": dict(level_counts),
        "review_status_counts": dict(review_counts),
        "author_reviewed_count": sum(1 for i in dataset.instances if i.author_reviewed),
        "independently_reviewed_count": sum(
            1 for i in dataset.instances if i.independently_reviewed
        ),
        "behaviorally_verified_count": sum(
            1 for i in dataset.instances if i.behaviorally_verified
        ),
        "verified_evaluation_eligible_count": len(dataset.verified_evaluation_instances()),
        "leakage_issues": dataset.validate_partition_integrity(),
        "scientific_status": (
            "Candidate dataset frozen structurally with zero cross-split leakage. "
            "Requires independent human review (review_status -> reviewed_verified) and "
            "pinned live Docker image digests before publication-grade evaluation."
        ),
    }
    _MANIFEST_OUT.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


if __name__ == "__main__":
    summary = write_dataset_and_manifest()
    print(json.dumps(summary, indent=2))
