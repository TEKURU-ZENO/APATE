"""Phase 19: Cross-environment generalization (Leave-One-Environment-Out transfer evaluator)."""

from __future__ import annotations

from dataclasses import dataclass

from models.vulnerability_classifier.classifier import (
    TFIDFBaselineVulnerabilityClassifier,
    VulnerabilityTrainingSample,
    evaluate_classifier_macro_f1,
)


@dataclass(frozen=True)
class CrossEnvironmentFoldResult:
    """Zero-shot transfer metrics when holding out one entire environment/dataset."""

    held_out_environment: str
    train_size: int
    test_size: int
    transfer_macro_f1: float


def evaluate_leave_one_environment_out(
    samples_by_environment: dict[str, list[VulnerabilityTrainingSample]],
) -> list[CrossEnvironmentFoldResult]:
    """Train on N-1 environments and test zero-shot generalization on unseen environment."""
    envs = sorted(samples_by_environment.keys())
    results: list[CrossEnvironmentFoldResult] = []
    for held_out in envs:
        train_samples = [
            s for env, items in samples_by_environment.items() if env != held_out for s in items
        ]
        test_samples = samples_by_environment[held_out]
        if not train_samples or not test_samples:
            continue
        clf = TFIDFBaselineVulnerabilityClassifier()
        clf.fit(train_samples)
        f1 = evaluate_classifier_macro_f1(clf, test_samples)
        results.append(
            CrossEnvironmentFoldResult(
                held_out_environment=held_out,
                train_size=len(train_samples),
                test_size=len(test_samples),
                transfer_macro_f1=f1,
            )
        )
    return results
