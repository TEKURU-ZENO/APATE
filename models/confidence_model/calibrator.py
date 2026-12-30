"""Calibrated Finding-Confidence Model trained on laboratory evidence signals (P8-09, P8-10).

Strictly models evidence support confidence — NEVER conflated with probability
of exploitation (SRS §1 Invariant 5).
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class ConfidenceSample:
    """Feature vector extracted from a finding's evidence bundle and ground-truth label."""

    tool_observation_count: int
    has_exact_version_evidence: bool
    has_config_evidence: bool
    validation_reproducible: bool
    contradictory_count: int
    is_supported_ground_truth: int  # 1 = true supported finding, 0 = false positive

    def to_features(self) -> list[float]:
        return [
            min(1.0, self.tool_observation_count / 4.0),
            1.0 if self.has_exact_version_evidence else 0.0,
            1.0 if self.has_config_evidence else 0.0,
            1.0 if self.validation_reproducible else 0.0,
            min(1.0, self.contradictory_count / 2.0),
        ]


def _sigmoid(z: float) -> float:
    clamped = max(-30.0, min(30.0, z))
    return 1.0 / (1.0 + math.exp(-clamped))


class FindingConfidenceModel:
    """L2-regularized logistic evidence-confidence model trained via gradient descent."""

    def __init__(self) -> None:
        self.weights: list[float] = [0.6, 0.7, 0.5, 1.4, -1.6]
        self.bias: float = -0.5

    def fit(
        self,
        samples: list[ConfidenceSample],
        *,
        epochs: int = 250,
        lr: float = 0.25,
        l2_reg: float = 0.01,
    ) -> None:
        if not samples:
            raise ValueError("Cannot train FindingConfidenceModel on empty dataset.")
        n = len(samples)
        n_feats = len(self.weights)

        for _ in range(epochs):
            grad_w = [0.0] * n_feats
            grad_b = 0.0
            for sample in samples:
                x = sample.to_features()
                pred = self.predict_proba(x)
                err = pred - float(sample.is_supported_ground_truth)
                for j in range(n_feats):
                    grad_w[j] += err * x[j]
                grad_b += err
            for j in range(n_feats):
                self.weights[j] -= lr * ((grad_w[j] / n) + l2_reg * self.weights[j])
            self.bias -= lr * (grad_b / n)

    def predict_proba(self, features: list[float]) -> float:
        z = self.bias + sum(w * x for w, x in zip(self.weights, features, strict=True))
        return round(_sigmoid(z), 4)

    def predict_sample(self, sample: ConfidenceSample) -> float:
        return self.predict_proba(sample.to_features())

    def save_checkpoint(self, path: Path) -> str:
        """Persist calibrated logistic model weights with SHA-256 digest."""
        payload = {
            "model_type": "finding_confidence_logistic",
            "weights": self.weights,
            "bias": self.bias,
        }
        raw = json.dumps(payload, sort_keys=True, indent=2)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(raw, encoding="utf-8")
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()

    @classmethod
    def load_checkpoint(cls, path: Path) -> FindingConfidenceModel:
        data = json.loads(path.read_text(encoding="utf-8"))
        inst = cls()
        inst.weights = [float(w) for w in data["weights"]]
        inst.bias = float(data["bias"])
        return inst


def compute_brier_score(preds: list[float], labels: list[int]) -> float:
    """Compute Brier calibration score (lower is better; 0.0 is perfect)."""
    if not preds:
        return 0.0
    mse = sum((p - float(y)) ** 2 for p, y in zip(preds, labels, strict=True)) / len(preds)
    return round(mse, 4)


def compute_ece(preds: list[float], labels: list[int], n_bins: int = 5) -> float:
    """Compute Expected Calibration Error (ECE)."""
    if not preds:
        return 0.0
    total = len(preds)
    ece = 0.0
    for b in range(n_bins):
        lo = b / n_bins
        hi = (b + 1) / n_bins
        bucket = [
            (p, y)
            for p, y in zip(preds, labels, strict=True)
            if (lo <= p < hi) or (b == n_bins - 1 and p == 1.0)
        ]
        if not bucket:
            continue
        avg_conf = sum(p for p, _ in bucket) / len(bucket)
        avg_acc = sum(y for _, y in bucket) / len(bucket)
        ece += (len(bucket) / total) * abs(avg_acc - avg_conf)
    return round(ece, 4)
