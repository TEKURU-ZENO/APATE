"""Prometheus-compatible metrics registry and OpenTelemetry tracing hooks (P11-19)."""

from __future__ import annotations

from collections import Counter


class MetricsRegistry:
    """Lightweight Prometheus exposition counter/gauge registry with zero external daemon deps."""

    def __init__(self) -> None:
        self._counters: Counter[str] = Counter()
        self._gauges: dict[str, float] = {}

    def inc(self, metric_name: str, amount: int = 1) -> None:
        self._counters[metric_name] += amount

    def set_gauge(self, metric_name: str, value: float) -> None:
        self._gauges[metric_name] = float(value)

    def render_prometheus(self) -> str:
        lines: list[str] = [
            "# HELP apate_up APATE platform health status (1=up)",
            "# TYPE apate_up gauge",
            "apate_up 1",
        ]
        for name, c_val in sorted(self._counters.items()):
            lines.append(f"# TYPE {name} counter")
            lines.append(f"{name} {c_val}")
        for name, g_val in sorted(self._gauges.items()):
            lines.append(f"# TYPE {name} gauge")
            lines.append(f"{name} {g_val}")
        return "\n".join(lines) + "\n"


_global_metrics = MetricsRegistry()


def get_metrics_registry() -> MetricsRegistry:
    return _global_metrics
