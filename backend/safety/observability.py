"""Prometheus metrics registry and OpenTelemetry OTLP/HTTP span exporter (P11-19)."""

from __future__ import annotations

import secrets
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

import httpx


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


@dataclass
class TraceSpan:
    """OpenTelemetry-compatible trace span record."""

    name: str
    trace_id: str = field(default_factory=lambda: secrets.token_hex(16))
    span_id: str = field(default_factory=lambda: secrets.token_hex(8))
    parent_span_id: str = ""
    start_time_unix_nano: int = field(default_factory=time.time_ns)
    end_time_unix_nano: int = 0
    attributes: dict[str, str | int | float | bool] = field(default_factory=dict)
    status_ok: bool = True

    def finish(self, *, ok: bool = True) -> None:
        self.end_time_unix_nano = time.time_ns()
        self.status_ok = ok

    def to_otlp_dict(self) -> dict[str, Any]:
        return {
            "traceId": self.trace_id,
            "spanId": self.span_id,
            "parentSpanId": self.parent_span_id,
            "name": self.name,
            "startTimeUnixNano": str(self.start_time_unix_nano),
            "endTimeUnixNano": str(self.end_time_unix_nano or time.time_ns()),
            "attributes": [
                {"key": k, "value": {"stringValue": str(v)}}
                for k, v in sorted(self.attributes.items())
            ],
            "status": {"code": 1 if self.status_ok else 2},
        }


class OTLPSpanExporter:
    """Collects and exports OpenTelemetry spans over OTLP/HTTP JSON (/v1/traces)."""

    def __init__(
        self,
        *,
        endpoint_url: str = "http://127.0.0.1:4318/v1/traces",
        service_name: str = "apate-backend",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.endpoint_url = endpoint_url
        self.service_name = service_name
        self._transport = transport
        self.spans: list[TraceSpan] = []

    def start_span(
        self,
        name: str,
        *,
        trace_id: str | None = None,
        parent_span_id: str = "",
        attributes: dict[str, str | int | float | bool] | None = None,
    ) -> TraceSpan:
        span = TraceSpan(
            name=name,
            trace_id=trace_id or secrets.token_hex(16),
            parent_span_id=parent_span_id,
            attributes=dict(attributes or {}),
        )
        self.spans.append(span)
        return span

    def build_otlp_payload(self) -> dict[str, Any]:
        return {
            "resourceSpans": [
                {
                    "resource": {
                        "attributes": [
                            {"key": "service.name", "value": {"stringValue": self.service_name}}
                        ]
                    },
                    "scopeSpans": [
                        {
                            "scope": {"name": "apate.tracer", "version": "1.0.0"},
                            "spans": [s.to_otlp_dict() for s in self.spans],
                        }
                    ],
                }
            ]
        }

    async def flush(self) -> int:
        if not self.spans:
            return 0
        payload = self.build_otlp_payload()
        count = len(self.spans)
        async with httpx.AsyncClient(
            transport=self._transport, trust_env=False, timeout=10.0
        ) as client:
            resp = await client.post(self.endpoint_url, json=payload)
            resp.raise_for_status()
        self.spans.clear()
        return count


_global_metrics = MetricsRegistry()


def get_metrics_registry() -> MetricsRegistry:
    return _global_metrics
