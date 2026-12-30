"""Cloud & local (vLLM/Ollama) LLM providers, schema repair, and family evaluation (P8-01..05)."""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx
from pydantic import BaseModel, ValidationError

from backend.core.model_gateway import (
    InferenceBackendType,
    ModelRequest,
    ModelResponse,
    ModelRouteConfig,
)
from backend.core.state.contracts import compute_canonical_hash

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\}|\[.*?\])\s*```", re.DOTALL | re.IGNORECASE)


class StructuredOutputValidator:
    """Validates raw LLM JSON output against strict Pydantic schemas with deterministic repair."""

    @staticmethod
    def parse_and_repair[T: BaseModel](raw_text: str, schema: type[T]) -> tuple[T, bool]:
        """Extract JSON, repair common formatting defects, and validate against `schema`.

        Returns `(validated_model, was_repaired)`.
        """
        repaired = False
        candidate = raw_text.strip()
        fence = _JSON_FENCE_RE.search(candidate)
        if fence:
            candidate = fence.group(1).strip()
            repaired = True
        elif not candidate.startswith("{"):
            start = candidate.find("{")
            end = candidate.rfind("}")
            if start != -1 and end > start:
                candidate = candidate[start : end + 1]
                repaired = True

        # Repair trailing commas before closing braces/brackets
        cleaned = re.sub(r",\s*([}\]])", r"\1", candidate)
        if cleaned != candidate:
            repaired = True

        data = json.loads(cleaned)
        try:
            return schema.model_validate(data), repaired
        except ValidationError:
            # Drop unexpected keys when repairing strict models
            allowed = set(schema.model_fields.keys())
            filtered = {k: v for k, v in data.items() if k in allowed}
            return schema.model_validate(filtered), True


class OpenAICompatibleProvider:
    """HTTP client supporting hosted cloud APIs (GPT-class) and local vLLM/Ollama servers."""

    def __init__(
        self,
        *,
        base_url: str,
        api_key: str = "",
        backend_type: InferenceBackendType = InferenceBackendType.CLOUD,
        transport: httpx.AsyncBaseTransport | None = None,
        timeout_seconds: float = 30.0,
    ) -> None:
        self._base_url = base_url.rstrip("/")
        self._api_key = api_key
        self._backend_type = backend_type
        self._transport = transport
        self._timeout = timeout_seconds

    async def generate(
        self, request: ModelRequest, route: ModelRouteConfig
    ) -> ModelResponse:
        started = time.perf_counter()
        headers: dict[str, str] = {"Content-Type": "application/json"}
        if self._api_key:
            headers["Authorization"] = f"Bearer {self._api_key}"

        messages: list[dict[str, str]] = []
        if request.system_prompt:
            messages.append({"role": "system", "content": request.system_prompt})
        messages.append({"role": "user", "content": request.prompt})

        payload = {
            "model": route.model_id,
            "messages": messages,
            "temperature": route.temperature,
            "max_tokens": route.max_tokens,
        }

        async with httpx.AsyncClient(
            transport=self._transport,
            timeout=self._timeout,
            headers=headers,
        ) as client:
            resp = await client.post(f"{self._base_url}/chat/completions", json=payload)
            resp.raise_for_status()
            body: dict[str, Any] = resp.json()

        choices = body.get("choices", [])
        content = str(choices[0]["message"]["content"]) if choices else ""
        usage = body.get("usage", {})
        prompt_tokens = int(usage.get("prompt_tokens", max(1, len(request.prompt.split()))))
        completion_tokens = int(usage.get("completion_tokens", max(1, len(content.split()))))

        structured: dict[str, Any] = {}
        try:
            parsed = json.loads(content)
            if isinstance(parsed, dict):
                structured = parsed
        except json.JSONDecodeError:
            structured = {"text": content}

        return ModelResponse(
            model_id=route.model_id,
            backend=self._backend_type,
            content=content,
            structured_output=structured,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            latency_ms=round((time.perf_counter() - started) * 1000.0, 2),
            prompt_hash=compute_canonical_hash(
                {"system": request.system_prompt, "prompt": request.prompt}
            )[:16],
        )


def build_local_ollama_provider(
    *,
    base_url: str = "http://127.0.0.1:11434/v1",
    transport: httpx.AsyncBaseTransport | None = None,
) -> OpenAICompatibleProvider:
    """Factory for local Ollama / vLLM OpenAI-compatible inference (P8-02)."""
    return OpenAICompatibleProvider(
        base_url=base_url,
        backend_type=InferenceBackendType.LOCAL,
        transport=transport,
    )


def build_hosted_cloud_provider(
    *,
    base_url: str,
    api_key: str,
    transport: httpx.AsyncBaseTransport | None = None,
) -> OpenAICompatibleProvider:
    """Factory for hosted cloud GPT-class inference (P8-03)."""
    return OpenAICompatibleProvider(
        base_url=base_url,
        api_key=api_key,
        backend_type=InferenceBackendType.CLOUD,
        transport=transport,
    )


@dataclass(frozen=True)
class ModelFamilyEvalScore:
    """Benchmark reliability score comparing Qwen, Llama, Mistral, and hosted GPT-class (P8-01)."""

    family: str
    model_id: str
    backend: InferenceBackendType
    schema_validity_rate: float
    tool_call_accuracy: float
    avg_latency_ms: float
    cost_per_1k_tokens_usd: float

    @property
    def composite_score(self) -> float:
        latency_factor = 1.0 / (1.0 + self.avg_latency_ms / 1000.0)
        return round(
            0.45 * self.schema_validity_rate
            + 0.45 * self.tool_call_accuracy
            + 0.1 * latency_factor,
            4,
        )


def rank_model_families(scores: list[ModelFamilyEvalScore]) -> list[ModelFamilyEvalScore]:
    """Rank candidate foundation models by structured-output and tool-use reliability (P8-01)."""
    return sorted(scores, key=lambda s: s.composite_score, reverse=True)
