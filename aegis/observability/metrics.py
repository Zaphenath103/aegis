"""MetricsCollector — real-time cost, latency, and usage metrics.

Tracks:
- Token usage and cost estimation per model
- Latency per tool call
- Action throughput
- Error rates
- Cost attribution per session and agent
"""

from __future__ import annotations

from typing import Any

from aegis.core.event import Event, EventType


# Model pricing (per million tokens)
MODEL_PRICING: dict[str, dict[str, float]] = {
    "claude-sonnet-4-20250514": {"input": 3.0, "output": 15.0},
    "claude-opus-4-20250514": {"input": 15.0, "output": 75.0},
    "claude-3-5-haiku-20241022": {"input": 0.8, "output": 4.0},
    "gpt-4o": {"input": 2.5, "output": 10.0},
    "gpt-4o-mini": {"input": 0.15, "output": 0.6},
    "gpt-4.1": {"input": 2.0, "output": 8.0},
    "o3-mini": {"input": 1.1, "output": 4.4},
}


class MetricsCollector:
    """Collects and aggregates runtime metrics."""

    def __init__(self) -> None:
        self._total_events: int = 0
        self._total_tokens_in: int = 0
        self._total_tokens_out: int = 0
        self._total_cost_usd: float = 0.0
        self._total_errors: int = 0
        self._total_blocked: int = 0
        self._tool_call_count: int = 0
        self._latencies: list[float] = []
        self._cost_by_model: dict[str, float] = {}
        self._cost_by_session: dict[str, float] = {}

    def on_event(self, event: Event) -> None:
        """Process an event for metrics."""
        self._total_events += 1

        if event.blocked:
            self._total_blocked += 1

        if event.error:
            self._total_errors += 1

        if event.type == EventType.TOOL_CALL:
            self._tool_call_count += 1

        if event.duration_ms > 0:
            self._latencies.append(event.duration_ms)

        if event.type in (EventType.LLM_REQUEST, EventType.LLM_RESPONSE):
            tokens = event.metadata.get("tokens", 0)
            model = event.metadata.get("model", "unknown")

            if event.type == EventType.LLM_REQUEST:
                self._total_tokens_in += tokens
                cost = self._estimate_cost(model, tokens, "input")
            else:
                self._total_tokens_out += tokens
                cost = self._estimate_cost(model, tokens, "output")

            self._total_cost_usd += cost
            self._cost_by_model[model] = self._cost_by_model.get(model, 0.0) + cost
            if event.session_id:
                self._cost_by_session[event.session_id] = (
                    self._cost_by_session.get(event.session_id, 0.0) + cost
                )

    @staticmethod
    def _estimate_cost(model: str, tokens: int, direction: str) -> float:
        pricing = MODEL_PRICING.get(model, {"input": 3.0, "output": 15.0})
        rate = pricing.get(direction, 3.0)
        return (tokens / 1_000_000) * rate

    @property
    def avg_latency_ms(self) -> float:
        if not self._latencies:
            return 0.0
        return sum(self._latencies) / len(self._latencies)

    @property
    def p95_latency_ms(self) -> float:
        if not self._latencies:
            return 0.0
        sorted_lat = sorted(self._latencies)
        idx = int(len(sorted_lat) * 0.95)
        return sorted_lat[min(idx, len(sorted_lat) - 1)]

    @property
    def error_rate(self) -> float:
        if self._total_events == 0:
            return 0.0
        return self._total_errors / self._total_events

    def summary(self) -> dict[str, Any]:
        return {
            "total_events": self._total_events,
            "total_tokens": {"input": self._total_tokens_in, "output": self._total_tokens_out},
            "total_cost_usd": round(self._total_cost_usd, 6),
            "cost_by_model": {k: round(v, 6) for k, v in self._cost_by_model.items()},
            "tool_calls": self._tool_call_count,
            "errors": self._total_errors,
            "error_rate": round(self.error_rate, 4),
            "blocked": self._total_blocked,
            "latency": {
                "avg_ms": round(self.avg_latency_ms, 2),
                "p95_ms": round(self.p95_latency_ms, 2),
                "samples": len(self._latencies),
            },
        }
