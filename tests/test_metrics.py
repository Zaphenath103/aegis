"""Tests for aegis.observability.metrics — MetricsCollector cost tracking, latency, error rates."""

from aegis.core.event import Event, EventType
from aegis.observability.metrics import MetricsCollector, MODEL_PRICING


class TestMetricsCollector:
    def test_initial_state(self):
        mc = MetricsCollector()
        s = mc.summary()
        assert s["total_events"] == 0
        assert s["total_cost_usd"] == 0.0

    def test_counts_tool_calls(self):
        mc = MetricsCollector()
        mc.on_event(Event(type=EventType.TOOL_CALL, agent_id="a1", name="bash"))
        mc.on_event(Event(type=EventType.TOOL_RESULT, agent_id="a1"))
        s = mc.summary()
        assert s["tool_calls"] == 1
        assert s["total_events"] == 2

    def test_counts_errors(self):
        mc = MetricsCollector()
        mc.on_event(Event(type=EventType.TOOL_ERROR, agent_id="a1", error="fail"))
        s = mc.summary()
        assert s["errors"] == 1

    def test_error_rate(self):
        mc = MetricsCollector()
        mc.on_event(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        mc.on_event(Event(type=EventType.TOOL_ERROR, agent_id="a1", error="fail"))
        assert mc.error_rate == 0.5

    def test_error_rate_zero_events(self):
        mc = MetricsCollector()
        assert mc.error_rate == 0.0

    def test_blocked_count(self):
        mc = MetricsCollector()
        mc.on_event(Event(type=EventType.TOOL_CALL, agent_id="a1", blocked=True))
        s = mc.summary()
        assert s["blocked"] == 1

    def test_llm_cost_tracking(self):
        mc = MetricsCollector()
        mc.on_event(Event(
            type=EventType.LLM_REQUEST,
            agent_id="a1",
            metadata={"model": "gpt-4o", "tokens": 1000},
        ))
        mc.on_event(Event(
            type=EventType.LLM_RESPONSE,
            agent_id="a1",
            metadata={"model": "gpt-4o", "tokens": 500},
        ))
        s = mc.summary()
        assert s["total_tokens"]["input"] == 1000
        assert s["total_tokens"]["output"] == 500
        assert s["total_cost_usd"] > 0

    def test_cost_by_model(self):
        mc = MetricsCollector()
        mc.on_event(Event(
            type=EventType.LLM_REQUEST,
            agent_id="a1",
            metadata={"model": "gpt-4o", "tokens": 1_000_000},
        ))
        s = mc.summary()
        expected_cost = MODEL_PRICING["gpt-4o"]["input"]  # 2.5 per million
        assert abs(s["cost_by_model"]["gpt-4o"] - expected_cost) < 0.01

    def test_latency_tracking(self):
        mc = MetricsCollector()
        mc.on_event(Event(type=EventType.TOOL_CALL, agent_id="a1", duration_ms=100.0))
        mc.on_event(Event(type=EventType.TOOL_CALL, agent_id="a1", duration_ms=200.0))
        assert mc.avg_latency_ms == 150.0
        assert mc.p95_latency_ms == 200.0

    def test_latency_no_samples(self):
        mc = MetricsCollector()
        assert mc.avg_latency_ms == 0.0
        assert mc.p95_latency_ms == 0.0

    def test_cost_by_session(self):
        mc = MetricsCollector()
        mc.on_event(Event(
            type=EventType.LLM_REQUEST,
            agent_id="a1",
            session_id="s1",
            metadata={"model": "gpt-4o", "tokens": 1000},
        ))
        s = mc.summary()
        assert s["total_cost_usd"] > 0

    def test_summary_structure(self):
        mc = MetricsCollector()
        s = mc.summary()
        assert "total_events" in s
        assert "total_tokens" in s
        assert "total_cost_usd" in s
        assert "tool_calls" in s
        assert "errors" in s
        assert "error_rate" in s
        assert "blocked" in s
        assert "latency" in s
