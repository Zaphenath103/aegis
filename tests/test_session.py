"""Tests for aegis.core.session — Session creation, event tracking, finalize, audit dict."""

from aegis.core.event import Event, EventType
from aegis.core.session import Session


class TestSession:
    def test_session_has_auto_id(self):
        s = Session(agent_id="a1")
        assert len(s.id) == 16

    def test_session_defaults(self):
        s = Session(agent_id="a1")
        assert s.status == "active"
        assert s.total_events == 0
        assert s.total_tool_calls == 0
        assert s.total_blocked == 0
        assert s.total_threats == 0

    def test_add_tool_call_event(self):
        s = Session(agent_id="a1")
        e = Event(type=EventType.TOOL_CALL, agent_id="a1", name="bash")
        s.add_event(e)
        assert s.total_events == 1
        assert s.total_tool_calls == 1

    def test_add_blocked_event(self):
        s = Session(agent_id="a1")
        e = Event(type=EventType.TOOL_CALL, agent_id="a1", blocked=True, threat_level="high")
        s.add_event(e)
        assert s.total_blocked == 1
        assert s.total_threats == 1

    def test_add_non_tool_event_no_tool_count(self):
        s = Session(agent_id="a1")
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1")
        s.add_event(e)
        assert s.total_events == 1
        assert s.total_tool_calls == 0

    def test_finalize(self):
        s = Session(agent_id="a1")
        assert s.ended_at is None
        s.finalize()
        assert s.status == "completed"
        assert s.ended_at is not None

    def test_duration_seconds(self):
        s = Session(agent_id="a1")
        dur = s.duration_seconds
        assert dur >= 0.0

    def test_to_audit_dict(self):
        s = Session(agent_id="a1", agent_name="bot-1")
        e = Event(type=EventType.TOOL_CALL, agent_id="a1")
        s.add_event(e)
        s.finalize()

        d = s.to_audit_dict()
        assert d["session_id"] == s.id
        assert d["agent_id"] == "a1"
        assert d["agent_name"] == "bot-1"
        assert d["total_events"] == 1
        assert d["total_tool_calls"] == 1
        assert d["ended_at"] is not None
        assert "duration_seconds" in d

    def test_to_audit_dict_before_finalize(self):
        s = Session(agent_id="a1")
        d = s.to_audit_dict()
        assert d["ended_at"] is None
