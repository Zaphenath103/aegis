"""Tests for aegis.core.event — EventStream pub/sub, event creation, query, pattern matching."""

import pytest

from aegis.core.event import Event, EventType, EventStream


# ---------------------------------------------------------------------------
# Event creation
# ---------------------------------------------------------------------------

class TestEventCreation:
    def test_event_has_auto_id(self):
        e = Event(type=EventType.TOOL_CALL, agent_id="a1")
        assert len(e.id) == 16

    def test_event_type_value(self):
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1")
        assert e.type == EventType.SHELL_EXEC
        assert e.type.value == "exec.shell"

    def test_event_default_fields(self):
        e = Event(type=EventType.TOOL_CALL, agent_id="a1")
        assert e.blocked is False
        assert e.error is None
        assert e.content == ""
        assert e.arguments == {}

    def test_event_with_payload(self):
        e = Event(
            type=EventType.TOOL_CALL,
            agent_id="a1",
            name="bash",
            content="echo hello",
            arguments={"cmd": "echo hello"},
        )
        assert e.name == "bash"
        assert e.content == "echo hello"
        assert e.arguments["cmd"] == "echo hello"

    def test_event_is_frozen(self):
        e = Event(type=EventType.TOOL_CALL, agent_id="a1")
        with pytest.raises(Exception):
            e.blocked = True  # type: ignore[misc]


# ---------------------------------------------------------------------------
# EventStream pub/sub
# ---------------------------------------------------------------------------

class TestEventStream:
    def test_emit_stores_event(self):
        stream = EventStream()
        e = Event(type=EventType.TOOL_CALL, agent_id="a1")
        stream.emit(e)
        assert stream.count == 1
        assert stream.events[0].id == e.id

    def test_subscribe_specific_type(self):
        stream = EventStream()
        captured: list[Event] = []
        stream.subscribe(EventType.TOOL_CALL, captured.append)

        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        stream.emit(Event(type=EventType.TOOL_RESULT, agent_id="a1"))

        assert len(captured) == 1
        assert captured[0].type == EventType.TOOL_CALL

    def test_subscribe_all(self):
        stream = EventStream()
        captured: list[Event] = []
        stream.subscribe_all(captured.append)

        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        stream.emit(Event(type=EventType.SHELL_EXEC, agent_id="a1"))
        stream.emit(Event(type=EventType.FILE_READ, agent_id="a1"))

        assert len(captured) == 3

    def test_subscribe_pattern(self):
        stream = EventStream()
        captured: list[Event] = []
        stream.subscribe_pattern("tool.", captured.append)

        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        stream.emit(Event(type=EventType.TOOL_RESULT, agent_id="a1"))
        stream.emit(Event(type=EventType.SHELL_EXEC, agent_id="a1"))

        assert len(captured) == 2

    def test_subscribe_pattern_exec(self):
        stream = EventStream()
        captured: list[Event] = []
        stream.subscribe_pattern("exec.", captured.append)

        stream.emit(Event(type=EventType.SHELL_EXEC, agent_id="a1"))
        stream.emit(Event(type=EventType.FILE_READ, agent_id="a1"))
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))

        assert len(captured) == 2

    def test_query_by_type(self):
        stream = EventStream()
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        stream.emit(Event(type=EventType.TOOL_RESULT, agent_id="a1"))
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a2"))

        results = stream.query(event_type=EventType.TOOL_CALL)
        assert len(results) == 2

    def test_query_by_agent(self):
        stream = EventStream()
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a2"))
        stream.emit(Event(type=EventType.TOOL_RESULT, agent_id="a1"))

        results = stream.query(agent_id="a1")
        assert len(results) == 2

    def test_query_by_blocked(self):
        stream = EventStream()
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1", blocked=True))
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1", blocked=False))

        results = stream.query(blocked=True)
        assert len(results) == 1
        assert results[0].blocked is True

    def test_query_limit(self):
        stream = EventStream()
        for i in range(20):
            stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))

        results = stream.query(limit=5)
        assert len(results) == 5

    def test_clear(self):
        stream = EventStream()
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        assert stream.count == 1
        stream.clear()
        assert stream.count == 0

    def test_events_property_returns_copy(self):
        stream = EventStream()
        stream.emit(Event(type=EventType.TOOL_CALL, agent_id="a1"))
        events = stream.events
        events.clear()
        assert stream.count == 1  # original unaffected
