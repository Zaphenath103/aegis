"""Event system — the backbone of Aegis.

Every agent action flows through the event bus. Security, observability,
policy, and compliance all subscribe to the same event stream.

This is the single source of truth for everything an agent does.
"""

from __future__ import annotations

import time
import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

from pydantic import BaseModel, Field


class EventType(str, Enum):
    """All event types in the Aegis system."""

    # Tool events
    TOOL_CALL = "tool.call"
    TOOL_RESULT = "tool.result"
    TOOL_ERROR = "tool.error"

    # LLM events
    LLM_REQUEST = "llm.request"
    LLM_RESPONSE = "llm.response"
    LLM_STREAM_CHUNK = "llm.stream.chunk"

    # Execution events
    SHELL_EXEC = "exec.shell"
    FILE_READ = "exec.file.read"
    FILE_WRITE = "exec.file.write"
    FILE_DELETE = "exec.file.delete"
    HTTP_REQUEST = "exec.http.request"
    HTTP_RESPONSE = "exec.http.response"

    # Agent lifecycle
    AGENT_START = "agent.start"
    AGENT_STOP = "agent.stop"
    AGENT_ERROR = "agent.error"
    AGENT_DECISION = "agent.decision"

    # Security events
    THREAT_DETECTED = "security.threat"
    THREAT_BLOCKED = "security.blocked"
    ANOMALY_DETECTED = "security.anomaly"

    # Policy events
    POLICY_EVALUATED = "policy.evaluated"
    POLICY_DENIED = "policy.denied"
    POLICY_ESCALATED = "policy.escalated"

    # Inter-agent communication
    AGENT_MESSAGE_SENT = "agent.message.sent"
    AGENT_MESSAGE_RECEIVED = "agent.message.received"


class Event(BaseModel):
    """A single event in the Aegis event stream.

    Every action an agent takes produces an Event. Events are immutable,
    timestamped, and carry the full context needed for security analysis,
    observability, policy evaluation, and compliance reporting.
    """

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    type: EventType
    agent_id: str
    session_id: str = ""
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    timestamp_mono: float = Field(default_factory=time.monotonic)

    # Event payload
    name: str = ""
    content: str = ""
    arguments: dict[str, Any] = Field(default_factory=dict)
    result: Any = None
    error: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    # Execution context
    duration_ms: float = 0.0
    parent_event_id: str | None = None
    span_id: str | None = None

    # Security annotations (set by SecurityEngine)
    threat_level: str | None = None
    blocked: bool = False
    block_reason: str | None = None

    # Policy annotations (set by PolicyEngine)
    policy_decision: str | None = None
    policy_rule: str | None = None

    class Config:
        frozen = True


# Type alias for event handlers
EventHandler = Callable[[Event], None]


class EventStream:
    """Pub/sub event bus for the Aegis system.

    All components subscribe to events they care about.
    Security subscribes to tool/exec events.
    Observability subscribes to everything.
    Policy subscribes to tool/exec events for enforcement.
    Compliance subscribes to security/policy events for audit.
    """

    def __init__(self) -> None:
        self._handlers: dict[EventType | str, list[EventHandler]] = {}
        self._global_handlers: list[EventHandler] = []
        self._events: list[Event] = []
        self._max_buffer: int = 50_000

    def subscribe(self, event_type: EventType | str, handler: EventHandler) -> None:
        """Subscribe to a specific event type."""
        key = event_type.value if isinstance(event_type, EventType) else event_type
        self._handlers.setdefault(key, []).append(handler)

    def subscribe_all(self, handler: EventHandler) -> None:
        """Subscribe to ALL events."""
        self._global_handlers.append(handler)

    def subscribe_pattern(self, prefix: str, handler: EventHandler) -> None:
        """Subscribe to events matching a prefix (e.g., 'security.*')."""
        self._handlers.setdefault(f"pattern:{prefix}", []).append(handler)

    def emit(self, event: Event) -> Event:
        """Emit an event to all subscribers.

        Returns the event (possibly annotated by handlers).
        """
        # Store in buffer
        if len(self._events) < self._max_buffer:
            self._events.append(event)

        # Notify global handlers
        for handler in self._global_handlers:
            handler(event)

        # Notify type-specific handlers
        key = event.type.value
        for handler in self._handlers.get(key, []):
            handler(event)

        # Notify pattern handlers
        for pattern_key, handlers in self._handlers.items():
            if pattern_key.startswith("pattern:"):
                prefix = pattern_key[8:]
                if key.startswith(prefix):
                    for handler in handlers:
                        handler(event)

        return event

    @property
    def events(self) -> list[Event]:
        return self._events.copy()

    @property
    def count(self) -> int:
        return len(self._events)

    def query(
        self,
        event_type: EventType | None = None,
        agent_id: str | None = None,
        blocked: bool | None = None,
        limit: int = 100,
    ) -> list[Event]:
        """Query events with filters."""
        results = self._events
        if event_type:
            results = [e for e in results if e.type == event_type]
        if agent_id:
            results = [e for e in results if e.agent_id == agent_id]
        if blocked is not None:
            results = [e for e in results if e.blocked == blocked]
        return results[-limit:]

    def clear(self) -> None:
        self._events.clear()
