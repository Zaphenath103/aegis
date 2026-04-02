"""Tracer — deep observability for every agent action.

Records structured traces with spans, latency, and parent-child
relationships. Compatible with OpenTelemetry concepts.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from aegis.core.event import Event, EventType


class Span(BaseModel):
    """A span within a trace, representing a unit of work."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12])
    name: str
    agent_id: str
    session_id: str = ""
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    ended_at: datetime | None = None
    events: list[Event] = Field(default_factory=list)
    parent_span_id: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)

    @property
    def duration_ms(self) -> float:
        if self.ended_at is None:
            return 0.0
        return (self.ended_at - self.started_at).total_seconds() * 1000


class Tracer:
    """Observability tracer — subscribes to all events and builds traces."""

    def __init__(self) -> None:
        self._events: list[Event] = []
        self._spans: list[Span] = []
        self._timeline: list[dict[str, Any]] = []

    def on_event(self, event: Event) -> None:
        """Handle an incoming event."""
        self._events.append(event)
        self._timeline.append({
            "timestamp": event.timestamp.isoformat(),
            "type": event.type.value,
            "agent_id": event.agent_id,
            "name": event.name,
            "blocked": event.blocked,
            "threat_level": event.threat_level,
            "duration_ms": event.duration_ms,
        })

    @property
    def events(self) -> list[Event]:
        return self._events

    @property
    def timeline(self) -> list[dict[str, Any]]:
        return self._timeline

    def events_by_type(self, event_type: EventType) -> list[Event]:
        return [e for e in self._events if e.type == event_type]

    def events_by_agent(self, agent_id: str) -> list[Event]:
        return [e for e in self._events if e.agent_id == agent_id]

    def blocked_events(self) -> list[Event]:
        return [e for e in self._events if e.blocked]

    def summary(self) -> dict[str, Any]:
        by_type: dict[str, int] = {}
        for e in self._events:
            by_type[e.type.value] = by_type.get(e.type.value, 0) + 1
        return {
            "total_events": len(self._events),
            "by_type": by_type,
            "blocked": len(self.blocked_events()),
        }
