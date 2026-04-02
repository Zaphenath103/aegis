"""Session management — tracks agent execution windows.

A session represents a single execution window for an agent.
All events within a session are linked, enabling:
- Full replay of agent behavior
- Cost attribution per session
- Compliance audit per execution
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from aegis.core.event import Event


class Session(BaseModel):
    """A single agent execution session."""

    id: str = Field(default_factory=lambda: uuid.uuid4().hex[:16])
    agent_id: str
    agent_name: str = ""
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    ended_at: datetime | None = None
    status: str = "active"

    # Metrics
    total_events: int = 0
    total_tool_calls: int = 0
    total_blocked: int = 0
    total_threats: int = 0
    total_tokens_in: int = 0
    total_tokens_out: int = 0
    estimated_cost_usd: float = 0.0

    # Audit
    events: list[Event] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)

    def add_event(self, event: Event) -> None:
        self.events.append(event)
        self.total_events += 1
        if event.type.value.startswith("tool."):
            self.total_tool_calls += 1
        if event.blocked:
            self.total_blocked += 1
        if event.threat_level:
            self.total_threats += 1

    def finalize(self) -> None:
        self.ended_at = datetime.now(timezone.utc)
        self.status = "completed"

    @property
    def duration_seconds(self) -> float:
        end = self.ended_at or datetime.now(timezone.utc)
        return (end - self.started_at).total_seconds()

    def to_audit_dict(self) -> dict[str, Any]:
        """Export session as an audit-ready dictionary."""
        return {
            "session_id": self.id,
            "agent_id": self.agent_id,
            "agent_name": self.agent_name,
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "duration_seconds": round(self.duration_seconds, 2),
            "total_events": self.total_events,
            "total_tool_calls": self.total_tool_calls,
            "total_blocked": self.total_blocked,
            "total_threats": self.total_threats,
            "estimated_cost_usd": round(self.estimated_cost_usd, 4),
            "event_count": len(self.events),
        }
