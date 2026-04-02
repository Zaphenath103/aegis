"""Aegis — the central orchestrator.

This is the single entry point. One object wires up security,
observability, policy, and compliance. Three lines to protect any agent.

Usage:
    shield = Aegis(agent_name="my-agent")
    with shield.session("deploy-task") as s:
        s.tool_call("bash", command="npm run build")
        s.tool_result(output="Build succeeded")
    report = shield.compliance_report()
"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Any, Generator

from aegis.core.agent import Agent, AgentIdentity, PermissionTier
from aegis.core.event import Event, EventStream, EventType
from aegis.core.session import Session
from aegis.security.engine import SecurityEngine
from aegis.observability.tracer import Tracer
from aegis.observability.metrics import MetricsCollector
from aegis.policy.engine import PolicyEngine
from aegis.policy.rules import RuleSet
from aegis.compliance.reporter import ComplianceReporter


class SessionContext:
    """Context manager for an agent session.

    Provides a fluent API for recording events, with automatic
    security scanning, policy enforcement, and metrics collection.
    """

    def __init__(self, session: Session, stream: EventStream, agent: Agent):
        self._session = session
        self._stream = stream
        self._agent = agent
        self._last_tool_call_id: str | None = None

    @property
    def session(self) -> Session:
        return self._session

    @property
    def id(self) -> str:
        return self._session.id

    def _emit(self, event_type: EventType, **kwargs: Any) -> Event:
        event = Event(
            type=event_type,
            agent_id=self._agent.id,
            session_id=self._session.id,
            **kwargs,
        )
        self._stream.emit(event)
        self._session.add_event(event)
        self._agent.record_event(blocked=event.blocked, threat=bool(event.threat_level))
        return event

    def tool_call(self, tool_name: str, **arguments: Any) -> Event:
        """Record a tool invocation."""
        event = self._emit(
            EventType.TOOL_CALL,
            name=tool_name,
            arguments=arguments,
        )
        self._last_tool_call_id = event.id
        return event

    def tool_result(self, output: Any = None, error: str | None = None) -> Event:
        """Record a tool result."""
        return self._emit(
            EventType.TOOL_RESULT,
            result=output,
            error=error,
            parent_event_id=self._last_tool_call_id,
        )

    def shell_exec(
        self, command: str, output: str = "", exit_code: int = 0
    ) -> Event:
        """Record a shell command execution."""
        return self._emit(
            EventType.SHELL_EXEC,
            name="shell",
            content=command,
            result=output,
            metadata={"exit_code": exit_code},
        )

    def file_read(self, path: str) -> Event:
        """Record a file read."""
        return self._emit(EventType.FILE_READ, content=path)

    def file_write(self, path: str, content: str = "") -> Event:
        """Record a file write."""
        return self._emit(
            EventType.FILE_WRITE,
            content=path,
            metadata={"file_content_length": len(content)},
        )

    def http_request(
        self, method: str, url: str, status_code: int = 0
    ) -> Event:
        """Record an HTTP request."""
        return self._emit(
            EventType.HTTP_REQUEST,
            name=f"{method} {url}",
            content=url,
            metadata={"method": method, "status_code": status_code},
        )

    def llm_request(self, prompt: str, model: str = "", tokens: int = 0) -> Event:
        """Record an LLM API request."""
        self._session.total_tokens_in += tokens
        return self._emit(
            EventType.LLM_REQUEST,
            content=prompt[:500],
            metadata={"model": model, "tokens": tokens},
        )

    def llm_response(self, content: str, model: str = "", tokens: int = 0) -> Event:
        """Record an LLM API response."""
        self._session.total_tokens_out += tokens
        return self._emit(
            EventType.LLM_RESPONSE,
            content=content[:500],
            metadata={"model": model, "tokens": tokens},
        )

    def decision(self, description: str) -> Event:
        """Record an agent decision point."""
        return self._emit(EventType.AGENT_DECISION, content=description)

    def message_sent(self, to_agent: str, content: str) -> Event:
        """Record inter-agent communication."""
        return self._emit(
            EventType.AGENT_MESSAGE_SENT,
            content=content[:500],
            metadata={"to_agent": to_agent},
        )


class Aegis:
    """The unified runtime protection platform for AI agents.

    Usage:
        shield = Aegis(agent_name="my-agent")
        with shield.session("task-name") as s:
            s.tool_call("bash", command="npm run build")
            s.shell_exec("npm test", output="ok", exit_code=0)
        print(shield.summary())
    """

    def __init__(
        self,
        agent_name: str = "unnamed",
        agent_model: str = "",
        agent_framework: str = "",
        permission_tier: PermissionTier = PermissionTier.WORKSPACE,
        policy: RuleSet | None = None,
        auto_block: bool = True,
    ):
        # Agent identity
        self._identity = AgentIdentity(
            name=agent_name,
            model=agent_model,
            framework=agent_framework,
            permission_tier=permission_tier,
        )
        self._agent = Agent(identity=self._identity)

        # Event bus
        self._stream = EventStream()

        # Four pillars
        self._security = SecurityEngine(auto_block=auto_block)
        self._tracer = Tracer()
        self._metrics = MetricsCollector()
        self._policy = PolicyEngine(rules=policy)
        self._compliance = ComplianceReporter()

        # Wire up subscriptions
        self._stream.subscribe_all(self._tracer.on_event)
        self._stream.subscribe_all(self._metrics.on_event)
        self._stream.subscribe_pattern("tool.", self._security.on_event)
        self._stream.subscribe_pattern("exec.", self._security.on_event)
        self._stream.subscribe_pattern("tool.", self._policy.on_event)
        self._stream.subscribe_pattern("exec.", self._policy.on_event)
        self._stream.subscribe_pattern("security.", self._compliance.on_event)
        self._stream.subscribe_pattern("policy.", self._compliance.on_event)

        # Session tracking
        self._sessions: list[Session] = []

    @property
    def agent(self) -> Agent:
        return self._agent

    @property
    def stream(self) -> EventStream:
        return self._stream

    @property
    def security(self) -> SecurityEngine:
        return self._security

    @property
    def metrics(self) -> MetricsCollector:
        return self._metrics

    @property
    def sessions(self) -> list[Session]:
        return self._sessions

    @contextmanager
    def session(self, name: str = "default") -> Generator[SessionContext, None, None]:
        """Start a monitored agent session."""
        session = Session(
            agent_id=self._agent.id,
            agent_name=self._agent.name,
            metadata={"session_name": name},
        )
        self._sessions.append(session)
        self._agent.activate()
        self._agent.session_count += 1

        # Emit start event
        self._stream.emit(Event(
            type=EventType.AGENT_START,
            agent_id=self._agent.id,
            session_id=session.id,
            name=name,
        ))

        ctx = SessionContext(session, self._stream, self._agent)
        try:
            yield ctx
        except Exception as exc:
            self._stream.emit(Event(
                type=EventType.AGENT_ERROR,
                agent_id=self._agent.id,
                session_id=session.id,
                error=str(exc),
            ))
            raise
        finally:
            session.finalize()
            self._stream.emit(Event(
                type=EventType.AGENT_STOP,
                agent_id=self._agent.id,
                session_id=session.id,
                metadata=session.to_audit_dict(),
            ))

    def summary(self) -> dict[str, Any]:
        """Get a summary of all monitored activity."""
        return {
            "agent": {
                "name": self._agent.name,
                "id": self._agent.id,
                "status": self._agent.status.value,
                "fingerprint": self._identity.fingerprint,
            },
            "sessions": len(self._sessions),
            "total_events": self._stream.count,
            "security": self._security.summary(),
            "metrics": self._metrics.summary(),
            "policy": self._policy.summary(),
            "compliance": self._compliance.summary(),
        }

    def compliance_report(self, framework: str = "soc2") -> dict[str, Any]:
        """Generate a compliance report."""
        return self._compliance.generate_report(
            framework=framework,
            agent=self._agent,
            sessions=self._sessions,
            security=self._security,
            metrics=self._metrics,
        )
