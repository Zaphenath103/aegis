"""Aegis - Unified runtime security, observability, and compliance for AI agents."""

__version__ = "0.1.0"

from aegis.core.agent import Agent, AgentIdentity
from aegis.core.event import Event, EventType, EventStream
from aegis.core.session import Session
from aegis.security.engine import SecurityEngine, ThreatLevel
from aegis.observability.tracer import Tracer, Span
from aegis.observability.metrics import MetricsCollector
from aegis.policy.engine import PolicyEngine, PolicyDecision
from aegis.policy.rules import Rule, RuleSet
from aegis.compliance.reporter import ComplianceReporter
from aegis.core.aegis import Aegis

__all__ = [
    "Aegis",
    "Agent",
    "AgentIdentity",
    "Event",
    "EventType",
    "EventStream",
    "Session",
    "SecurityEngine",
    "ThreatLevel",
    "Tracer",
    "Span",
    "MetricsCollector",
    "PolicyEngine",
    "PolicyDecision",
    "Rule",
    "RuleSet",
    "ComplianceReporter",
]
