"""PolicyEngine — real-time rule evaluation and enforcement.

Evaluates events against policy rules and takes action:
- ALLOW: event passes through
- BLOCK: event is blocked (action not executed)
- ALERT: event passes but generates an alert
- ESCALATE: event requires human approval
"""

from __future__ import annotations

from enum import Enum
from typing import Any

from pydantic import BaseModel, Field

from aegis.core.event import Event
from aegis.policy.rules import Rule, RuleSet


class PolicyDecision(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"
    ALERT = "alert"
    ESCALATE = "escalate"


class PolicyResult(BaseModel):
    """Result of a policy evaluation."""

    decision: PolicyDecision
    rule_name: str = ""
    rule_description: str = ""
    severity: str = "info"
    event_id: str = ""
    agent_id: str = ""


class PolicyEngine:
    """Real-time policy enforcement engine.

    Evaluates events against rules and produces decisions.
    """

    def __init__(self, rules: RuleSet | None = None):
        self._rules = rules or RuleSet()
        self._evaluations: list[PolicyResult] = []
        self._total_evaluated: int = 0
        self._total_blocked: int = 0
        self._total_alerted: int = 0
        self._total_escalated: int = 0

    @property
    def rules(self) -> RuleSet:
        return self._rules

    def load_rules(self, rules: RuleSet) -> None:
        self._rules = rules

    def load_rules_yaml(self, yaml_content: str) -> None:
        self._rules = RuleSet.from_yaml(yaml_content)

    def on_event(self, event: Event) -> None:
        """Evaluate an event against all policy rules."""
        self._total_evaluated += 1

        for rule in self._rules.enabled_rules():
            if rule.evaluate(event):
                decision = PolicyDecision(rule.action)
                result = PolicyResult(
                    decision=decision,
                    rule_name=rule.name,
                    rule_description=rule.description,
                    severity=rule.severity,
                    event_id=event.id,
                    agent_id=event.agent_id,
                )
                self._evaluations.append(result)

                if decision == PolicyDecision.BLOCK:
                    self._total_blocked += 1
                elif decision == PolicyDecision.ALERT:
                    self._total_alerted += 1
                elif decision == PolicyDecision.ESCALATE:
                    self._total_escalated += 1

    def evaluate(self, event: Event) -> PolicyResult:
        """Evaluate a single event and return the strictest decision."""
        results = []
        for rule in self._rules.enabled_rules():
            if rule.evaluate(event):
                results.append(PolicyResult(
                    decision=PolicyDecision(rule.action),
                    rule_name=rule.name,
                    rule_description=rule.description,
                    severity=rule.severity,
                    event_id=event.id,
                    agent_id=event.agent_id,
                ))

        if not results:
            return PolicyResult(decision=PolicyDecision.ALLOW, event_id=event.id, agent_id=event.agent_id)

        # Return strictest decision
        priority = {PolicyDecision.BLOCK: 0, PolicyDecision.ESCALATE: 1, PolicyDecision.ALERT: 2, PolicyDecision.ALLOW: 3}
        return min(results, key=lambda r: priority.get(r.decision, 99))

    def summary(self) -> dict[str, Any]:
        return {
            "total_rules": len(self._rules.rules),
            "enabled_rules": len(self._rules.enabled_rules()),
            "total_evaluated": self._total_evaluated,
            "total_blocked": self._total_blocked,
            "total_alerted": self._total_alerted,
            "total_escalated": self._total_escalated,
            "evaluations": len(self._evaluations),
        }
