"""Tests for aegis.policy — Rule evaluation, RuleSet YAML parsing, PolicyEngine decisions."""

import pytest

from aegis.core.event import Event, EventType
from aegis.policy.rules import Rule, RuleMatch, RuleSet
from aegis.policy.engine import PolicyEngine, PolicyDecision, PolicyResult


# ---------------------------------------------------------------------------
# Rule evaluation
# ---------------------------------------------------------------------------

class TestRuleEvaluation:
    def test_rule_matches_event_type(self):
        rule = Rule(
            name="block-shell",
            match=RuleMatch(event_types=["exec.shell"]),
            action="block",
        )
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="ls -la")
        assert rule.evaluate(e) is True

    def test_rule_no_match_wrong_type(self):
        rule = Rule(
            name="block-shell",
            match=RuleMatch(event_types=["exec.shell"]),
            action="block",
        )
        e = Event(type=EventType.TOOL_CALL, agent_id="a1")
        assert rule.evaluate(e) is False

    def test_rule_content_contains(self):
        rule = Rule(
            name="no-prod",
            match=RuleMatch(
                event_types=["exec.shell"],
                content_contains=["production"],
            ),
            action="block",
        )
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="connect to production db")
        assert rule.evaluate(e) is True

    def test_rule_content_contains_no_match(self):
        rule = Rule(
            name="no-prod",
            match=RuleMatch(
                event_types=["exec.shell"],
                content_contains=["production"],
            ),
            action="block",
        )
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="connect to staging db")
        assert rule.evaluate(e) is False

    def test_rule_content_regex(self):
        rule = Rule(
            name="no-rm",
            match=RuleMatch(
                event_types=["exec.shell"],
                content_regex=[r"rm\s+-rf"],
            ),
            action="block",
        )
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="rm -rf /tmp/test")
        assert rule.evaluate(e) is True

    def test_rule_name_in(self):
        rule = Rule(
            name="only-bash",
            match=RuleMatch(
                event_types=["tool.call"],
                name_in=["bash"],
            ),
            action="alert",
        )
        e = Event(type=EventType.TOOL_CALL, agent_id="a1", name="bash")
        assert rule.evaluate(e) is True

    def test_rule_name_not_in_fires_for_unapproved(self):
        rule = Rule(
            name="allowlist",
            match=RuleMatch(
                event_types=["tool.call"],
                name_not_in=["read_file", "write_file", "bash"],
            ),
            action="block",
        )
        e = Event(type=EventType.TOOL_CALL, agent_id="a1", name="evil_tool")
        assert rule.evaluate(e) is True

    def test_rule_name_not_in_passes_for_approved(self):
        rule = Rule(
            name="allowlist",
            match=RuleMatch(
                event_types=["tool.call"],
                name_not_in=["read_file", "write_file", "bash"],
            ),
            action="block",
        )
        e = Event(type=EventType.TOOL_CALL, agent_id="a1", name="bash")
        assert rule.evaluate(e) is False

    def test_disabled_rule_never_matches(self):
        rule = Rule(
            name="disabled",
            match=RuleMatch(event_types=["exec.shell"]),
            action="block",
            enabled=False,
        )
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1")
        assert rule.evaluate(e) is False

    def test_empty_match_no_fire(self):
        rule = Rule(name="empty", match=RuleMatch(), action="alert")
        e = Event(type=EventType.TOOL_CALL, agent_id="a1")
        assert rule.evaluate(e) is False


# ---------------------------------------------------------------------------
# RuleSet YAML parsing
# ---------------------------------------------------------------------------

SAMPLE_YAML = """\
name: test-policy
version: "2.0"
rules:
  - name: no-prod-db
    description: Block production database access
    match:
      event_types: [exec.shell, tool.call]
      content_contains: [prod-db, production.database]
    action: block
    severity: critical
  - name: allowed-tools
    description: Only approved tools
    match:
      event_types: [tool.call]
      name_not_in: [read_file, write_file, bash]
    action: block
    severity: high
  - name: alert-http
    description: Alert on HTTP requests
    match:
      event_types: [exec.http.request]
    action: alert
    severity: medium
"""


class TestRuleSetYAML:
    def test_parse_yaml(self):
        rs = RuleSet.from_yaml(SAMPLE_YAML)
        assert rs.name == "test-policy"
        assert rs.version == "2.0"
        assert len(rs.rules) == 3

    def test_rule_names(self):
        rs = RuleSet.from_yaml(SAMPLE_YAML)
        names = [r.name for r in rs.rules]
        assert "no-prod-db" in names
        assert "allowed-tools" in names

    def test_enabled_rules(self):
        rs = RuleSet.from_yaml(SAMPLE_YAML)
        assert len(rs.enabled_rules()) == 3

    def test_add_rule(self):
        rs = RuleSet()
        assert len(rs.rules) == 0
        rs.add_rule(Rule(name="test", match=RuleMatch(event_types=["tool.call"]), action="alert"))
        assert len(rs.rules) == 1


# ---------------------------------------------------------------------------
# PolicyEngine
# ---------------------------------------------------------------------------

class TestPolicyEngine:
    def _engine_with_rules(self) -> PolicyEngine:
        rs = RuleSet.from_yaml(SAMPLE_YAML)
        return PolicyEngine(rules=rs)

    def test_evaluate_block(self):
        engine = self._engine_with_rules()
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="connect to prod-db")
        result = engine.evaluate(e)
        assert result.decision == PolicyDecision.BLOCK

    def test_evaluate_allow(self):
        engine = self._engine_with_rules()
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="echo hello")
        result = engine.evaluate(e)
        assert result.decision == PolicyDecision.ALLOW

    def test_evaluate_alert(self):
        engine = self._engine_with_rules()
        e = Event(type=EventType.HTTP_REQUEST, agent_id="a1", content="https://example.com")
        result = engine.evaluate(e)
        assert result.decision == PolicyDecision.ALERT

    def test_on_event_tracks_counts(self):
        engine = self._engine_with_rules()
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="connect to prod-db")
        engine.on_event(e)
        s = engine.summary()
        assert s["total_evaluated"] == 1
        assert s["total_blocked"] >= 1

    def test_load_rules_yaml(self):
        engine = PolicyEngine()
        engine.load_rules_yaml(SAMPLE_YAML)
        assert len(engine.rules.rules) == 3

    def test_summary_structure(self):
        engine = self._engine_with_rules()
        s = engine.summary()
        assert "total_rules" in s
        assert "enabled_rules" in s
        assert "total_evaluated" in s
        assert "evaluations" in s

    def test_strictest_decision_wins(self):
        """When multiple rules match, the strictest (block > escalate > alert > allow) wins."""
        rs = RuleSet(rules=[
            Rule(name="r1", match=RuleMatch(event_types=["exec.shell"]), action="alert", severity="low"),
            Rule(name="r2", match=RuleMatch(event_types=["exec.shell"], content_contains=["danger"]), action="block", severity="high"),
        ])
        engine = PolicyEngine(rules=rs)
        e = Event(type=EventType.SHELL_EXEC, agent_id="a1", content="danger zone")
        result = engine.evaluate(e)
        assert result.decision == PolicyDecision.BLOCK
