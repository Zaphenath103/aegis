"""Policy rules — declarative YAML-based rules for agent behavior.

Define what agents can and cannot do. Rules are evaluated in real-time
as events flow through the system.

Example YAML:
    rules:
      - name: no-prod-database
        description: Block direct production database access
        match:
          event_types: [exec.shell, tool.call]
          content_contains: ["prod-db", "production.database"]
        action: block
        severity: critical

      - name: allowed-tools-only
        description: Restrict to approved tool set
        match:
          event_types: [tool.call]
          name_not_in: [read_file, write_file, bash, grep]
        action: block
        severity: high
"""

from __future__ import annotations

import re
from typing import Any

import yaml
from pydantic import BaseModel, Field

from aegis.core.event import Event, EventType


class RuleMatch(BaseModel):
    """Conditions that must be met for a rule to fire."""

    event_types: list[str] = Field(default_factory=list)
    content_contains: list[str] = Field(default_factory=list)
    content_regex: list[str] = Field(default_factory=list)
    name_in: list[str] = Field(default_factory=list)
    name_not_in: list[str] = Field(default_factory=list)
    metadata_contains: dict[str, Any] = Field(default_factory=dict)


class Rule(BaseModel):
    """A single policy rule."""

    name: str
    description: str = ""
    match: RuleMatch = Field(default_factory=RuleMatch)
    action: str = "alert"  # alert, block, escalate, log
    severity: str = "medium"  # critical, high, medium, low, info
    enabled: bool = True
    tags: list[str] = Field(default_factory=list)

    def evaluate(self, event: Event) -> bool:
        """Check if this rule matches the given event."""
        if not self.enabled:
            return False

        m = self.match

        # Check event type
        if m.event_types and event.type.value not in m.event_types:
            return False

        # Check content contains
        content = f"{event.content} {event.name} {event.arguments}".lower()
        if m.content_contains:
            if not any(term.lower() in content for term in m.content_contains):
                return False

        # Check content regex
        if m.content_regex:
            if not any(re.search(pat, content, re.IGNORECASE) for pat in m.content_regex):
                return False

        # Check name in list
        if m.name_in and event.name not in m.name_in:
            return False

        # Check name NOT in list (allowlist mode)
        if m.name_not_in and event.name and event.name not in m.name_not_in:
            return True  # Name is NOT in allowed list = rule fires

        # If we have name_not_in but name IS in the list, rule doesn't fire
        if m.name_not_in and event.name in m.name_not_in:
            return False

        # If no conditions specified, don't match anything
        if not any([m.event_types, m.content_contains, m.content_regex, m.name_in, m.name_not_in]):
            return False

        return True


class RuleSet(BaseModel):
    """A collection of policy rules."""

    name: str = "default"
    version: str = "1.0"
    rules: list[Rule] = Field(default_factory=list)

    @classmethod
    def from_yaml(cls, yaml_content: str) -> RuleSet:
        """Parse a RuleSet from YAML content."""
        data = yaml.safe_load(yaml_content)
        rules = []
        for r in data.get("rules", []):
            match_data = r.pop("match", {})
            match = RuleMatch(**match_data)
            rules.append(Rule(match=match, **r))
        return cls(
            name=data.get("name", "default"),
            version=data.get("version", "1.0"),
            rules=rules,
        )

    @classmethod
    def from_yaml_file(cls, path: str) -> RuleSet:
        """Load a RuleSet from a YAML file."""
        with open(path) as f:
            return cls.from_yaml(f.read())

    def add_rule(self, rule: Rule) -> None:
        self.rules.append(rule)

    def enabled_rules(self) -> list[Rule]:
        return [r for r in self.rules if r.enabled]
