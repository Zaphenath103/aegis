"""ComplianceReporter — auto-generate compliance evidence packages.

Supported frameworks:
- SOC 2 Type II (AI-specific criteria)
- EU AI Act (high-risk conformity assessments) — enforcement August 2026
- ISO 42001 (AI management systems)
- Custom frameworks

Generates evidence from runtime data:
- Access control logs (who/what/when)
- Threat detection and response records
- Policy enforcement audit trail
- Data handling records
- Incident response documentation
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from aegis.core.event import Event


class ComplianceReporter:
    """Generates compliance evidence from runtime security data."""

    def __init__(self) -> None:
        self._security_events: list[Event] = []
        self._policy_events: list[Event] = []
        self._incidents: list[dict[str, Any]] = []

    def on_event(self, event: Event) -> None:
        """Collect security and policy events for compliance reporting."""
        if event.type.value.startswith("security."):
            self._security_events.append(event)
            if event.type.value in ("security.threat", "security.blocked"):
                self._incidents.append({
                    "timestamp": event.timestamp.isoformat(),
                    "type": event.type.value,
                    "agent_id": event.agent_id,
                    "description": event.content or event.name,
                    "blocked": event.blocked,
                    "threat_level": event.threat_level,
                })
        if event.type.value.startswith("policy."):
            self._policy_events.append(event)

    def generate_report(
        self,
        framework: str = "soc2",
        agent: Any = None,
        sessions: list[Any] | None = None,
        security: Any = None,
        metrics: Any = None,
    ) -> dict[str, Any]:
        """Generate a compliance report for the specified framework."""
        generators = {
            "soc2": self._generate_soc2,
            "eu_ai_act": self._generate_eu_ai_act,
            "iso42001": self._generate_iso42001,
        }
        generator = generators.get(framework, self._generate_soc2)
        return generator(agent=agent, sessions=sessions, security=security, metrics=metrics)

    def _generate_soc2(self, **kwargs: Any) -> dict[str, Any]:
        agent = kwargs.get("agent")
        sessions = kwargs.get("sessions", [])
        security = kwargs.get("security")
        metrics = kwargs.get("metrics")

        return {
            "framework": "SOC 2 Type II",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "report_period": {
                "start": sessions[0].started_at.isoformat() if sessions else None,
                "end": datetime.now(timezone.utc).isoformat(),
            },
            "agent_identity": {
                "name": agent.name if agent else "unknown",
                "id": agent.id if agent else "unknown",
                "fingerprint": agent.identity.fingerprint if agent else "unknown",
                "permission_tier": agent.identity.permission_tier.value if agent else "unknown",
            },
            "cc6_1_logical_access": {
                "description": "Logical and physical access controls",
                "agent_permission_tier": agent.identity.permission_tier.value if agent else "N/A",
                "tool_restrictions": {
                    "allowed": agent.identity.allowed_tools if agent else [],
                    "denied": agent.identity.denied_tools if agent else [],
                },
                "sessions_monitored": len(sessions),
                "total_events_logged": sum(s.total_events for s in sessions) if sessions else 0,
            },
            "cc6_6_threat_management": {
                "description": "Threat detection and response",
                "threats_detected": security.summary()["total_threats"] if security else 0,
                "threats_blocked": security.summary()["total_blocked"] if security else 0,
                "threat_breakdown": security.summary().get("by_category", {}) if security else {},
                "incidents": self._incidents[:50],
            },
            "cc7_2_monitoring": {
                "description": "System monitoring",
                "total_events": metrics.summary()["total_events"] if metrics else 0,
                "error_rate": metrics.summary().get("error_rate", 0) if metrics else 0,
                "cost_tracked": metrics.summary().get("total_cost_usd", 0) if metrics else 0,
            },
            "cc8_1_change_management": {
                "description": "Change management",
                "policy_rules_active": len(self._policy_events),
                "policy_violations": len([e for e in self._policy_events if "denied" in e.type.value]),
            },
            "evidence_summary": {
                "total_audit_events": len(self._security_events) + len(self._policy_events),
                "security_events": len(self._security_events),
                "policy_events": len(self._policy_events),
                "incident_count": len(self._incidents),
            },
        }

    def _generate_eu_ai_act(self, **kwargs: Any) -> dict[str, Any]:
        agent = kwargs.get("agent")
        sessions = kwargs.get("sessions", [])
        security = kwargs.get("security")

        return {
            "framework": "EU AI Act — High-Risk Conformity Assessment",
            "regulation": "Regulation (EU) 2024/1689",
            "enforcement_date": "2026-08-02",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "article_9_risk_management": {
                "description": "Risk management system",
                "threats_identified": security.summary()["total_threats"] if security else 0,
                "threats_mitigated": security.summary()["total_blocked"] if security else 0,
                "risk_categories": security.summary().get("by_category", {}) if security else {},
            },
            "article_12_record_keeping": {
                "description": "Automatic logging of events",
                "sessions_logged": len(sessions),
                "events_per_session": [s.total_events for s in sessions] if sessions else [],
                "audit_trail_available": True,
            },
            "article_13_transparency": {
                "description": "Transparency and provision of information",
                "agent_identity_disclosed": True,
                "agent_name": agent.name if agent else "unknown",
                "model_used": agent.identity.model if agent else "unknown",
                "permission_scope_documented": True,
            },
            "article_14_human_oversight": {
                "description": "Human oversight measures",
                "actions_requiring_approval": security.summary()["total_blocked"] if security else 0,
                "policy_escalations": len([e for e in self._policy_events if "escalated" in e.type.value]),
            },
            "article_15_accuracy": {
                "description": "Accuracy, robustness, and cybersecurity",
                "security_scans_performed": security.summary()["actions_scanned"] if security else 0,
                "vulnerabilities_detected": security.summary()["total_threats"] if security else 0,
                "blocked_threats": security.summary()["total_blocked"] if security else 0,
            },
        }

    def _generate_iso42001(self, **kwargs: Any) -> dict[str, Any]:
        agent = kwargs.get("agent")
        security = kwargs.get("security")
        metrics = kwargs.get("metrics")

        return {
            "framework": "ISO/IEC 42001:2023 — AI Management System",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "clause_6_planning": {
                "risk_assessment": security.summary() if security else {},
            },
            "clause_8_operation": {
                "agent_identity": agent.name if agent else "unknown",
                "operational_metrics": metrics.summary() if metrics else {},
            },
            "clause_9_evaluation": {
                "monitoring_active": True,
                "incidents_recorded": len(self._incidents),
                "audit_events": len(self._security_events) + len(self._policy_events),
            },
            "clause_10_improvement": {
                "threats_addressed": security.summary()["total_blocked"] if security else 0,
                "policy_enforcements": len(self._policy_events),
            },
        }

    def summary(self) -> dict[str, Any]:
        return {
            "security_events": len(self._security_events),
            "policy_events": len(self._policy_events),
            "incidents": len(self._incidents),
            "frameworks_available": ["soc2", "eu_ai_act", "iso42001"],
        }
