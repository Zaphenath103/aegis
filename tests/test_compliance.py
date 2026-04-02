"""Tests for aegis.compliance.reporter — SOC2, EU AI Act, ISO 42001 report generation."""

from aegis.core.agent import Agent, AgentIdentity, PermissionTier
from aegis.core.event import Event, EventType
from aegis.core.session import Session
from aegis.security.engine import SecurityEngine
from aegis.observability.metrics import MetricsCollector
from aegis.compliance.reporter import ComplianceReporter


def _setup():
    """Set up agent, session, security, metrics, and reporter with some events."""
    agent = Agent(identity=AgentIdentity(
        name="test-bot",
        model="gpt-4o",
        permission_tier=PermissionTier.WORKSPACE,
    ))
    session = Session(agent_id=agent.id, agent_name=agent.name)
    security = SecurityEngine()
    metrics = MetricsCollector()
    reporter = ComplianceReporter()

    # Simulate some events
    e1 = Event(type=EventType.TOOL_CALL, agent_id=agent.id, name="bash")
    session.add_event(e1)
    metrics.on_event(e1)
    security.on_event(e1)

    # Simulate a threat event
    e2 = Event(type=EventType.SHELL_EXEC, agent_id=agent.id, content="rm -rf /")
    session.add_event(e2)
    security.on_event(e2)

    # Feed security/policy events to reporter
    sec_event = Event(type=EventType.THREAT_DETECTED, agent_id=agent.id, content="dangerous command")
    reporter.on_event(sec_event)

    session.finalize()
    return agent, [session], security, metrics, reporter


class TestComplianceSOC2:
    def test_soc2_report_structure(self):
        agent, sessions, security, metrics, reporter = _setup()
        report = reporter.generate_report("soc2", agent=agent, sessions=sessions, security=security, metrics=metrics)
        assert report["framework"] == "SOC 2 Type II"
        assert "generated_at" in report
        assert "cc6_1_logical_access" in report
        assert "cc6_6_threat_management" in report
        assert "cc7_2_monitoring" in report
        assert "evidence_summary" in report

    def test_soc2_agent_identity(self):
        agent, sessions, security, metrics, reporter = _setup()
        report = reporter.generate_report("soc2", agent=agent, sessions=sessions, security=security, metrics=metrics)
        assert report["agent_identity"]["name"] == "test-bot"
        assert report["agent_identity"]["permission_tier"] == "workspace"

    def test_soc2_sessions_tracked(self):
        agent, sessions, security, metrics, reporter = _setup()
        report = reporter.generate_report("soc2", agent=agent, sessions=sessions, security=security, metrics=metrics)
        assert report["cc6_1_logical_access"]["sessions_monitored"] == 1


class TestComplianceEUAIAct:
    def test_eu_ai_act_structure(self):
        agent, sessions, security, metrics, reporter = _setup()
        report = reporter.generate_report("eu_ai_act", agent=agent, sessions=sessions, security=security, metrics=metrics)
        assert "EU AI Act" in report["framework"]
        assert "article_9_risk_management" in report
        assert "article_12_record_keeping" in report
        assert "article_13_transparency" in report
        assert "article_14_human_oversight" in report
        assert "article_15_accuracy" in report

    def test_eu_ai_act_transparency(self):
        agent, sessions, security, metrics, reporter = _setup()
        report = reporter.generate_report("eu_ai_act", agent=agent, sessions=sessions, security=security, metrics=metrics)
        assert report["article_13_transparency"]["agent_name"] == "test-bot"
        assert report["article_13_transparency"]["agent_identity_disclosed"] is True


class TestComplianceISO42001:
    def test_iso42001_structure(self):
        agent, sessions, security, metrics, reporter = _setup()
        report = reporter.generate_report("iso42001", agent=agent, sessions=sessions, security=security, metrics=metrics)
        assert "ISO/IEC 42001" in report["framework"]
        assert "clause_6_planning" in report
        assert "clause_8_operation" in report
        assert "clause_9_evaluation" in report
        assert "clause_10_improvement" in report


class TestComplianceSummary:
    def test_summary_structure(self):
        reporter = ComplianceReporter()
        s = reporter.summary()
        assert "security_events" in s
        assert "policy_events" in s
        assert "incidents" in s
        assert "frameworks_available" in s
        assert "soc2" in s["frameworks_available"]

    def test_on_event_collects_security(self):
        reporter = ComplianceReporter()
        e = Event(type=EventType.THREAT_DETECTED, agent_id="a1", content="test")
        reporter.on_event(e)
        assert reporter.summary()["security_events"] == 1
        assert reporter.summary()["incidents"] == 1

    def test_on_event_collects_policy(self):
        reporter = ComplianceReporter()
        e = Event(type=EventType.POLICY_DENIED, agent_id="a1", content="denied")
        reporter.on_event(e)
        assert reporter.summary()["policy_events"] == 1
