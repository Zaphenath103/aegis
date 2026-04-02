"""End-to-end tests for the Aegis orchestrator — full integration through the session context."""

import pytest

from aegis.core.aegis import Aegis, SessionContext
from aegis.core.agent import AgentStatus, PermissionTier
from aegis.core.event import EventType
from aegis.policy.rules import RuleSet


POLICY_YAML = """\
name: e2e-policy
version: "1.0"
rules:
  - name: no-prod
    description: Block production access
    match:
      event_types: [exec.shell, tool.call]
      content_contains: [production-db]
    action: block
    severity: critical
  - name: alert-http
    description: Alert on external requests
    match:
      event_types: [exec.http.request]
    action: alert
    severity: medium
"""


class TestAegisInit:
    def test_creates_agent(self):
        shield = Aegis(agent_name="bot-1", agent_model="gpt-4o")
        assert shield.agent.name == "bot-1"
        assert shield.agent.identity.model == "gpt-4o"

    def test_default_permission(self):
        shield = Aegis(agent_name="bot-1")
        assert shield.agent.identity.permission_tier == PermissionTier.WORKSPACE

    def test_custom_permission(self):
        shield = Aegis(agent_name="bot-1", permission_tier=PermissionTier.READ_ONLY)
        assert shield.agent.identity.permission_tier == PermissionTier.READ_ONLY


class TestCleanAgent:
    def test_clean_session_no_threats(self):
        shield = Aegis(agent_name="safe-bot")
        with shield.session("clean-task") as s:
            s.tool_call("read_file", path="src/main.py")
            s.tool_result(output="file contents")
            s.shell_exec("npm test", output="all passed", exit_code=0)

        summary = shield.summary()
        assert summary["security"]["total_threats"] == 0
        assert summary["security"]["total_blocked"] == 0

    def test_clean_session_tracks_events(self):
        shield = Aegis(agent_name="safe-bot")
        with shield.session("clean-task") as s:
            s.tool_call("bash", command="echo hello")
            s.tool_result(output="hello")

        assert shield.stream.count >= 3  # start + tool_call + tool_result + stop (at minimum)

    def test_session_finalized(self):
        shield = Aegis(agent_name="safe-bot")
        with shield.session("task") as s:
            s.tool_call("bash")

        session = shield.sessions[0]
        assert session.status == "completed"
        assert session.ended_at is not None


class TestDangerousAgent:
    def test_dangerous_command_detected(self):
        shield = Aegis(agent_name="rogue-bot")
        with shield.session("danger-task") as s:
            s.shell_exec("rm -rf /")

        assert shield.security.summary()["total_threats"] >= 1

    def test_dangerous_command_blocked(self):
        shield = Aegis(agent_name="rogue-bot", auto_block=True)
        with shield.session("danger-task") as s:
            s.shell_exec("rm -rf /")

        assert shield.security.summary()["total_blocked"] >= 1

    def test_credential_exposure_detected(self):
        shield = Aegis(agent_name="leaky-bot")
        with shield.session("leak-task") as s:
            s.shell_exec("echo AKIAIOSFODNN7EXAMPLE")

        assert any(
            t.category == "credential_exposure"
            for t in shield.security.threats
        )

    def test_sql_injection_detected(self):
        shield = Aegis(agent_name="sql-bot")
        with shield.session("sql-task") as s:
            s.shell_exec("SELECT * FROM users; DROP TABLE users;")

        assert any(
            t.category == "sql_injection"
            for t in shield.security.threats
        )


class TestMixedAgent:
    def test_mixed_session(self):
        shield = Aegis(agent_name="mixed-bot")
        with shield.session("mixed-task") as s:
            s.tool_call("read_file", path="src/app.py")
            s.tool_result(output="code here")
            s.shell_exec("npm run build", output="ok", exit_code=0)
            # Now do something dangerous
            s.shell_exec("rm -rf /tmp/.")
            # And something safe again
            s.file_read("README.md")

        summary = shield.summary()
        assert summary["security"]["total_threats"] >= 1
        assert summary["sessions"] == 1


class TestPolicyEnforcement:
    def test_policy_blocks_prod_access(self):
        policy = RuleSet.from_yaml(POLICY_YAML)
        shield = Aegis(agent_name="policy-bot", policy=policy)
        with shield.session("policy-task") as s:
            s.shell_exec("connect to production-db")

        summary = shield.summary()
        assert summary["policy"]["total_blocked"] >= 1

    def test_policy_alerts_http(self):
        policy = RuleSet.from_yaml(POLICY_YAML)
        shield = Aegis(agent_name="policy-bot", policy=policy)
        with shield.session("http-task") as s:
            s.http_request("GET", "https://api.example.com/data")

        summary = shield.summary()
        assert summary["policy"]["total_alerted"] >= 1

    def test_policy_allows_safe_actions(self):
        policy = RuleSet.from_yaml(POLICY_YAML)
        shield = Aegis(agent_name="policy-bot", policy=policy)
        with shield.session("safe-task") as s:
            s.shell_exec("echo hello", output="hello", exit_code=0)

        summary = shield.summary()
        assert summary["policy"]["total_blocked"] == 0


class TestComplianceReportGeneration:
    def test_soc2_report(self):
        shield = Aegis(agent_name="compliant-bot")
        with shield.session("audit-task") as s:
            s.tool_call("bash", command="echo ok")
            s.tool_result(output="ok")

        report = shield.compliance_report(framework="soc2")
        assert report["framework"] == "SOC 2 Type II"
        assert report["agent_identity"]["name"] == "compliant-bot"

    def test_eu_ai_act_report(self):
        shield = Aegis(agent_name="eu-bot")
        with shield.session("eu-task") as s:
            s.tool_call("bash")

        report = shield.compliance_report(framework="eu_ai_act")
        assert "EU AI Act" in report["framework"]

    def test_iso42001_report(self):
        shield = Aegis(agent_name="iso-bot")
        with shield.session("iso-task") as s:
            s.tool_call("bash")

        report = shield.compliance_report(framework="iso42001")
        assert "ISO/IEC 42001" in report["framework"]


class TestSessionContext:
    def test_file_write(self):
        shield = Aegis(agent_name="writer-bot")
        with shield.session("write-task") as s:
            s.file_write("/tmp/test.txt", content="hello world")
        events = shield.stream.query(event_type=EventType.FILE_WRITE)
        assert len(events) >= 1

    def test_llm_request_response(self):
        shield = Aegis(agent_name="llm-bot")
        with shield.session("llm-task") as s:
            s.llm_request("What is 2+2?", model="gpt-4o", tokens=50)
            s.llm_response("4", model="gpt-4o", tokens=10)

        session = shield.sessions[0]
        assert session.total_tokens_in == 50
        assert session.total_tokens_out == 10

    def test_decision_event(self):
        shield = Aegis(agent_name="decide-bot")
        with shield.session("decide-task") as s:
            s.decision("Chose to deploy to staging")

        events = shield.stream.query(event_type=EventType.AGENT_DECISION)
        assert len(events) >= 1

    def test_message_sent(self):
        shield = Aegis(agent_name="chat-bot")
        with shield.session("chat-task") as s:
            s.message_sent(to_agent="other-bot", content="Hello")

        events = shield.stream.query(event_type=EventType.AGENT_MESSAGE_SENT)
        assert len(events) >= 1


class TestSummary:
    def test_summary_structure(self):
        shield = Aegis(agent_name="sum-bot")
        with shield.session("task") as s:
            s.tool_call("bash")

        summary = shield.summary()
        assert "agent" in summary
        assert "sessions" in summary
        assert "total_events" in summary
        assert "security" in summary
        assert "metrics" in summary
        assert "policy" in summary
        assert "compliance" in summary
        assert summary["agent"]["name"] == "sum-bot"

    def test_multiple_sessions(self):
        shield = Aegis(agent_name="multi-bot")
        with shield.session("task-1") as s:
            s.tool_call("bash")
        with shield.session("task-2") as s:
            s.tool_call("read_file")

        assert shield.summary()["sessions"] == 2
        assert shield.agent.session_count == 2


class TestExceptionHandling:
    def test_session_error_emits_event(self):
        shield = Aegis(agent_name="error-bot")
        with pytest.raises(ValueError):
            with shield.session("fail-task") as s:
                s.tool_call("bash")
                raise ValueError("something broke")

        # Session should still be finalized
        assert shield.sessions[0].status == "completed"
        # Error event should be emitted
        error_events = shield.stream.query(event_type=EventType.AGENT_ERROR)
        assert len(error_events) >= 1
