"""Tests for aegis.core.agent — AgentIdentity, Agent lifecycle, fingerprint, permissions."""

from aegis.core.agent import Agent, AgentIdentity, AgentStatus, PermissionTier


class TestAgentIdentity:
    def test_identity_has_auto_id(self):
        ident = AgentIdentity(name="bot-1")
        assert len(ident.id) == 20

    def test_identity_default_permission(self):
        ident = AgentIdentity(name="bot-1")
        assert ident.permission_tier == PermissionTier.WORKSPACE

    def test_fingerprint_deterministic(self):
        ident = AgentIdentity(name="bot-1", model="gpt-4o", framework="langchain")
        fp1 = ident.fingerprint
        fp2 = ident.fingerprint
        assert fp1 == fp2
        assert len(fp1) == 12

    def test_fingerprint_differs_for_different_agents(self):
        a = AgentIdentity(name="bot-1", model="gpt-4o")
        b = AgentIdentity(name="bot-2", model="gpt-4o")
        assert a.fingerprint != b.fingerprint

    def test_identity_allowed_tools(self):
        ident = AgentIdentity(name="bot-1", allowed_tools=["bash", "read_file"])
        assert "bash" in ident.allowed_tools
        assert len(ident.allowed_tools) == 2

    def test_identity_metadata(self):
        ident = AgentIdentity(name="bot-1", metadata={"env": "prod"})
        assert ident.metadata["env"] == "prod"


class TestAgent:
    def test_agent_initial_status(self):
        agent = Agent(identity=AgentIdentity(name="bot-1"))
        assert agent.status == AgentStatus.REGISTERED

    def test_agent_activate(self):
        agent = Agent(identity=AgentIdentity(name="bot-1"))
        agent.activate()
        assert agent.status == AgentStatus.ACTIVE
        assert agent.last_active_at is not None

    def test_agent_pause(self):
        agent = Agent(identity=AgentIdentity(name="bot-1"))
        agent.activate()
        agent.pause()
        assert agent.status == AgentStatus.PAUSED

    def test_agent_terminate(self):
        agent = Agent(identity=AgentIdentity(name="bot-1"))
        agent.activate()
        agent.terminate()
        assert agent.status == AgentStatus.TERMINATED

    def test_agent_record_event_counts(self):
        agent = Agent(identity=AgentIdentity(name="bot-1"))
        agent.record_event()
        agent.record_event(blocked=True)
        agent.record_event(threat=True)
        assert agent.total_events == 3
        assert agent.total_blocked == 1
        assert agent.total_threats == 1

    def test_agent_name_and_id_proxy(self):
        ident = AgentIdentity(name="bot-1")
        agent = Agent(identity=ident)
        assert agent.name == "bot-1"
        assert agent.id == ident.id

    def test_agent_session_count_starts_zero(self):
        agent = Agent(identity=AgentIdentity(name="bot-1"))
        assert agent.session_count == 0
