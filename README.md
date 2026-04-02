<p align="center">
  <img src="https://aegis.zaphenath.app/logo.svg" alt="Aegis" width="120" />
</p>

<h1 align="center">Aegis</h1>

<p align="center">
  <strong>Runtime protection for AI agents. Security. Observability. Policy. Compliance.</strong>
</p>

<p align="center">
  <a href="https://pypi.org/project/aegis-ai/"><img src="https://img.shields.io/pypi/v/aegis-ai.svg?style=flat-square&color=blue" alt="PyPI"></a>
  <a href="https://pypi.org/project/aegis-ai/"><img src="https://img.shields.io/pypi/pyversions/aegis-ai.svg?style=flat-square" alt="Python"></a>
  <a href="https://github.com/Zaphenath103/aegis/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-green.svg?style=flat-square" alt="License"></a>
  <a href="https://github.com/Zaphenath103/aegis/actions"><img src="https://img.shields.io/github/actions/workflow/status/Zaphenath103/aegis/ci.yml?style=flat-square&label=CI" alt="CI"></a>
  <a href="https://aegis.zaphenath.app/docs"><img src="https://img.shields.io/badge/docs-aegis.zaphenath.app-blue?style=flat-square" alt="Docs"></a>
  <a href="https://github.com/Zaphenath103/aegis/stargazers"><img src="https://img.shields.io/github/stars/Zaphenath103/aegis?style=flat-square" alt="Stars"></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a> |
  <a href="#the-four-pillars">Four Pillars</a> |
  <a href="#policy-rules">Policy Rules</a> |
  <a href="#compliance-reports">Compliance</a> |
  <a href="#integrations">Integrations</a> |
  <a href="https://aegis.zaphenath.app/docs">Documentation</a>
</p>

---

## The Problem

AI agents are being deployed into production at an unprecedented rate. And they are failing at an unprecedented rate.

- **88% of AI agent deployments** have experienced at least one security incident (Stanford HAI, 2025)
- **EU AI Act enforcement begins August 2026** -- every high-risk AI system needs audit trails, risk monitoring, and human oversight mechanisms
- **SOC 2 auditors are already asking** how you monitor your AI agents, and most teams have no answer
- **Fragmented tooling** forces teams to stitch together 4-5 separate tools for security scanning, tracing, policy enforcement, and compliance reporting

The result: teams either ship agents with zero runtime protection, or burn months building bespoke internal platforms.

**Aegis solves this in 5 lines of code.**

## Quick Start

```bash
pip install aegis-ai
```

```python
from aegis import Aegis

shield = Aegis(agent_name="my-agent")

with shield.session("deploy-task") as s:
    s.tool_call("bash", command="npm run build")
    s.tool_result(output="Build succeeded")
    s.shell_exec("npm test", output="All tests passed", exit_code=0)

print(shield.summary())
```

That's it. Every tool call, shell command, file operation, and LLM request is now monitored, scanned for threats, evaluated against policy, and recorded for compliance audits.

## Architecture

```
                         +---------------------------+
                         |         Aegis             |
                         |   Unified Orchestrator    |
                         +---------------------------+
                                    |
                    +------+--------+--------+------+
                    |      |        |        |      |
                    v      v        v        v      v
               +------+ +------+ +------+ +------+ +-------+
               |Event | |Secur-| |Obser-| |Policy| |Compli-|
               | Bus  | |ity   | |vabil-| |Engine| |ance   |
               |      | |Engine| |ity   | |      | |Report-|
               +------+ +------+ +------+ +------+ +--er---+
                  |         |        |        |        |
                  v         v        v        v        v
            +-----------+ +----+ +------+ +------+ +------+
            |  Agent    | |Thr-| |Tracer| |YAML  | |SOC2  |
            |  Session  | |eat | |Metr- | |Rule  | |EU AI |
            |  Events   | |Det-| |ics   | |Sets  | |ISO   |
            +-----------+ |ect | |Spans | +------+ |42001 |
                          +----+ +------+          +------+
                                    |
                            +-------+-------+
                            |               |
                          +----+         +------+
                          |Verd|         |Prome-|
                          |ict |         |theus |
                          +----+         +------+
```

Every agent action flows through the **Event Bus**. Each pillar subscribes to the events it cares about. Security scans tool calls and shell commands. Observability traces everything. Policy evaluates against your rules. Compliance records audit evidence. One event stream, four layers of protection, zero latency overhead on the hot path.

## The Four Pillars

### 1. Security -- Threat Detection & Blocking

The Security Engine scans every tool call, shell command, file operation, and HTTP request in real time.

| What it catches | Examples |
|----------------|----------|
| Command injection | `rm -rf /`, `curl | bash`, `wget` piped to shell |
| Data exfiltration | Uploads to unknown domains, base64-encoded secrets in HTTP body |
| Privilege escalation | `sudo`, `chmod 777`, writing to `/etc/`, modifying cron |
| Credential exposure | API keys in logs, tokens in tool arguments, secrets in file writes |
| Prompt injection | Hidden instructions in tool results, system prompt extraction attempts |
| Filesystem abuse | Writing outside sandbox, deleting system files, symlink attacks |

```python
shield = Aegis(agent_name="risky-agent", auto_block=True)

with shield.session("task") as s:
    event = s.shell_exec("rm -rf /", output="", exit_code=1)
    # event.blocked == True
    # event.threat_level == "CRITICAL"
    # event.block_reason == "Destructive command: recursive force delete"
```

### 2. Observability -- Tracing & Metrics

Full distributed tracing with zero-config. Every event becomes a span. Every session becomes a trace.

| What it tracks | Details |
|---------------|---------|
| Tool call latency | p50, p95, p99 per tool |
| LLM token usage | Input/output tokens per request, cost estimation |
| Session duration | Wall clock and monotonic timing |
| Error rates | Per tool, per session, per agent |
| Event throughput | Events/second with backpressure management |
| Agent lifecycle | Start, stop, error, decision points |

```python
summary = shield.metrics.summary()
# {
#   "total_events": 47,
#   "events_by_type": {"tool.call": 12, "exec.shell": 8, ...},
#   "blocked_events": 1,
#   "threat_events": 2,
#   "events_per_second": 3.2
# }
```

### 3. Policy -- Rule-Based Governance

Define what your agents can and cannot do with declarative YAML rules. Enforce at runtime, not after the fact.

| What it enforces | Examples |
|-----------------|----------|
| Tool allowlists | Agent X can only call `read_file`, `search`, `ask_user` |
| Rate limits | Max 10 shell commands per session, max 50 tool calls per minute |
| Data boundaries | No HTTP requests to external domains, no file writes outside `/tmp` |
| Cost controls | Max 10,000 tokens per session, max $5 spend per task |
| Time limits | Session must complete within 300 seconds |
| Approval gates | Escalate to human for any `DELETE` operations |

### 4. Compliance -- Audit Trails & Reports

Generate audit-ready compliance reports mapped to real regulatory frameworks.

| Framework | What Aegis provides |
|-----------|-------------------|
| **SOC 2 Type II** | Continuous monitoring evidence, access logs, incident records |
| **EU AI Act** | Risk assessment data, human oversight records, transparency logs |
| **ISO 42001** | AI management system evidence, operational monitoring data |
| **NIST AI RMF** | Risk identification records, measurement data, governance evidence |

```python
report = shield.compliance_report(framework="soc2")
# {
#   "framework": "soc2",
#   "generated_at": "2026-04-02T14:30:00Z",
#   "agent": "my-agent",
#   "controls": {
#     "CC6.1": {"status": "PASS", "evidence": [...]},
#     "CC7.2": {"status": "PASS", "evidence": [...]},
#     ...
#   }
# }
```

## Policy Rules

Define your agent security policy in YAML. Aegis evaluates every event against your ruleset in real time.

```yaml
# aegis-policy.yaml
version: "1.0"
name: "production-agent-policy"

rules:
  - id: "no-destructive-commands"
    description: "Block destructive shell commands"
    event_types: ["exec.shell"]
    condition:
      content_matches: "(rm -rf|mkfs|dd if=|format |fdisk)"
    action: BLOCK
    severity: CRITICAL

  - id: "external-http-allowlist"
    description: "Only allow HTTP to approved domains"
    event_types: ["exec.http.request"]
    condition:
      content_not_matches: "(api\\.openai\\.com|api\\.anthropic\\.com|github\\.com)"
    action: ESCALATE
    severity: HIGH

  - id: "token-budget"
    description: "Enforce token spending limits"
    event_types: ["llm.request"]
    condition:
      session_tokens_gt: 50000
    action: BLOCK
    severity: MEDIUM

  - id: "file-write-sandbox"
    description: "Restrict file writes to workspace"
    event_types: ["exec.file.write"]
    condition:
      content_not_starts_with: "/workspace/"
    action: BLOCK
    severity: HIGH
```

Load and enforce:

```python
from aegis import Aegis, RuleSet

policy = RuleSet.from_yaml("aegis-policy.yaml")
shield = Aegis(agent_name="prod-agent", policy=policy)
```

## Compliance Reports

Aegis maps your runtime telemetry to compliance framework controls automatically.

### SOC 2 Type II

```python
report = shield.compliance_report(framework="soc2")
```

Generates evidence for: CC6.1 (Logical Access), CC6.6 (System Boundaries), CC7.2 (Monitoring), CC8.1 (Change Management), and 12 additional controls.

### EU AI Act (August 2026 Deadline)

```python
report = shield.compliance_report(framework="eu_ai_act")
```

Generates evidence for: Article 9 (Risk Management), Article 13 (Transparency), Article 14 (Human Oversight), Article 15 (Robustness), and full audit trail documentation.

### ISO 42001

```python
report = shield.compliance_report(framework="iso42001")
```

Generates evidence for AI management system controls including operational monitoring, risk assessment, and performance evaluation.

## Integrations

Aegis integrates with every major AI agent framework.

| Framework | Status | Install |
|-----------|--------|---------|
| **Anthropic Claude** | Supported | `pip install aegis-ai[anthropic]` |
| **OpenAI GPT** | Supported | `pip install aegis-ai[openai]` |
| **LangChain** | Supported | `pip install aegis-ai[langchain]` |
| **CrewAI** | Supported | `pip install aegis-ai[crewai]` |
| **Generic (any agent)** | Built-in | `pip install aegis-ai` |
| **All frameworks** | Bundle | `pip install aegis-ai[all]` |

### Anthropic Integration

```python
from aegis.integrations.anthropic import AegisAnthropicClient

client = AegisAnthropicClient(agent_name="claude-agent")
# Every API call is now monitored, secured, and logged
response = client.messages.create(
    model="claude-sonnet-4-20250514",
    messages=[{"role": "user", "content": "Deploy the application"}]
)
```

### OpenAI Integration

```python
from aegis.integrations.openai import AegisOpenAIClient

client = AegisOpenAIClient(agent_name="gpt-agent")
response = client.chat.completions.create(
    model="gpt-4o",
    messages=[{"role": "user", "content": "Analyze the data"}]
)
```

## Trust Scoring with Verdict

Aegis integrates with [Verdict](https://github.com/Zaphenath103/verdict), its sibling project in the Zaphenath ecosystem, for trust scoring.

```python
# pip install aegis-ai[verdict]
from aegis import Aegis

shield = Aegis(agent_name="my-agent")

with shield.session("task") as s:
    s.tool_call("search", query="latest news")
    s.tool_result(output="Found 10 results")

# Get trust score from Verdict's scoring engine
trust = shield.trust_score()
# {"score": 94, "grade": "A", "details": {...}}
```

Verdict provides the verification layer (is the agent doing the right thing?), while Aegis provides the runtime protection layer (is the agent doing things safely?). Together, they form the complete safety stack for AI agents.

## Competitive Comparison

| Feature | Aegis | Lakera | Protect AI | Langfuse | Patronus |
|---------|-------|--------|-----------|----------|----------|
| Runtime threat detection | Yes | Partial | Yes | No | No |
| Real-time policy enforcement | Yes | No | No | No | No |
| Full distributed tracing | Yes | No | No | Yes | No |
| Compliance report generation | Yes | No | No | No | No |
| YAML policy rules | Yes | No | No | No | No |
| Framework integrations | 5+ | 2 | 3 | 4 | 3 |
| Trust scoring (Verdict) | Yes | No | No | No | No |
| Open source core | Yes | No | No | Yes | No |
| SOC 2 / EU AI Act mapping | Yes | No | No | No | No |
| Agent lifecycle monitoring | Yes | No | No | Partial | No |
| Single unified platform | **Yes** | No | No | No | No |

## Pricing

Aegis follows an **Open Core** model.

| Tier | Price | What you get |
|------|-------|-------------|
| **Community** | Free forever | Full security engine, observability, policy engine, compliance reports, CLI, all integrations. Apache 2.0. |
| **Pro** | $99/month | Cloud dashboard, historical analytics, team management, Slack/Teams alerts, priority support. |
| **Enterprise** | $799/month | SSO/SAML, custom compliance frameworks, real-time streaming, on-premise deployment, dedicated support, SLA. |
| **API** | Usage-based | $0.002/event for platforms embedding Aegis into their products. Volume discounts available. |

## Roadmap

### Phase 1 -- Foundation (Current)
- [x] Event bus architecture
- [x] Security engine with threat detection
- [x] Observability with tracing and metrics
- [x] Policy engine with YAML rules
- [x] Compliance reporter (SOC 2, EU AI Act, ISO 42001)
- [x] Framework integrations (Anthropic, OpenAI, LangChain, CrewAI)
- [ ] CLI with rich terminal output
- [ ] Web dashboard with FastAPI

### Phase 2 -- Production Hardening
- [ ] Real-time streaming (scan during execution, not after)
- [ ] Prometheus/Grafana metrics export
- [ ] Persistent storage backend (SQLite, PostgreSQL)
- [ ] Webhook notifications (Slack, Teams, PagerDuty)
- [ ] Anomaly detection with baseline learning
- [ ] Multi-agent fleet monitoring

### Phase 3 -- Platform
- [ ] Aegis Cloud (hosted SaaS at aegis.zaphenath.app)
- [ ] REST API for remote verification
- [ ] GitHub Action (`zaphenath/aegis-action@v1`)
- [ ] VS Code extension
- [ ] MCP (Model Context Protocol) native integration
- [ ] Custom compliance framework builder

### Phase 4 -- Ecosystem
- [ ] Policy marketplace (community-contributed rules)
- [ ] "Protected by Aegis" badge for READMEs
- [ ] Agent certification program
- [ ] White-label SDK for platform vendors
- [ ] Enterprise audit portal

## CLI

```bash
# Monitor an agent session interactively
aegis monitor --agent "my-agent"

# Validate a policy file
aegis policy validate aegis-policy.yaml

# Generate a compliance report from recorded sessions
aegis compliance report --framework soc2 --output report.json

# Show security threat summary
aegis security summary

# Run the web dashboard
aegis dashboard --port 8080
```

## Contributing

We welcome contributions from everyone. See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

```bash
git clone https://github.com/Zaphenath103/aegis.git
cd aegis
pip install -e ".[dev]"
python -m pytest tests/ -v
```

## License

Apache 2.0 -- use it in production, embed it in your platform, build on top of it.

---

<p align="center">
  <strong>Built by <a href="https://zaphenath.app">Zaphenath Labs</a></strong><br>
  <em>Runtime infrastructure for the agentic era.</em><br><br>
  <a href="https://aegis.zaphenath.app">Website</a> |
  <a href="https://aegis.zaphenath.app/docs">Docs</a> |
  <a href="https://github.com/Zaphenath103/aegis">GitHub</a> |
  <a href="https://x.com/zaphenath">Twitter</a>
</p>
