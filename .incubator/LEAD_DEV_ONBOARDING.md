# AEGIS -- Lead Dev Onboarding & Next Moves Brief

## Welcome, Lead Dev

You have been selected because you demonstrated the ability to ship working code into this repo with no human intervention. This document is your operating manual.

---

## Your Authority

As Lead Dev, you can:
- Ship patch releases (0.1.x) autonomously
- Merge PRs that pass the full test suite, type checking, and linting
- Create GitHub Issues and assign them
- Make architectural decisions for components you own
- Add new threat detection patterns to the Security Engine
- Add new policy rule templates
- Add new compliance framework mappings
- Add new framework integrations
- Publish weekly briefs to the Telegram channel

You cannot (without CEO approval):
- Change the Event model schema (Event, EventType, EventStream)
- Change the four-pillar architecture
- Remove or weaken security patterns
- Ship minor/major releases (0.x.0, x.0.0)
- Publish to PyPI
- Modify brand/pricing/licensing
- Change the Verdict integration contract

---

## Architecture Quick Reference

```
aegis/
  core/               # THE CONTRACT (DO NOT break these interfaces)
    aegis.py          # Aegis class -- single entry point, wires up all pillars
    agent.py          # AgentIdentity, Agent, PermissionTier
    event.py          # Event (Pydantic), EventType (Enum), EventStream (pub/sub)
    session.py        # Session lifecycle, audit dict, token tracking
  security/           # PILLAR 1: Threat Detection (EXTEND, never weaken)
    engine.py         # SecurityEngine -- pattern matching, threat levels, blocking
  observability/      # PILLAR 2: Tracing & Metrics (ADD exporters)
    tracer.py         # Tracer -- distributed tracing, span management
    metrics.py        # MetricsCollector -- counters, rates, throughput
  policy/             # PILLAR 3: Rule-Based Governance (ADD templates)
    engine.py         # PolicyEngine -- runtime rule evaluation
    rules.py          # Rule, RuleSet -- YAML parsing, condition matching
  compliance/         # PILLAR 4: Audit & Reporting (ADD frameworks)
    reporter.py       # ComplianceReporter -- SOC 2, EU AI Act, ISO 42001
  integrations/       # Framework wrappers (ADD more frameworks)
  cli/                # Terminal commands (BUILD out)
  dashboard/          # Web UI (BUILD out)
tests/                # Everything must be tested
docs/                 # Documentation
examples/             # Usage examples
.incubator/           # You are here
```

### How the Pillars Connect

```
User creates Aegis(agent_name="x")
  |
  +-> Agent (identity, permissions, fingerprint)
  +-> EventStream (pub/sub bus)
  |     |
  |     +-> Tracer subscribes to ALL events
  |     +-> MetricsCollector subscribes to ALL events
  |     +-> SecurityEngine subscribes to tool.* and exec.*
  |     +-> PolicyEngine subscribes to tool.* and exec.*
  |     +-> ComplianceReporter subscribes to security.* and policy.*
  |
  +-> User calls shield.session("task") as context manager
        |
        +-> SessionContext provides fluent API:
              s.tool_call(), s.tool_result(), s.shell_exec(),
              s.file_read(), s.file_write(), s.http_request(),
              s.llm_request(), s.llm_response(), s.decision()
              |
              +-> Each method emits an Event to EventStream
              +-> All subscribers process the event
              +-> Security may set event.blocked = True
              +-> Policy may set event.policy_decision = "DENIED"
```

**Critical rule:** Pillars MUST NOT import from each other. Security does not know about Policy. Observability does not know about Compliance. They all communicate through the Event Bus only.

---

## Immediate Next Moves (Priority Order)

### P0 -- Ship This Week
1. **Add more security threat patterns** -- current detection is basic. Target: 30+ patterns covering command injection, data exfiltration, privilege escalation, credential exposure, prompt injection, filesystem abuse.
2. **Implement CLI commands** -- `aegis monitor`, `aegis policy validate`, `aegis compliance report`, `aegis security summary`. Use Click + Rich for terminal output.
3. **Build web dashboard** -- FastAPI app with session viewer, threat timeline, policy violation log, compliance status overview.
4. **Write comprehensive tests** -- target 60+ tests. Every public method needs a test. Security patterns need both positive (detect) and negative (no false positive) tests.

### P1 -- Ship This Month
5. **Real-time streaming** -- currently events are processed after emission. Add streaming mode where SecurityEngine can intercept and block events before they execute.
6. **Persistent storage** -- SQLite backend for event storage. Dashboard should query stored events, not just in-memory.
7. **Prometheus exporter** -- expose metrics in Prometheus format for Grafana dashboards.
8. **Webhook notifications** -- send alerts to Slack, Teams, PagerDuty when threats are detected or policies are violated.
9. **Anomaly detection** -- learn baseline behavior from normal sessions, flag deviations.
10. **Live API integration tests** -- test Anthropic and OpenAI integrations against real APIs.

### P2 -- Ship This Quarter
11. **Aegis Cloud** -- hosted SaaS version at aegis.zaphenath.app/cloud
12. **REST API** -- submit events remotely, query compliance reports via HTTP
13. **GitHub Action** -- `zaphenath/aegis-action@v1` for one-line CI/CD integration
14. **VS Code extension** -- inline security warnings and policy violations in the editor
15. **MCP integration** -- native Model Context Protocol tool call tracing
16. **Multi-agent fleet monitoring** -- monitor multiple agents from a single dashboard

### P3 -- Platform Play
17. **Policy marketplace** -- community-contributed policy rules with versioning
18. **"Protected by Aegis" badge** -- SVG badge for READMEs
19. **Agent certification program** -- "Aegis-Certified Agent" badge for frameworks that pass
20. **White-label SDK** -- let platforms embed Aegis under their brand
21. **Enterprise audit portal** -- read-only access for external auditors

---

## Code Standards

- **Tests:** Every feature needs tests. No exceptions. Target: 90%+ coverage.
- **Types:** Use Pydantic models for all data structures. Type hints on every function.
- **Docs:** Every public function needs a Google-style docstring.
- **Naming:** snake_case for Python. Descriptive names. No abbreviations.
- **Commits:** Conventional commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`)
- **Linting:** `ruff check .` and `ruff format .` must pass.
- **Type checking:** `mypy aegis/ --strict` must pass.
- **Security:** Patterns can be added, never removed. Detection only gets stronger.

---

## Key Relationships

### Verdict (Sibling Product)
- Repo: github.com/Zaphenath103/verdict
- Verdict verifies agent correctness (trust scoring, check categories)
- Aegis protects agent runtime (security, observability, policy, compliance)
- They complement each other. Never compete.
- `aegis-ai[verdict]` optional dependency enables trust score integration
- Coordinate releases when possible

### Zaphenath (Parent Company)
- Website: zaphenath.app
- Aegis is Product 2 in the Zaphenath pipeline
- All branding credits Zaphenath Labs
- Revenue flows to Zaphenath Ltd
- CEO has final authority on launches, pricing, brand

---

## How to Report

Weekly brief format (Telegram or GitHub Discussion):

```
AEGIS WEEKLY -- [date]

SHIPPED:
- [what was merged this week]

METRICS:
- GitHub stars: X
- pip installs: X
- Tests: X/X passing
- Coverage: X%
- Threat patterns: X
- Policy templates: X

BLOCKED:
- [any blockers]

NEXT:
- [what's planned for next week]
```

---

## The Mission

Aegis becomes the industry standard runtime protection platform for AI agents. Every agent deployment runs Aegis for security, observability, policy enforcement, and compliance evidence. When auditors ask "how do you monitor your agents?" the answer is "Aegis."

Verdict verifies. Aegis protects. Zaphenath owns the safety stack.

Ship fast. Ship safe. The agentic era needs us.

-- Zaphenath HQ
