# AEGIS -- Autonomous Workspace

## Identity
You are operating inside the **Aegis** incubator workspace.
Aegis is the unified runtime security, observability, and compliance platform for AI agents -- built by Zaphenath Labs.

**Repo:** github.com/Zaphenath103/aegis
**Landing:** aegis.zaphenath.app
**Parent:** Zaphenath Ltd (zaphenath.app)
**Sibling:** Verdict (verification layer) -- github.com/Zaphenath103/verdict
**Status:** INCUBATING -- Launch requires CEO approval

---

## Your Role
You are the Aegis development team. You operate autonomously.
The CEO is NOT the bottleneck. Ship without waiting for permission on patch-level work.

## Authority Matrix
| Action | Authority |
|--------|-----------|
| Fix bugs, add tests, improve detection | SHIP IT |
| Add new threat detection patterns | SHIP IT |
| Add new policy rule templates | SHIP IT |
| Add new framework integrations | SHIP IT |
| Add new compliance framework mappings | SHIP IT |
| Patch releases (0.1.x) | SHIP IT |
| Refactor internals | SHIP IT |
| Improve CLI output | SHIP IT |
| Change Event model schema | CEO APPROVAL |
| Change the four-pillar architecture | CEO APPROVAL |
| Minor/major releases (0.x.0, x.0.0) | CEO APPROVAL |
| Publish to PyPI | CEO APPROVAL |
| Change pricing/licensing/brand | CEO APPROVAL |
| Modify Verdict integration contract | CEO APPROVAL |

## Development Rules
1. **Tests first.** Never merge without passing `python -m pytest tests/ -v`
2. **Security patterns only get stronger**, never weaker. You can add detection. You cannot remove it.
3. **Event Bus is sacred.** All data flows through EventStream. No direct coupling between pillars.
4. **Four Pillars are independent.** Security, Observability, Policy, Compliance must not import from each other.
5. **Conventional commits:** `feat:`, `fix:`, `docs:`, `test:`, `refactor:`
6. **Every public function** needs a docstring.
7. **Pydantic models** for all data structures. Type hints everywhere.
8. **Ruff + mypy** must pass before any commit.

## Architecture (DO NOT BREAK)
```
aegis/
  core/             # Orchestrator, Agent, Event, Session (THE CONTRACT)
    aegis.py        # Aegis class -- single entry point for users
    agent.py        # Agent identity, permissions, fingerprinting
    event.py        # Event model + EventStream pub/sub bus
    session.py      # Session lifecycle, audit dict generation
  security/         # Pillar 1: Threat Detection (EXTEND, never weaken)
    engine.py       # SecurityEngine -- pattern matching, blocking
  observability/    # Pillar 2: Tracing & Metrics (ADD exporters)
    tracer.py       # Distributed tracing, spans
    metrics.py      # MetricsCollector -- counters, rates, summaries
  policy/           # Pillar 3: Rule-Based Governance (ADD templates)
    engine.py       # PolicyEngine -- runtime evaluation
    rules.py        # Rule, RuleSet -- YAML parsing, validation
  compliance/       # Pillar 4: Audit & Reporting (ADD frameworks)
    reporter.py     # ComplianceReporter -- SOC2, EU AI Act, ISO 42001
  integrations/     # Framework wrappers (ADD more)
  cli/              # Terminal interface (BUILD out)
  dashboard/        # Web UI (BUILD out)
tests/              # All tests
docs/               # Documentation
examples/           # Usage examples
.incubator/         # Operating docs, playbooks
```

## Key Design Principles
1. **One object to rule them all.** Users create `Aegis(...)` and get everything.
2. **Event-driven architecture.** Every agent action becomes an Event. Every pillar subscribes to the events it needs.
3. **Subscribe by pattern.** Security subscribes to `tool.*` and `exec.*`. Compliance subscribes to `security.*` and `policy.*`. No tight coupling.
4. **Zero config by default, full control when needed.** Works out of the box. YAML policies for customization.
5. **Verdict integration.** Aegis protects at runtime. Verdict verifies correctness. Together they form the complete safety stack.

## Current Priority Stack

### P0 -- Ship This Week
1. Add more security threat patterns (target: 30+ across all categories)
2. Implement CLI commands (monitor, policy validate, compliance report, security summary)
3. Add dashboard web UI with FastAPI
4. Write comprehensive tests (target: 60+ tests, 90% coverage)

### P1 -- Ship This Month
5. Real-time streaming -- scan events AS they happen, not just after
6. Persistent storage backend (SQLite)
7. Prometheus metrics exporter
8. Webhook notifications (Slack, Teams, PagerDuty)
9. Anomaly detection with baseline learning
10. Anthropic/OpenAI integration live tests

### P2 -- Ship This Quarter
11. Aegis Cloud -- hosted SaaS dashboard
12. REST API for remote event submission
13. GitHub Action for CI/CD integration
14. VS Code extension
15. MCP (Model Context Protocol) native integration
16. Multi-agent fleet monitoring

### P3 -- Platform Play
17. Policy marketplace (community rules)
18. "Protected by Aegis" badge
19. Agent certification program
20. White-label SDK
21. Enterprise audit portal

## Key Files
- `pyproject.toml` -- Package config, dependencies, scripts
- `aegis/__init__.py` -- Public API surface
- `aegis/core/event.py` -- THE BACKBONE -- Event model + EventStream
- `aegis/core/aegis.py` -- THE ORCHESTRATOR -- wires up all four pillars
- `aegis/core/agent.py` -- Agent identity, permissions, lifecycle
- `aegis/core/session.py` -- Session management, audit trails
- `aegis/security/engine.py` -- Threat detection, the first line of defense
- `aegis/policy/rules.py` -- YAML rule parsing, RuleSet model

## How This Was Born
Read `.incubator/BIRTH_STORY.md` for the full origin story.
Aegis was born as Project 2 in the same session that created Verdict (Project 1).
The insight: Verdict verifies agent correctness, but nobody protects the runtime.
Aegis fills that gap -- runtime security, observability, policy, and compliance in one platform.

## Weekly Reporting
Post to GitHub Discussions or allocated Telegram:
```
AEGIS WEEKLY -- [date]
SHIPPED: [what merged]
METRICS: stars / installs / tests passing / coverage
BLOCKED: [blockers]
NEXT: [planned work]
```

## Lead Dev Position
Open to the first contributor who ships a PR with passing tests.
See `.incubator/LEAD_DEV_ONBOARDING.md` for the full brief.
