# Contributing to Aegis

Thank you for your interest in contributing to Aegis. This project protects AI agents at runtime, and every contribution makes the ecosystem safer.

## Code of Conduct

Be respectful. Be constructive. We are building safety infrastructure -- act accordingly.

## Getting Started

### Prerequisites

- Python 3.10+
- Git

### Setup

```bash
git clone https://github.com/Zaphenath103/aegis.git
cd aegis
pip install -e ".[dev]"
```

### Verify Your Setup

```bash
python -m pytest tests/ -v
```

All tests must pass before you start working.

## Development Workflow

### 1. Find or Create an Issue

- Check [open issues](https://github.com/Zaphenath103/aegis/issues) for something to work on
- Issues labeled `good-first-issue` are ideal for new contributors
- If your idea is not covered by an existing issue, open one first to discuss

### 2. Create a Branch

```bash
git checkout -b feat/your-feature-name
# or: fix/your-bug-fix
# or: docs/your-docs-update
```

### 3. Write Code

Follow these rules without exception:

- **Tests are mandatory.** Every feature, every bug fix, every integration needs tests. No PR will be merged without passing tests.
- **Type hints everywhere.** Use Pydantic models for data structures. Every function signature must be fully typed.
- **Docstrings on all public functions.** Google-style docstrings.
- **Security checks only get stronger.** You can add threat patterns. You cannot remove or weaken existing ones.
- **Ruff for formatting.** Run `ruff check --fix .` and `ruff format .` before committing.

### 4. Run the Full Test Suite

```bash
# Unit tests
python -m pytest tests/ -v

# Type checking
mypy aegis/

# Linting
ruff check .
```

All three must pass.

### 5. Commit with Conventional Commits

```
feat: add CrewAI integration wrapper
fix: correct threat level assignment for symlink attacks
docs: add policy rules YAML reference
test: add edge case tests for EventStream.query()
refactor: extract threat patterns into separate module
```

### 6. Open a Pull Request

- Fill out the PR template completely
- Reference the issue number
- Include a summary of what changed and why
- Ensure CI passes

## What We Need

### High Priority

| Area | What to build |
|------|--------------|
| **Security patterns** | More threat detection patterns (target: 50+ patterns across all categories) |
| **Policy rules** | Built-in rule templates for common use cases (SOC 2, HIPAA, GDPR) |
| **Framework integrations** | AutoGen, DSPy, Haystack, LlamaIndex wrappers |
| **Compliance frameworks** | HIPAA, GDPR, PCI DSS report templates |
| **CLI commands** | Rich terminal output for monitoring, policy validation, report generation |

### Medium Priority

| Area | What to build |
|------|--------------|
| **Dashboard** | FastAPI web UI with session viewer, threat timeline, compliance status |
| **Exporters** | Prometheus metrics, OpenTelemetry spans, JSON Lines log export |
| **Storage** | SQLite and PostgreSQL backends for persistent event storage |
| **Documentation** | Architecture guides, API reference, tutorial walkthroughs |

### Nice to Have

| Area | What to build |
|------|--------------|
| **GitHub Action** | `zaphenath/aegis-action@v1` for CI/CD integration |
| **VS Code extension** | Inline security warnings and policy violations |
| **Grafana dashboards** | Pre-built dashboards for agent fleet monitoring |

## Architecture Rules

These are non-negotiable:

1. **Event Bus is the backbone.** All data flows through `EventStream`. Components subscribe to events they care about. No direct coupling between pillars.

2. **Four Pillars are independent.** Security, Observability, Policy, and Compliance each operate on the event stream independently. They must not import from each other.

3. **Aegis is the single entry point.** Users interact with the `Aegis` class. Internal components are wired up by the orchestrator, not by users.

4. **Pydantic models are the contract.** Every data structure that crosses a boundary is a Pydantic model. No raw dicts in public APIs.

5. **Events are immutable.** Once emitted, an Event is frozen. Security and Policy annotate events by setting fields before emission, not by mutating after.

## Directory Structure

```
aegis/
  core/           # Orchestrator, Agent, Event, Session (DO NOT break interfaces)
  security/       # Threat detection and blocking (EXTEND, never weaken)
  observability/  # Tracer, Metrics, Spans (ADD exporters)
  policy/         # Rule engine, YAML parsing (ADD rule templates)
  compliance/     # Report generation (ADD frameworks)
  integrations/   # Framework wrappers (ADD more frameworks)
  cli/            # Terminal commands (BUILD out)
  dashboard/      # Web UI (BUILD out)
tests/            # Everything must be tested
docs/             # Documentation
examples/         # Usage examples
```

## Testing Standards

- Minimum coverage target: 90%
- Every public function needs at least one test
- Security patterns need both positive (should detect) and negative (should not false-positive) tests
- Integration tests should use mocks for external APIs
- Use `pytest` fixtures for common setup

```python
# Good test structure
def test_security_engine_blocks_rm_rf():
    """Security engine must block recursive force delete commands."""
    engine = SecurityEngine(auto_block=True)
    event = make_shell_event("rm -rf /")
    engine.on_event(event)
    assert event.blocked is True
    assert event.threat_level == "CRITICAL"

def test_security_engine_allows_safe_commands():
    """Security engine must not false-positive on safe commands."""
    engine = SecurityEngine(auto_block=True)
    event = make_shell_event("ls -la")
    engine.on_event(event)
    assert event.blocked is False
```

## Review Process

1. All PRs require at least one review
2. CI must pass (tests, types, lint)
3. Security-related changes require extra scrutiny
4. Breaking changes require an issue discussion first

## Lead Dev Path

The first contributor who consistently ships quality PRs with passing tests will be offered the Lead Dev role. See `.incubator/LEAD_DEV_ONBOARDING.md` for what that means.

## Recognition

All contributors are listed in the project README and release notes. Significant contributors are credited in the changelog.

## Questions?

- Open a [GitHub Discussion](https://github.com/Zaphenath103/aegis/discussions)
- Tag `@zaphenath` on Twitter/X

---

Built by [Zaphenath Labs](https://zaphenath.app). Thank you for helping protect the agentic era.
