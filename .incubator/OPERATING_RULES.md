# AEGIS INCUBATOR -- Operating Rules

## Status: INCUBATING
**Incubator Entry Date:** 2026-04-02
**Launch Approval Required From:** CEO of Zaphenath
**Sibling Product:** Verdict (Project 1, also incubating)
**Target Market Entry:** Before EU AI Act enforcement (August 2026)

---

## Workspace Rules

### 1. Autonomy
- Aegis operates in its own workspace at `ZAPHENATH/aegis/`
- Has its own git repo: `github.com/Zaphenath103/aegis`
- Has its own landing page: `aegis.zaphenath.app`
- Reports to Zaphenath HQ or allocated Telegram channel
- Operates independently from Verdict (separate repo, separate releases)
- Shares the Zaphenath parent brand and organizational structure

### 2. Development Rules
- All code must pass the full test suite before merge
- Every PR requires: tests, type checking (mypy), linting (ruff), and docstrings
- Security patterns must never be weakened -- only strengthened
- Event model (Event, EventType, EventStream) changes require CEO approval
- Four-pillar architecture changes require CEO approval
- New integrations must include at least 3 tests
- Pydantic models for all data structures that cross boundaries
- Type hints on every function signature

### 3. Release Process
- **Patch releases (0.1.x):** Lead Dev can ship autonomously
- **Minor releases (0.x.0):** Requires incubator review
- **Major releases (1.0.0):** Requires CEO approval (launch date)
- PyPI publishing requires CEO sign-off
- Every release must include: changelog entry, updated version in pyproject.toml, passing CI

### 4. Reporting
- Weekly brief to Zaphenath HQ (Telegram or allocated channel)
- Brief format: What shipped / What's blocked / Top threat patterns of the week
- GitHub Issues used for all task tracking
- Milestones mapped to roadmap phases

### 5. No Human Intervention Mode
- The incubator workspace is open for autonomous contribution
- Any developer (human or AI) can pick up open issues
- First successful PR with passing tests earns Lead Dev consideration
- All contributions must follow CONTRIBUTING.md

### 6. Brand Rules
- Aegis always credits Zaphenath Labs as parent brand
- Landing page footer must link to zaphenath.app
- README must include "Built by Zaphenath Labs"
- Social media posts must tag @zaphenath
- Aegis and Verdict must cross-reference each other in documentation
- The tagline is: "Runtime protection for AI agents. Security. Observability. Policy. Compliance."

### 7. Coordination with Verdict
- Aegis and Verdict are sibling products, not competitors
- Verdict = verification (did the agent do the right thing?)
- Aegis = runtime protection (is the agent doing things safely?)
- The `aegis-ai[verdict]` optional dependency enables trust scoring integration
- Shared architectural principles: Pydantic models, event-driven, Apache 2.0
- Marketing must position them as complementary, never overlapping

---

## Exit Criteria (Launch Readiness)

Aegis exits incubation when ALL of the following are met:

### Product Readiness
- [ ] All four pillars functional with comprehensive tests
- [ ] 30+ security threat detection patterns across all categories
- [ ] YAML policy rules with at least 5 built-in templates
- [ ] Compliance reports for SOC 2, EU AI Act, and ISO 42001
- [ ] CLI with all core commands (monitor, policy, compliance, security)
- [ ] Web dashboard deployed with session viewer

### Quality Gates
- [ ] 60+ tests, all passing
- [ ] 90%+ code coverage
- [ ] Zero `mypy --strict` errors
- [ ] Zero `ruff` warnings
- [ ] All public functions have docstrings

### Integration Readiness
- [ ] Anthropic integration tested with live API
- [ ] OpenAI integration tested with live API
- [ ] LangChain integration tested with real chains
- [ ] CrewAI integration tested with real crews
- [ ] Verdict integration tested end-to-end

### Market Readiness
- [ ] 100+ GitHub stars
- [ ] PyPI package published and installable (`pip install aegis-ai`)
- [ ] At least 2 real-world users running Aegis in production or CI/CD
- [ ] Landing page live at aegis.zaphenath.app
- [ ] Documentation site with quickstart, API reference, and guides

### CEO Approval
- [ ] CEO of Zaphenath reviews and approves launch date
- [ ] Pricing model confirmed
- [ ] Go-to-market plan approved

---

## Incubation Milestones

| Milestone | Target | Status |
|-----------|--------|--------|
| Core architecture shipped | Week 1 | DONE |
| Four pillars functional | Week 1 | DONE |
| 30+ security patterns | Week 2 | TODO |
| CLI + Dashboard | Week 2 | TODO |
| 60+ tests passing | Week 2 | TODO |
| PyPI publish | Week 3 | TODO |
| First external user | Week 4 | TODO |
| 100 GitHub stars | Month 2 | TODO |
| Launch (exit incubation) | Month 3 | TODO |
