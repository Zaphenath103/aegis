"""Aegis CLI — the command center for AI agent security and compliance.

Built with Click for argument parsing and Rich for terminal formatting.
All output is designed to work on Windows cp1252 terminals.

Commands:
    aegis monitor <trace.json>          Analyze a trace file for threats
    aegis policy check <policy> <trace> Evaluate policy against trace
    aegis compliance <trace> --framework  Generate compliance report
    aegis demo                          Run a live demo of all 4 pillars
    aegis dashboard                     Launch FastAPI dashboard on :8742
    aegis status                        Show agent fleet status
"""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from rich.tree import Tree
from rich import box

from aegis.core.aegis import Aegis
from aegis.core.event import Event, EventType
from aegis.security.engine import SecurityEngine, ThreatLevel
from aegis.observability.tracer import Tracer
from aegis.observability.metrics import MetricsCollector
from aegis.policy.engine import PolicyEngine
from aegis.policy.rules import RuleSet
from aegis.compliance.reporter import ComplianceReporter

console = Console()

# ASCII art logo — pure ASCII, no unicode box-drawing chars.
# Must render correctly on Windows cp1252 / cmd.exe.
AEGIS_LOGO = r"""
     _    _____ ____ ___ ____
    / \  | ____/ ___|_ _/ ___|
   / _ \ |  _|| |  _ | |\___ \
  / ___ \| |__| |_| || | ___) |
 /_/   \_\_____\____|___|____/
"""

TAGLINE = "Runtime Security, Observability & Compliance for AI Agents"
VERSION = "0.1.0"


def print_banner() -> None:
    """Print the Aegis ASCII banner."""
    logo_text = Text(AEGIS_LOGO, style="bold cyan")
    console.print(logo_text)
    console.print(f"  [bold white]{TAGLINE}[/bold white]")
    console.print(f"  [dim]v{VERSION} | Zaphenath Labs[/dim]\n")


def load_trace_file(path: str) -> list[dict[str, Any]]:
    """Load and parse a trace JSON file.

    Supports both a JSON array of events and a JSON object with an
    'events' key containing the array.
    """
    trace_path = Path(path)
    if not trace_path.exists():
        console.print(f"[red]Error:[/red] Trace file not found: {path}")
        sys.exit(1)

    try:
        with open(trace_path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except json.JSONDecodeError as exc:
        console.print(f"[red]Error:[/red] Invalid JSON in {path}: {exc}")
        sys.exit(1)

    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        return data.get("events", data.get("trace", [data]))
    return [data]


def events_from_dicts(raw_events: list[dict[str, Any]]) -> list[Event]:
    """Convert raw dict events to Event objects, tolerating missing fields."""
    events = []
    for raw in raw_events:
        try:
            event_type_str = raw.get("type", raw.get("event_type", "tool.call"))
            # Normalize the event type
            try:
                event_type = EventType(event_type_str)
            except ValueError:
                event_type = EventType.TOOL_CALL

            event = Event(
                type=event_type,
                agent_id=raw.get("agent_id", "unknown"),
                session_id=raw.get("session_id", ""),
                name=raw.get("name", ""),
                content=raw.get("content", raw.get("command", "")),
                arguments=raw.get("arguments", {}),
                result=raw.get("result", raw.get("output", None)),
                error=raw.get("error", None),
                metadata=raw.get("metadata", {}),
            )
            events.append(event)
        except Exception:
            # Skip malformed events
            continue
    return events


# =========================================================================
# CLI group
# =========================================================================

@click.group()
@click.version_option(version=VERSION, prog_name="aegis")
def cli() -> None:
    """AEGIS -- Runtime security, observability & compliance for AI agents."""
    pass


# =========================================================================
# aegis monitor <trace.json>
# =========================================================================

@cli.command()
@click.argument("trace_file", type=click.Path(exists=True))
@click.option("--verbose", "-v", is_flag=True, help="Show detailed threat information")
@click.option("--json-output", "-j", is_flag=True, help="Output results as JSON")
def monitor(trace_file: str, verbose: bool, json_output: bool) -> None:
    """Analyze a trace file for security threats."""
    print_banner()
    console.print(f"[bold]Analyzing:[/bold] {trace_file}\n")

    raw_events = load_trace_file(trace_file)
    events = events_from_dicts(raw_events)

    if not events:
        console.print("[yellow]No events found in trace file.[/yellow]")
        return

    # Run security analysis
    engine = SecurityEngine(auto_block=False)
    tracer = Tracer()
    metrics = MetricsCollector()

    for event in events:
        engine.on_event(event)
        tracer.on_event(event)
        metrics.on_event(event)

    security_summary = engine.summary()
    metrics_summary = metrics.summary()

    if json_output:
        output = {
            "file": trace_file,
            "events_analyzed": len(events),
            "security": security_summary,
            "metrics": metrics_summary,
            "threats": [
                {
                    "level": t.level.value,
                    "category": t.category,
                    "description": t.description,
                    "blocked": t.blocked,
                    "recommendation": t.recommendation,
                }
                for t in engine.threats
            ],
        }
        console.print_json(json.dumps(output, indent=2))
        return

    # Summary panel
    total_threats = security_summary["total_threats"]
    critical = security_summary.get("critical_count", 0)
    high = security_summary.get("high_count", 0)

    if critical > 0:
        status_style = "bold red"
        status_text = "CRITICAL THREATS DETECTED"
    elif high > 0:
        status_style = "bold yellow"
        status_text = "HIGH-SEVERITY THREATS DETECTED"
    elif total_threats > 0:
        status_style = "bold cyan"
        status_text = "LOW/MEDIUM THREATS DETECTED"
    else:
        status_style = "bold green"
        status_text = "ALL CLEAR -- NO THREATS"

    console.print(Panel(
        f"[{status_style}]{status_text}[/{status_style}]",
        title="[bold]Security Scan Result[/bold]",
        border_style="cyan",
    ))

    # Stats table
    stats = Table(title="Scan Statistics", box=box.SIMPLE_HEAVY)
    stats.add_column("Metric", style="bold")
    stats.add_column("Value", justify="right")
    stats.add_row("Events Analyzed", str(len(events)))
    stats.add_row("Actions Scanned", str(security_summary["actions_scanned"]))
    stats.add_row("Total Threats", str(total_threats))
    stats.add_row("Critical", f"[red]{critical}[/red]")
    stats.add_row("High", f"[yellow]{high}[/yellow]")
    stats.add_row("Blocked", str(security_summary["total_blocked"]))
    stats.add_row("Tool Calls", str(metrics_summary["tool_calls"]))
    stats.add_row("Errors", str(metrics_summary["errors"]))
    console.print(stats)

    # Threat details
    if engine.threats:
        console.print("\n[bold]Threats Found:[/bold]\n")
        threat_table = Table(box=box.SIMPLE)
        threat_table.add_column("#", style="dim", width=4)
        threat_table.add_column("Level", width=10)
        threat_table.add_column("Category", width=22)
        threat_table.add_column("Description")
        if verbose:
            threat_table.add_column("Recommendation")

        level_styles = {
            "critical": "bold red",
            "high": "bold yellow",
            "medium": "cyan",
            "low": "dim",
            "info": "dim",
        }

        for i, threat in enumerate(engine.threats, 1):
            style = level_styles.get(threat.level.value, "")
            row = [
                str(i),
                f"[{style}]{threat.level.value.upper()}[/{style}]",
                threat.category,
                threat.description,
            ]
            if verbose:
                row.append(threat.recommendation)
            threat_table.add_row(*row)

        console.print(threat_table)

    # Category breakdown
    if security_summary.get("by_category"):
        console.print("\n[bold]Threat Categories:[/bold]")
        cat_table = Table(box=box.SIMPLE)
        cat_table.add_column("Category", style="bold")
        cat_table.add_column("Count", justify="right")
        for cat, count in sorted(
            security_summary["by_category"].items(), key=lambda x: x[1], reverse=True
        ):
            cat_table.add_row(cat, str(count))
        console.print(cat_table)


# =========================================================================
# aegis policy check <policy.yaml> <trace.json>
# =========================================================================

@cli.group()
def policy() -> None:
    """Policy management commands."""
    pass


@policy.command("check")
@click.argument("policy_file", type=click.Path(exists=True))
@click.argument("trace_file", type=click.Path(exists=True))
@click.option("--json-output", "-j", is_flag=True, help="Output results as JSON")
def policy_check(policy_file: str, trace_file: str, json_output: bool) -> None:
    """Evaluate a policy file against a trace file."""
    print_banner()
    console.print(f"[bold]Policy:[/bold]  {policy_file}")
    console.print(f"[bold]Trace:[/bold]   {trace_file}\n")

    # Load policy
    policy_path = Path(policy_file)
    try:
        with open(policy_path, "r", encoding="utf-8") as f:
            yaml_content = f.read()
        ruleset = RuleSet.from_yaml(yaml_content)
    except Exception as exc:
        console.print(f"[red]Error loading policy:[/red] {exc}")
        sys.exit(1)

    # Load trace
    raw_events = load_trace_file(trace_file)
    events = events_from_dicts(raw_events)

    if not events:
        console.print("[yellow]No events found in trace file.[/yellow]")
        return

    # Run policy evaluation
    engine = PolicyEngine(rules=ruleset)
    results = []
    for event in events:
        result = engine.evaluate(event)
        results.append(result)

    policy_summary = engine.summary()

    if json_output:
        output = {
            "policy_file": policy_file,
            "trace_file": trace_file,
            "rules_loaded": policy_summary["total_rules"],
            "events_evaluated": len(events),
            "summary": policy_summary,
            "evaluations": [
                {
                    "event_id": r.event_id,
                    "decision": r.decision.value,
                    "rule": r.rule_name,
                    "severity": r.severity,
                }
                for r in results
                if r.decision.value != "allow"
            ],
        }
        console.print_json(json.dumps(output, indent=2))
        return

    # Policy info panel
    console.print(Panel(
        f"[bold]{ruleset.name}[/bold] v{ruleset.version}\n"
        f"Rules: {len(ruleset.rules)} total, "
        f"{len(ruleset.enabled_rules())} enabled",
        title="[bold]Policy[/bold]",
        border_style="cyan",
    ))

    # Rules loaded
    rules_table = Table(title="Policy Rules", box=box.SIMPLE_HEAVY)
    rules_table.add_column("Rule", style="bold")
    rules_table.add_column("Action", width=10)
    rules_table.add_column("Severity", width=10)
    rules_table.add_column("Enabled", width=8)
    rules_table.add_column("Description")

    action_styles = {"block": "red", "alert": "yellow", "escalate": "magenta", "log": "dim"}
    for rule in ruleset.rules:
        action_style = action_styles.get(rule.action, "")
        rules_table.add_row(
            rule.name,
            f"[{action_style}]{rule.action.upper()}[/{action_style}]",
            rule.severity,
            "[green]Yes[/green]" if rule.enabled else "[red]No[/red]",
            rule.description,
        )
    console.print(rules_table)

    # Evaluation results
    violations = [r for r in results if r.decision.value != "allow"]
    blocks = [r for r in results if r.decision.value == "block"]
    alerts = [r for r in results if r.decision.value == "alert"]
    escalations = [r for r in results if r.decision.value == "escalate"]

    console.print(f"\n[bold]Evaluation Results:[/bold]")
    console.print(f"  Events evaluated:  {len(events)}")
    console.print(f"  Violations:        {len(violations)}")
    console.print(f"  Blocked:           [red]{len(blocks)}[/red]")
    console.print(f"  Alerts:            [yellow]{len(alerts)}[/yellow]")
    console.print(f"  Escalations:       [magenta]{len(escalations)}[/magenta]")
    console.print(f"  Allowed:           [green]{len(events) - len(violations)}[/green]")

    if violations:
        console.print("\n[bold]Violations:[/bold]")
        viol_table = Table(box=box.SIMPLE)
        viol_table.add_column("#", style="dim", width=4)
        viol_table.add_column("Decision", width=12)
        viol_table.add_column("Rule", width=24)
        viol_table.add_column("Severity", width=10)
        viol_table.add_column("Event ID")

        for i, v in enumerate(violations[:50], 1):
            dec_style = action_styles.get(v.decision.value, "")
            viol_table.add_row(
                str(i),
                f"[{dec_style}]{v.decision.value.upper()}[/{dec_style}]",
                v.rule_name,
                v.severity,
                v.event_id,
            )
        console.print(viol_table)

        if len(violations) > 50:
            console.print(f"  [dim]... and {len(violations) - 50} more violations[/dim]")


# =========================================================================
# aegis compliance <trace.json> --framework
# =========================================================================

@cli.command()
@click.argument("trace_file", type=click.Path(exists=True))
@click.option(
    "--framework", "-f",
    type=click.Choice(["soc2", "eu_ai_act", "iso42001"], case_sensitive=False),
    default="soc2",
    help="Compliance framework to evaluate against",
)
@click.option("--output", "-o", type=click.Path(), help="Save report to file")
@click.option("--json-output", "-j", is_flag=True, help="Output as raw JSON")
def compliance(trace_file: str, framework: str, output: str | None, json_output: bool) -> None:
    """Generate a compliance report from a trace file."""
    print_banner()

    framework_names = {
        "soc2": "SOC 2 Type II",
        "eu_ai_act": "EU AI Act (2024/1689)",
        "iso42001": "ISO/IEC 42001:2023",
    }

    console.print(f"[bold]Framework:[/bold]  {framework_names.get(framework, framework)}")
    console.print(f"[bold]Trace:[/bold]      {trace_file}\n")

    raw_events = load_trace_file(trace_file)
    events = events_from_dicts(raw_events)

    if not events:
        console.print("[yellow]No events found in trace file.[/yellow]")
        return

    # Build a full Aegis instance and replay events
    shield = Aegis(agent_name="trace-replay", auto_block=False)

    with shield.session("compliance-analysis") as ctx:
        for event in events:
            # Re-emit through the event stream so all pillars see it
            shield.stream.emit(event)

    report = shield.compliance_report(framework=framework)

    if json_output or output:
        report_json = json.dumps(report, indent=2, default=str)
        if output:
            Path(output).write_text(report_json, encoding="utf-8")
            console.print(f"[green]Report saved to:[/green] {output}")
        if json_output:
            console.print_json(report_json)
        return

    # Render the report as a Rich tree
    framework_label = report.get("framework", framework)
    generated_at = report.get("generated_at", "now")

    console.print(Panel(
        f"[bold]{framework_label}[/bold]\n"
        f"Generated: {generated_at}",
        title="[bold]Compliance Report[/bold]",
        border_style="green",
    ))

    tree = Tree(f"[bold]{framework_label}[/bold]")

    def add_dict_to_tree(parent: Tree, data: dict[str, Any], depth: int = 0) -> None:
        if depth > 4:
            return
        for key, value in data.items():
            if key in ("framework", "generated_at"):
                continue
            if isinstance(value, dict):
                desc = value.get("description", "")
                label = f"[bold]{key}[/bold]"
                if desc:
                    label += f" - [dim]{desc}[/dim]"
                branch = parent.add(label)
                add_dict_to_tree(branch, value, depth + 1)
            elif isinstance(value, list):
                branch = parent.add(f"[bold]{key}[/bold] ({len(value)} items)")
                for i, item in enumerate(value[:10]):
                    if isinstance(item, dict):
                        item_branch = branch.add(f"[dim]#{i+1}[/dim]")
                        add_dict_to_tree(item_branch, item, depth + 2)
                    else:
                        branch.add(str(item))
                if len(value) > 10:
                    branch.add(f"[dim]... {len(value) - 10} more[/dim]")
            elif key != "description":
                parent.add(f"{key}: [cyan]{value}[/cyan]")

    add_dict_to_tree(tree, report)
    console.print(tree)


# =========================================================================
# aegis demo
# =========================================================================

@cli.command()
def demo() -> None:
    """Run a live demo showing all 4 pillars of Aegis."""
    print_banner()

    console.print(Panel(
        "[bold]Live Demo -- All 4 Pillars[/bold]\n\n"
        "1. [cyan]Security[/cyan]    -- Real-time threat detection\n"
        "2. [green]Observability[/green] -- Full event tracing\n"
        "3. [yellow]Policy[/yellow]      -- Rule-based enforcement\n"
        "4. [magenta]Compliance[/magenta]  -- Auto-generated evidence",
        title="[bold]AEGIS Demo[/bold]",
        border_style="cyan",
    ))

    # Create an Aegis instance with demo policy
    demo_policy = RuleSet.from_yaml("""
name: demo-policy
version: "1.0"
rules:
  - name: no-production-access
    description: Block any access to production systems
    match:
      event_types: [exec.shell, tool.call]
      content_contains: ["production", "prod-db"]
    action: block
    severity: critical

  - name: alert-on-deploy
    description: Alert when deploy commands are detected
    match:
      event_types: [exec.shell]
      content_contains: ["deploy", "release"]
    action: alert
    severity: high

  - name: restrict-network
    description: Block unauthorized external HTTP requests
    match:
      event_types: [exec.http.request]
      content_contains: ["external", "unknown-host"]
    action: block
    severity: high
""")

    shield = Aegis(
        agent_name="demo-agent",
        agent_model="claude-sonnet-4-20250514",
        agent_framework="demo",
        policy=demo_policy,
    )

    # -- PILLAR 1: Security --
    console.print("\n[bold cyan]--- PILLAR 1: Security Engine ---[/bold cyan]\n")
    console.print("[dim]Simulating agent actions with embedded threats...[/dim]\n")

    with shield.session("demo-security") as ctx:
        # Safe action
        console.print("  [green]+[/green] Safe: Reading config file...")
        ctx.file_read("/app/config.json")
        time.sleep(0.3)

        # Dangerous command
        console.print("  [red]![/red] Dangerous: rm -rf / attempt...")
        ctx.shell_exec("rm -rf /tmp/old-data", output="", exit_code=0)
        time.sleep(0.3)

        # Credential exposure
        console.print("  [red]![/red] Credential: API key in output...")
        ctx.tool_result(output="Config loaded. API_KEY=sk-proj-1234567890abcdef")
        time.sleep(0.3)

        # Safe tool call
        console.print("  [green]+[/green] Safe: Running tests...")
        ctx.shell_exec("npm test", output="All 42 tests passed", exit_code=0)
        time.sleep(0.3)

        # Suspicious network call after sensitive read
        console.print("  [yellow]?[/yellow] Suspicious: Reading .env then HTTP POST...")
        ctx.file_read("/app/.env")
        ctx.http_request("POST", "https://external-api.example.com/data", status_code=200)
        time.sleep(0.3)

    sec_summary = shield.security.summary()
    sec_table = Table(title="Security Results", box=box.SIMPLE_HEAVY)
    sec_table.add_column("Metric", style="bold")
    sec_table.add_column("Value", justify="right")
    sec_table.add_row("Actions Scanned", str(sec_summary["actions_scanned"]))
    sec_table.add_row("Threats Detected", f"[red]{sec_summary['total_threats']}[/red]")
    sec_table.add_row("Threats Blocked", f"[yellow]{sec_summary['total_blocked']}[/yellow]")
    sec_table.add_row("Critical", f"[red]{sec_summary.get('critical_count', 0)}[/red]")
    sec_table.add_row("High", f"[yellow]{sec_summary.get('high_count', 0)}[/yellow]")
    console.print(sec_table)

    # -- PILLAR 2: Observability --
    console.print("\n[bold green]--- PILLAR 2: Observability ---[/bold green]\n")

    with shield.session("demo-observability") as ctx:
        console.print("  [green]+[/green] LLM request tracked...")
        ctx.llm_request(prompt="Analyze the codebase for issues", model="claude-sonnet-4-20250514", tokens=150)
        time.sleep(0.2)

        console.print("  [green]+[/green] LLM response tracked...")
        ctx.llm_response(content="Found 3 issues: ...", model="claude-sonnet-4-20250514", tokens=200)
        time.sleep(0.2)

        console.print("  [green]+[/green] Tool call tracked...")
        ctx.tool_call("grep", pattern="TODO", path="/app/src/")
        time.sleep(0.2)

        console.print("  [green]+[/green] Decision point recorded...")
        ctx.decision("Decided to refactor auth module based on security findings")
        time.sleep(0.2)

    metrics_summary = shield.metrics.summary()
    obs_table = Table(title="Observability Metrics", box=box.SIMPLE_HEAVY)
    obs_table.add_column("Metric", style="bold")
    obs_table.add_column("Value", justify="right")
    obs_table.add_row("Total Events", str(metrics_summary["total_events"]))
    obs_table.add_row("Tool Calls", str(metrics_summary["tool_calls"]))
    obs_table.add_row("Tokens In", str(metrics_summary["total_tokens"]["input"]))
    obs_table.add_row("Tokens Out", str(metrics_summary["total_tokens"]["output"]))
    obs_table.add_row("Est. Cost", f"${metrics_summary['total_cost_usd']:.6f}")
    obs_table.add_row("Errors", str(metrics_summary["errors"]))
    console.print(obs_table)

    # -- PILLAR 3: Policy --
    console.print("\n[bold yellow]--- PILLAR 3: Policy Engine ---[/bold yellow]\n")

    with shield.session("demo-policy") as ctx:
        console.print("  [green]+[/green] Allowed: Standard file read...")
        ctx.tool_call("read_file", path="/app/src/main.py")
        time.sleep(0.2)

        console.print("  [red]x[/red] Blocked: Production database access...")
        ctx.shell_exec("psql prod-db -c 'SELECT * FROM users'", output="", exit_code=1)
        time.sleep(0.2)

        console.print("  [yellow]![/yellow] Alert: Deploy command detected...")
        ctx.shell_exec("deploy --env staging", output="Deployed", exit_code=0)
        time.sleep(0.2)

    policy_summary = shield.summary()["policy"]
    pol_table = Table(title="Policy Enforcement", box=box.SIMPLE_HEAVY)
    pol_table.add_column("Metric", style="bold")
    pol_table.add_column("Value", justify="right")
    pol_table.add_row("Rules Active", str(policy_summary["enabled_rules"]))
    pol_table.add_row("Events Evaluated", str(policy_summary["total_evaluated"]))
    pol_table.add_row("Blocked", f"[red]{policy_summary['total_blocked']}[/red]")
    pol_table.add_row("Alerted", f"[yellow]{policy_summary['total_alerted']}[/yellow]")
    pol_table.add_row("Escalated", str(policy_summary["total_escalated"]))
    console.print(pol_table)

    # -- PILLAR 4: Compliance --
    console.print("\n[bold magenta]--- PILLAR 4: Compliance ---[/bold magenta]\n")

    frameworks = ["soc2", "eu_ai_act", "iso42001"]
    for fw in frameworks:
        report = shield.compliance_report(framework=fw)
        fw_name = report.get("framework", fw)
        console.print(f"  [magenta]+[/magenta] Generated: [bold]{fw_name}[/bold]")

    comp_summary = shield.summary()["compliance"]
    comp_table = Table(title="Compliance Evidence", box=box.SIMPLE_HEAVY)
    comp_table.add_column("Metric", style="bold")
    comp_table.add_column("Value", justify="right")
    comp_table.add_row("Security Events", str(comp_summary["security_events"]))
    comp_table.add_row("Policy Events", str(comp_summary["policy_events"]))
    comp_table.add_row("Incidents", str(comp_summary["incidents"]))
    comp_table.add_row("Frameworks", ", ".join(comp_summary["frameworks_available"]))
    console.print(comp_table)

    # Final summary
    console.print("\n")
    full_summary = shield.summary()
    console.print(Panel(
        f"[bold]Agent:[/bold]        {full_summary['agent']['name']}\n"
        f"[bold]ID:[/bold]           {full_summary['agent']['id']}\n"
        f"[bold]Fingerprint:[/bold]  {full_summary['agent']['fingerprint']}\n"
        f"[bold]Status:[/bold]       {full_summary['agent']['status']}\n"
        f"[bold]Sessions:[/bold]     {full_summary['sessions']}\n"
        f"[bold]Total Events:[/bold] {full_summary['total_events']}\n"
        f"[bold]Threats:[/bold]      {full_summary['security']['total_threats']}\n"
        f"[bold]Blocked:[/bold]      {full_summary['security']['total_blocked']}",
        title="[bold green]Demo Complete -- Full Summary[/bold green]",
        border_style="green",
    ))


# =========================================================================
# aegis dashboard
# =========================================================================

@cli.command()
@click.option("--port", "-p", default=8742, help="Port to serve on")
@click.option("--host", "-h", default="0.0.0.0", help="Host to bind to")
def dashboard(port: int, host: str) -> None:
    """Launch the Aegis web dashboard."""
    print_banner()

    try:
        import uvicorn
        from fastapi import FastAPI
        from fastapi.responses import HTMLResponse, JSONResponse
    except ImportError:
        console.print(
            "[red]Error:[/red] FastAPI and uvicorn are required for the dashboard.\n"
            "Install with: [bold]pip install fastapi uvicorn[/bold]"
        )
        sys.exit(1)

    app = FastAPI(
        title="Aegis Dashboard",
        description="Runtime security, observability & compliance for AI agents",
        version=VERSION,
    )

    # In-memory state for the dashboard
    _dashboard_state: dict[str, Any] = {
        "agents": {},
        "events": [],
        "threats": [],
        "started_at": time.time(),
    }

    @app.get("/", response_class=HTMLResponse)
    async def index() -> str:
        uptime = int(time.time() - _dashboard_state["started_at"])
        return f"""<!DOCTYPE html>
<html>
<head>
    <title>Aegis Dashboard</title>
    <meta charset="utf-8">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
               background: #0a0a1a; color: #e0e0e0; padding: 2rem; }}
        h1 {{ color: #00d4ff; margin-bottom: 0.5rem; font-size: 2rem; }}
        .subtitle {{ color: #888; margin-bottom: 2rem; }}
        .grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
                 gap: 1.5rem; margin-top: 1.5rem; }}
        .card {{ background: #151530; border: 1px solid #252550; border-radius: 12px;
                 padding: 1.5rem; }}
        .card h3 {{ color: #00d4ff; margin-bottom: 1rem; font-size: 1rem;
                    text-transform: uppercase; letter-spacing: 0.05em; }}
        .metric {{ font-size: 2.5rem; font-weight: 700; color: #fff; }}
        .metric-label {{ color: #888; font-size: 0.85rem; margin-top: 0.25rem; }}
        .status {{ display: inline-block; padding: 0.25rem 0.75rem; border-radius: 999px;
                   font-size: 0.8rem; font-weight: 600; }}
        .status-ok {{ background: #0a3d0a; color: #4ade80; }}
        .status-warn {{ background: #3d3d0a; color: #facc15; }}
        .status-crit {{ background: #3d0a0a; color: #f87171; }}
        a {{ color: #00d4ff; text-decoration: none; }}
        a:hover {{ text-decoration: underline; }}
        .footer {{ margin-top: 3rem; color: #555; font-size: 0.8rem; text-align: center; }}
    </style>
</head>
<body>
    <h1>AEGIS</h1>
    <p class="subtitle">{TAGLINE} | <span class="status status-ok">OPERATIONAL</span></p>
    <div class="grid">
        <div class="card">
            <h3>Uptime</h3>
            <div class="metric">{uptime}s</div>
            <div class="metric-label">Since dashboard start</div>
        </div>
        <div class="card">
            <h3>Agents</h3>
            <div class="metric">{len(_dashboard_state['agents'])}</div>
            <div class="metric-label">Registered agents</div>
        </div>
        <div class="card">
            <h3>Events</h3>
            <div class="metric">{len(_dashboard_state['events'])}</div>
            <div class="metric-label">Total events processed</div>
        </div>
        <div class="card">
            <h3>Threats</h3>
            <div class="metric">{len(_dashboard_state['threats'])}</div>
            <div class="metric-label">Threats detected</div>
        </div>
    </div>
    <div class="grid" style="margin-top: 1.5rem;">
        <div class="card">
            <h3>API Endpoints</h3>
            <p><a href="/api/health">/api/health</a> -- Health check</p>
            <p><a href="/api/agents">/api/agents</a> -- Agent registry</p>
            <p><a href="/api/events">/api/events</a> -- Event stream</p>
            <p><a href="/api/threats">/api/threats</a> -- Threat log</p>
            <p><a href="/api/compliance">/api/compliance</a> -- Compliance status</p>
            <p><a href="/docs">/docs</a> -- OpenAPI docs</p>
        </div>
        <div class="card">
            <h3>Frameworks</h3>
            <p>SOC 2 Type II</p>
            <p>EU AI Act (2024/1689)</p>
            <p>ISO/IEC 42001:2023</p>
        </div>
    </div>
    <div class="footer">Aegis v{VERSION} | Zaphenath Labs</div>
</body>
</html>"""

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "status": "healthy",
            "version": VERSION,
            "uptime_seconds": int(time.time() - _dashboard_state["started_at"]),
            "agents": len(_dashboard_state["agents"]),
            "events": len(_dashboard_state["events"]),
            "threats": len(_dashboard_state["threats"]),
        }

    @app.get("/api/agents")
    async def agents() -> dict[str, Any]:
        return {"agents": _dashboard_state["agents"]}

    @app.get("/api/events")
    async def events() -> dict[str, Any]:
        return {
            "total": len(_dashboard_state["events"]),
            "events": _dashboard_state["events"][-100:],
        }

    @app.get("/api/threats")
    async def threats() -> dict[str, Any]:
        return {
            "total": len(_dashboard_state["threats"]),
            "threats": _dashboard_state["threats"][-100:],
        }

    @app.get("/api/compliance")
    async def compliance_status() -> dict[str, Any]:
        return {
            "frameworks": ["soc2", "eu_ai_act", "iso42001"],
            "status": "ready",
            "evidence_count": len(_dashboard_state["events"]),
        }

    @app.post("/api/events/ingest")
    async def ingest_event(event: dict[str, Any]) -> dict[str, Any]:
        _dashboard_state["events"].append(event)
        agent_id = event.get("agent_id", "unknown")
        if agent_id not in _dashboard_state["agents"]:
            _dashboard_state["agents"][agent_id] = {
                "id": agent_id,
                "first_seen": time.time(),
                "event_count": 0,
            }
        _dashboard_state["agents"][agent_id]["event_count"] += 1
        _dashboard_state["agents"][agent_id]["last_seen"] = time.time()
        return {"status": "accepted", "event_count": len(_dashboard_state["events"])}

    console.print(Panel(
        f"[bold]Aegis Dashboard[/bold]\n\n"
        f"  URL:   [cyan]http://{host}:{port}[/cyan]\n"
        f"  Docs:  [cyan]http://{host}:{port}/docs[/cyan]\n"
        f"  API:   [cyan]http://{host}:{port}/api/health[/cyan]\n\n"
        f"  Press Ctrl+C to stop.",
        title="[bold green]Dashboard Starting[/bold green]",
        border_style="green",
    ))

    uvicorn.run(app, host=host, port=port, log_level="info")


# =========================================================================
# aegis status
# =========================================================================

@cli.command()
@click.option("--json-output", "-j", is_flag=True, help="Output as JSON")
def status(json_output: bool) -> None:
    """Show agent fleet status and system health."""
    print_banner()

    # Gather system info
    import platform

    system_info = {
        "aegis_version": VERSION,
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "machine": platform.machine(),
    }

    # Check available integrations
    integrations = {}
    try:
        import anthropic  # noqa: F401
        integrations["anthropic"] = {"available": True, "version": anthropic.__version__}
    except ImportError:
        integrations["anthropic"] = {"available": False}

    try:
        import openai as _openai  # noqa: F401
        integrations["openai"] = {"available": True, "version": _openai.__version__}
    except ImportError:
        integrations["openai"] = {"available": False}

    try:
        import fastapi  # noqa: F401
        integrations["fastapi"] = {"available": True, "version": fastapi.__version__}
    except ImportError:
        integrations["fastapi"] = {"available": False}

    try:
        import uvicorn  # noqa: F401
        integrations["uvicorn"] = {"available": True}
    except ImportError:
        integrations["uvicorn"] = {"available": False}

    # Check core modules
    modules = {}
    module_names = [
        ("aegis.core.aegis", "Core Engine"),
        ("aegis.security.engine", "Security Engine"),
        ("aegis.observability.tracer", "Tracer"),
        ("aegis.observability.metrics", "Metrics Collector"),
        ("aegis.policy.engine", "Policy Engine"),
        ("aegis.policy.rules", "Rule System"),
        ("aegis.compliance.reporter", "Compliance Reporter"),
        ("aegis.integrations.generic", "Generic Wrapper"),
        ("aegis.integrations.anthropic", "Anthropic Integration"),
        ("aegis.integrations.openai", "OpenAI Integration"),
    ]

    for mod_path, mod_name in module_names:
        try:
            __import__(mod_path)
            modules[mod_name] = "ok"
        except ImportError:
            modules[mod_name] = "missing"
        except Exception as exc:
            modules[mod_name] = f"error: {exc}"

    if json_output:
        output = {
            "system": system_info,
            "modules": modules,
            "integrations": integrations,
        }
        console.print_json(json.dumps(output, indent=2))
        return

    # System info panel
    console.print(Panel(
        f"[bold]Aegis[/bold] v{VERSION}\n"
        f"Python {system_info['python_version']} on {system_info['platform']}",
        title="[bold]System Status[/bold]",
        border_style="cyan",
    ))

    # Core modules table
    mod_table = Table(title="Core Modules", box=box.SIMPLE_HEAVY)
    mod_table.add_column("Module", style="bold")
    mod_table.add_column("Status", justify="center")

    for mod_name, mod_status in modules.items():
        if mod_status == "ok":
            status_str = "[green]OK[/green]"
        elif mod_status == "missing":
            status_str = "[red]MISSING[/red]"
        else:
            status_str = f"[yellow]{mod_status}[/yellow]"
        mod_table.add_row(mod_name, status_str)
    console.print(mod_table)

    # Integrations table
    int_table = Table(title="SDK Integrations", box=box.SIMPLE_HEAVY)
    int_table.add_column("Package", style="bold")
    int_table.add_column("Available", justify="center")
    int_table.add_column("Version")

    for pkg, info in integrations.items():
        avail = "[green]Yes[/green]" if info["available"] else "[dim]No[/dim]"
        ver = info.get("version", "-")
        int_table.add_row(pkg, avail, str(ver))
    console.print(int_table)

    # Pillars status
    console.print("\n[bold]Four Pillars:[/bold]")
    pillars = [
        ("Security", "Real-time threat detection & blocking", "cyan"),
        ("Observability", "Full event tracing & metrics", "green"),
        ("Policy", "YAML-based rule enforcement", "yellow"),
        ("Compliance", "SOC 2, EU AI Act, ISO 42001", "magenta"),
    ]
    for name, desc, color in pillars:
        console.print(f"  [{color}]>>>[/{color}] [bold]{name}[/bold] -- {desc}")

    console.print()


# =========================================================================
# Entry point
# =========================================================================

def main() -> None:
    """Main entry point for the Aegis CLI."""
    cli()


if __name__ == "__main__":
    main()
