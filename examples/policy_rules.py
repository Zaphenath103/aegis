"""Policy rules example.

Shows how to define YAML-based policy rules and enforce them at runtime.
"""

from aegis import Aegis, PermissionTier
from aegis.policy.rules import RuleSet


POLICY_YAML = """\
name: production-policy
version: "1.0"
rules:
  - name: no-prod-db
    description: Block direct production database access
    match:
      event_types: [exec.shell, tool.call]
      content_contains: [prod-db, production.database, prod-replica]
    action: block
    severity: critical

  - name: allowed-tools-only
    description: Restrict to approved tool set
    match:
      event_types: [tool.call]
      name_not_in: [read_file, write_file, bash, grep, search]
    action: block
    severity: high

  - name: no-force-push
    description: Alert on git force push
    match:
      event_types: [exec.shell]
      content_regex: ["git\\\\s+push\\\\s+--force"]
    action: alert
    severity: high

  - name: external-http-alert
    description: Alert on all external HTTP requests
    match:
      event_types: [exec.http.request]
    action: alert
    severity: medium
"""


def main():
    # Parse policy from YAML
    policy = RuleSet.from_yaml(POLICY_YAML)
    print(f"Loaded policy: {policy.name} v{policy.version}")
    print(f"Rules: {len(policy.rules)}")
    for rule in policy.rules:
        print(f"  - {rule.name}: {rule.description} [{rule.action}/{rule.severity}]")
    print()

    # Create shield with policy enforcement
    shield = Aegis(
        agent_name="policy-bot",
        policy=policy,
        permission_tier=PermissionTier.WORKSPACE,
    )

    with shield.session("deploy-task") as s:
        # This is fine
        s.tool_call("bash", command="npm run build")
        s.tool_result(output="Build ok")

        # This will be blocked by policy (production DB access)
        s.shell_exec("psql prod-db -c 'SELECT * FROM users'")

        # This will trigger alert (HTTP request)
        s.http_request("GET", "https://api.example.com/status")

        # This tool is not in the allowed list -- blocked by policy
        s.tool_call("dangerous_tool", action="delete_everything")

    # Check policy enforcement results
    summary = shield.summary()
    print(f"Policy evaluations: {summary['policy']['total_evaluated']}")
    print(f"Policy blocks: {summary['policy']['total_blocked']}")
    print(f"Policy alerts: {summary['policy']['total_alerted']}")


if __name__ == "__main__":
    main()
