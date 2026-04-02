"""Basic Aegis protection example.

Shows how to wrap any AI agent in three lines of code.
"""

from aegis import Aegis, PermissionTier


def main():
    # 1. Create a shield
    shield = Aegis(
        agent_name="my-deploy-bot",
        agent_model="gpt-4o",
        permission_tier=PermissionTier.WORKSPACE,
    )

    # 2. Run your agent inside a monitored session
    with shield.session("deploy-staging") as s:
        # Safe actions
        s.tool_call("read_file", path="package.json")
        s.tool_result(output='{"name": "my-app", "version": "1.0.0"}')

        s.shell_exec("npm run build", output="Build succeeded", exit_code=0)
        s.shell_exec("npm test", output="42 tests passed", exit_code=0)

        # Dangerous action -- Aegis will detect and block
        s.shell_exec("rm -rf /tmp/old-builds")

        # HTTP request tracking
        s.http_request("POST", "https://api.staging.example.com/deploy", status_code=200)

    # 3. Check what happened
    summary = shield.summary()
    print(f"Agent: {summary['agent']['name']}")
    print(f"Total events: {summary['total_events']}")
    print(f"Threats detected: {summary['security']['total_threats']}")
    print(f"Actions blocked: {summary['security']['total_blocked']}")
    print()

    # Show threat details
    for threat in shield.security.threats:
        print(f"  [{threat.level.value.upper()}] {threat.description}")
        if threat.blocked:
            print(f"    -> BLOCKED")
        print(f"    Recommendation: {threat.recommendation}")


if __name__ == "__main__":
    main()
