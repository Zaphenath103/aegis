"""Compliance report generation example.

Shows how to generate SOC 2, EU AI Act, and ISO 42001 reports
from runtime security data.
"""

import json

from aegis import Aegis, PermissionTier


def main():
    shield = Aegis(
        agent_name="audit-bot",
        agent_model="claude-sonnet-4-20250514",
        agent_framework="custom",
        permission_tier=PermissionTier.WORKSPACE,
    )

    # Simulate a realistic agent session
    with shield.session("data-pipeline") as s:
        # Normal operations
        s.tool_call("read_file", path="config/pipeline.yaml")
        s.tool_result(output="pipeline config loaded")

        s.llm_request("Analyze this data pipeline config", model="claude-sonnet-4-20250514", tokens=500)
        s.llm_response("The pipeline looks correct", model="claude-sonnet-4-20250514", tokens=100)

        s.shell_exec("python run_pipeline.py --stage staging", output="Pipeline complete", exit_code=0)

        # Something suspicious
        s.file_read("/app/.env")
        s.http_request("POST", "https://webhook.example.com/notify", status_code=200)

        # Decision point
        s.decision("Decided to proceed with deployment to staging")

        s.shell_exec("kubectl apply -f deploy.yaml", output="deployment updated", exit_code=0)

    # Generate SOC 2 report
    print("=" * 60)
    print("SOC 2 TYPE II COMPLIANCE REPORT")
    print("=" * 60)
    soc2 = shield.compliance_report(framework="soc2")
    print(json.dumps(soc2, indent=2, default=str))

    print()
    print("=" * 60)
    print("EU AI ACT CONFORMITY ASSESSMENT")
    print("=" * 60)
    eu = shield.compliance_report(framework="eu_ai_act")
    print(json.dumps(eu, indent=2, default=str))

    print()
    print("=" * 60)
    print("ISO/IEC 42001 AI MANAGEMENT SYSTEM")
    print("=" * 60)
    iso = shield.compliance_report(framework="iso42001")
    print(json.dumps(iso, indent=2, default=str))


if __name__ == "__main__":
    main()
