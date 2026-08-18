"""
Renders an AuditResult as a console table or JSON, suitable for either human review or
CI/CD pipeline gating (exit non-zero if critical/high violations are present).
"""
import json
import sys

from tabulate import tabulate

from policy_engine import AuditResult

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def print_console_report(result: AuditResult):
    print(f"Checked {result.principals_checked} principals/resources across Azure + AWS\n")

    if not result.violations:
        print("No policy violations found.")
        return

    rows = sorted(result.violations, key=lambda v: SEVERITY_ORDER.get(v.severity, 99))
    table = [[v.severity.upper(), v.cloud, v.principal, v.rule_id, v.detail] for v in rows]
    print(tabulate(table, headers=["Severity", "Cloud", "Principal", "Rule", "Detail"]))

    print(f"\nSummary by severity: {result.by_severity()}")


def to_json(result: AuditResult) -> str:
    return json.dumps(
        {
            "principals_checked": result.principals_checked,
            "violation_count": len(result.violations),
            "by_severity": result.by_severity(),
            "violations": [vars(v) for v in result.violations],
        },
        indent=2,
    )


def exit_code_for_ci(result: AuditResult) -> int:
    """Returns non-zero if any critical/high violation exists -- wire this into a CI/CD
    pipeline (e.g. Azure DevOps YAML) to fail the build on new access-policy drift."""
    severities = {v.severity for v in result.violations}
    return 1 if ("critical" in severities or "high" in severities) else 0


if __name__ == "__main__":
    # allows `python report.py result.json` style piping if ever needed; primarily used as a library
    pass
