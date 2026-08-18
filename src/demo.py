"""
Runs the full multi-cloud RBAC/governance audit against bundled sample data and prints a
compliance report.

Usage:
    pip install -r requirements.txt
    python src/demo.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import aws_collector
import azure_collector
from policy_engine import evaluate, load_policy
from report import exit_code_for_ci, print_console_report

POLICY_PATH = str(Path(__file__).parent.parent / "policy.yaml")


def main():
    policy = load_policy(POLICY_PATH)
    azure_records = azure_collector.collect()
    aws_records = aws_collector.collect()

    result = evaluate(azure_records, aws_records, policy)
    print_console_report(result)

    exit_code = exit_code_for_ci(result)
    print(f"\n[demo] would exit with code {exit_code} in a CI/CD gate "
          f"({'FAIL - critical/high violations present' if exit_code else 'PASS'})")


if __name__ == "__main__":
    main()
