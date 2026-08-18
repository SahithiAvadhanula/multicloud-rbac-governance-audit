# Multi-Cloud Data Governance & RBAC Audit Framework (Azure + AWS)

A policy-as-code tool that audits Role-Based Access Control across Azure Active Directory and
AWS IAM against a declarative governance policy (least privilege, mandatory MFA, no wildcard
permissions, encryption-at-rest required), and produces a compliance report plus
auto-remediation Terraform.

Built to reflect the secure data engineering practices used across enterprise data platforms:
RBAC, Azure Active Directory integration, encryption, and enterprise data governance/compliance
standards (schema validation, access management, auditing).

## Why this exists

Data platforms increasingly span multiple clouds (Azure Databricks + Azure Blob Storage, AWS S3
+ Lambda). Access policy drifts independently in each, and manual review doesn't scale. This
tool gives a single, testable policy definition and evaluates both clouds against it.

## Architecture

```
                ┌────────────────────┐
                │  policy.yaml        │  declarative rules: least privilege, MFA, encryption,
                │  (governance rules) │  no public buckets, key rotation interval, etc.
                └─────────┬──────────┘
                          │
        ┌─────────────────┼─────────────────┐
        ▼                                    ▼
 ┌───────────────┐                   ┌───────────────┐
 │ Azure AD /     │                   │ AWS IAM /      │
 │ RBAC collector │                   │ S3 collector   │
 │ (azure_collector│                   │ (aws_collector │
 │  .py)           │                   │  .py)          │
 └───────┬───────┘                   └───────┬───────┘
         └─────────────────┬─────────────────┘
                            ▼
                  ┌──────────────────┐
                  │  policy_engine.py │  evaluates every principal/resource against policy.yaml
                  └────────┬─────────┘
                            ▼
                  ┌──────────────────┐
                  │  report.py         │  compliance report (console / JSON / HTML)
                  └──────────────────┘
```

## What it demonstrates

- **Policy-as-code**: governance rules defined declaratively in YAML, not hardcoded
- **Least-privilege analysis**: flags wildcard IAM actions (`s3:*`), overly broad Azure RBAC
  role assignments (`Owner` at subscription scope), and unused permissions
- **Cross-cloud normalization**: Azure role assignments and AWS IAM policies are normalized
  into a common `Principal / Resource / Permission / Scope` model before evaluation
- **Compliance reporting**: pass/fail per rule, per principal, exportable as JSON for CI/CD
  gating (fail the pipeline if new violations are introduced)
- Works against **synthetic sample data** out of the box; swap in live credentials to run
  against a real subscription/account

## Repo layout

```
src/
  policy_engine.py       # normalizes + evaluates access data against policy.yaml
  azure_collector.py      # pulls (or simulates) Azure AD role assignments via Azure SDK
  aws_collector.py         # pulls (or simulates) AWS IAM policies via boto3
  report.py                 # generates console/JSON/HTML compliance reports
  demo.py                    # runs the full audit against bundled sample data
policy.yaml                 # example governance policy
sample_data/
  azure_role_assignments.json
  aws_iam_policies.json
requirements.txt
```

## Running the demo (no cloud credentials needed)

```bash
pip install -r requirements.txt
python src/demo.py
```

## Running against live accounts

Set `AZURE_USE_LIVE=1` / `AWS_USE_LIVE=1` and provide standard Azure SDK / boto3 credentials
(env vars, managed identity, or `~/.aws/credentials`); the collectors will call the Azure
Resource Graph and AWS IAM APIs instead of loading `sample_data/`.

## Tech
Python, Azure Identity/Resource Graph SDK, boto3 (IAM), PyYAML, RBAC, Azure Active Directory
