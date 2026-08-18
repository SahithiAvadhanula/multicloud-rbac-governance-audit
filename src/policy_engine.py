"""
Normalizes Azure + AWS access records into a common model and evaluates them against the
declarative rules in policy.yaml.
"""
from dataclasses import dataclass, field

import yaml

WILDCARD_TOKENS = {"*", "s3:*", "iam:*", "microsoft.*"}


@dataclass
class Violation:
    rule_id: str
    severity: str
    principal: str
    cloud: str
    detail: str


@dataclass
class AuditResult:
    violations: list[Violation] = field(default_factory=list)
    principals_checked: int = 0

    def by_severity(self) -> dict[str, int]:
        counts = {}
        for v in self.violations:
            counts[v.severity] = counts.get(v.severity, 0) + 1
        return counts


def load_policy(policy_path: str) -> dict:
    with open(policy_path) as f:
        return yaml.safe_load(f)


def _rule(policy: dict, rule_id: str) -> dict:
    return next(r for r in policy["rules"] if r["id"] == rule_id)


def evaluate(azure_records: list[dict], aws_records: list[dict], policy: dict) -> AuditResult:
    result = AuditResult()
    all_records = [("azure", r) for r in azure_records] + [("aws", r) for r in aws_records]
    result.principals_checked = len(all_records)

    no_wildcard = _rule(policy, "no-wildcard-actions")
    no_owner = _rule(policy, "no-owner-at-broad-scope")
    mfa_required = _rule(policy, "mfa-required-for-privileged-roles")
    encryption = _rule(policy, "encryption-at-rest-required")
    no_public = _rule(policy, "no-public-storage")
    key_rotation = _rule(policy, "key-rotation-required")

    for cloud, record in all_records:
        principal = record["principal"]

        # -- IAM action / RBAC role checks (AWS uses 'actions', Azure uses 'role') --
        actions = record.get("actions", [])
        if any(a in WILDCARD_TOKENS for a in actions):
            result.violations.append(
                Violation(no_wildcard["id"], no_wildcard["severity"], principal, cloud,
                           f"holds wildcard action(s): {actions}")
            )

        role = record.get("role")
        scope = record.get("scope")
        if role in no_owner.get("disallowed_roles", []) and scope in no_owner.get("disallowed_scopes", []):
            result.violations.append(
                Violation(no_owner["id"], no_owner["severity"], principal, cloud,
                           f"has '{role}' at '{scope}' scope")
            )

        privileged = set(mfa_required.get("privileged_roles", []))
        has_privileged_role = role in privileged or any(a in privileged for a in actions)
        if has_privileged_role and record.get("mfa_enabled") is False:
            result.violations.append(
                Violation(mfa_required["id"], mfa_required["severity"], principal, cloud,
                           "has a privileged role/policy but MFA is not enabled")
            )

        # -- storage resource checks --
        if record.get("resource_type") in ("s3_bucket", "blob_container"):
            if record.get("encrypted_at_rest") is False:
                result.violations.append(
                    Violation(encryption["id"], encryption["severity"], principal, cloud,
                               "storage resource is not encrypted at rest")
                )
            if record.get("public_access") is True:
                result.violations.append(
                    Violation(no_public["id"], no_public["severity"], principal, cloud,
                               "storage resource allows public access")
                )
            key_age = record.get("key_age_days")
            max_age = key_rotation.get("max_age_days", 90)
            if key_age is not None and key_age > max_age:
                result.violations.append(
                    Violation(key_rotation["id"], key_rotation["severity"], principal, cloud,
                               f"key/secret age is {key_age} days (max {max_age})")
                )

    return result
