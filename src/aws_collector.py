"""
Collects AWS IAM policies and S3 bucket configuration.

By default loads bundled sample data. Set AWS_USE_LIVE=1 to query the real account via
boto3 instead (requires standard AWS credentials: env vars, profile, or an assumed role).
"""
import json
import os
from pathlib import Path

SAMPLE_PATH = Path(__file__).parent.parent / "sample_data" / "aws_iam_policies.json"


def collect() -> list[dict]:
    if os.environ.get("AWS_USE_LIVE") == "1":
        return _collect_live()
    with open(SAMPLE_PATH) as f:
        return json.load(f)


def _collect_live() -> list[dict]:
    """Enumerates IAM roles/users and their attached policy actions, plus S3 bucket
    encryption/public-access configuration, via boto3."""
    import boto3

    iam = boto3.client("iam")
    s3 = boto3.client("s3")
    results = []

    paginator = iam.get_paginator("list_roles")
    for page in paginator.paginate():
        for role in page["Roles"]:
            attached = iam.list_attached_role_policies(RoleName=role["RoleName"])
            actions = []
            for policy in attached["AttachedPolicies"]:
                version = iam.get_policy(PolicyArn=policy["PolicyArn"])["Policy"]["DefaultVersionId"]
                doc = iam.get_policy_version(PolicyArn=policy["PolicyArn"], VersionId=version)
                statements = doc["PolicyVersion"]["Document"].get("Statement", [])
                for stmt in statements:
                    action = stmt.get("Action", [])
                    actions.extend(action if isinstance(action, list) else [action])
            results.append(
                {"principal": role["RoleName"], "actions": actions, "scope": "account", "mfa_enabled": False}
            )

    for bucket in s3.list_buckets()["Buckets"]:
        name = bucket["Name"]
        try:
            enc = s3.get_bucket_encryption(Bucket=name)
            encrypted = bool(enc["ServerSideEncryptionConfiguration"]["Rules"])
        except s3.exceptions.ClientError:
            encrypted = False
        acl = s3.get_bucket_acl(Bucket=name)
        public = any("AllUsers" in str(g.get("Grantee", {})) for g in acl["Grants"])
        results.append(
            {
                "principal": name,
                "actions": ["n/a"],
                "scope": "resource",
                "mfa_enabled": None,
                "resource_type": "s3_bucket",
                "public_access": public,
                "encrypted_at_rest": encrypted,
                "key_age_days": None,
            }
        )

    return results
