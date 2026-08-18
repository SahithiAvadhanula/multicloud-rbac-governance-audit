"""
Collects Azure AD / RBAC role assignments and storage resource configuration.

By default loads bundled sample data so the audit can run with no cloud credentials.
Set AZURE_USE_LIVE=1 to query the real Azure Resource Graph via azure-identity /
azure-mgmt-resourcegraph instead.
"""
import json
import os
from pathlib import Path

SAMPLE_PATH = Path(__file__).parent.parent / "sample_data" / "azure_role_assignments.json"


def collect(subscription_id: str | None = None) -> list[dict]:
    if os.environ.get("AZURE_USE_LIVE") == "1":
        return _collect_live(subscription_id)
    with open(SAMPLE_PATH) as f:
        return json.load(f)


def _collect_live(subscription_id: str) -> list[dict]:
    """Queries live Azure role assignments via Resource Graph. Requires azure-identity /
    azure-mgmt-resourcegraph and an authenticated credential (DefaultAzureCredential)."""
    from azure.identity import DefaultAzureCredential
    from azure.mgmt.resourcegraph import ResourceGraphClient
    from azure.mgmt.resourcegraph.models import QueryRequest

    credential = DefaultAzureCredential()
    client = ResourceGraphClient(credential)

    query = """
    authorizationresources
    | where type == 'microsoft.authorization/roleassignments'
    | project principal=properties.principalId, role=properties.roleDefinitionId, scope=properties.scope
    """
    request = QueryRequest(subscriptions=[subscription_id], query=query)
    response = client.resources(request)
    return response.data
