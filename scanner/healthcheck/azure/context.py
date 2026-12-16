"""Azure sign-in for a scan: DefaultAzureCredential, read-only use only.

Checks use the per-service management SDKs (storage, network, compute), not Azure Resource Graph,
so the scanner also works where Resource Graph is unavailable. A scan can cover a whole
subscription or one resource group; one resource group needs only Reader on that group.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient


@dataclass
class AzureContext:
    """What every Azure check gets: credential, subscription and an optional resource group."""

    credential: Any
    subscription_id: str
    resource_group: str | None

    def client(self, client_class: type) -> Any:
        return client_class(self.credential, self.subscription_id)


def build_context(
    subscription_id: str, resource_group: str | None, credential: Any = None
) -> AzureContext:
    """Sign in and confirm the scope can be read, so a wrong ID fails before any check runs."""
    credential = credential or DefaultAzureCredential()
    resources = ResourceManagementClient(credential, subscription_id)
    if resource_group:
        resources.resource_groups.get(resource_group)
    else:
        next(iter(resources.resource_groups.list()), None)
    return AzureContext(
        credential=credential, subscription_id=subscription_id, resource_group=resource_group
    )
