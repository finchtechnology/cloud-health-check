"""The Azure resource inventory that code coverage and the tagging check count.

It lists every top-level resource in the scanned resource group, or in the whole subscription,
through Azure Resource Manager (not Resource Graph). Child resources such as subnets and NSG rules
are part of their parent. Resources Azure creates on its own are left out (Network Watchers and
their flow logs, Application Insights smart detection rules).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch

from azure.mgmt.resource.resources import ResourceManagementClient

from healthcheck.azure.context import AzureContext

PERMISSIONS = (
    "Microsoft.Resources/subscriptions/resourceGroups/read",
    "Microsoft.Resources/subscriptions/resourceGroups/resources/read",  # one resource group
    "Microsoft.Resources/subscriptions/resources/read",  # the whole subscription
)

EXCLUDED_TYPES = {
    "microsoft.network/networkwatchers",
    "microsoft.network/networkwatchers/flowlogs",
    "microsoft.alertsmanagement/smartdetectoralertrules",
}


@dataclass(frozen=True)
class Resource:
    id: str
    type: str
    name: str
    location: str
    tags: dict[str, str] = field(default_factory=dict, hash=False)

    @property
    def label(self) -> str:
        return f"{self.type} {self.name}"


def inventory(ctx: AzureContext) -> list[Resource]:
    """Every counted resource in scope, minus ignored IDs. Cached per scan."""
    if "inventory" not in ctx.cache:
        client = ctx.client(ResourceManagementClient)
        if ctx.resource_group:
            items = client.resources.list_by_resource_group(ctx.resource_group)
        else:
            items = client.resources.list()
        found = [
            Resource(r.id, r.type, r.name, r.location or "", dict(r.tags or {}))
            for r in items
            if (r.type or "").lower() not in EXCLUDED_TYPES
        ]
        ctx.cache["inventory"] = [
            r
            for r in found
            if not any(fnmatch(r.id.lower(), pattern.lower()) for pattern in ctx.ignore)
        ]
    return ctx.cache["inventory"]
