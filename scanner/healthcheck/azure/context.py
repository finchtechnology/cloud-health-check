"""Azure sign-in for a scan: DefaultAzureCredential, read-only use only.

Checks use the per-service management SDKs (resources, storage, network, compute), not Azure
Resource Graph, so the scanner also works where Resource Graph is unavailable. A scan can cover a
whole subscription or one resource group; one resource group needs only Reader on that group.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from azure.identity import DefaultAzureCredential
from azure.mgmt.resource.resources import ResourceManagementClient


@dataclass
class AzureContext:
    """What every Azure check gets: credential, subscription and an optional resource group.

    state_ids holds the resource IDs from the Terraform state files the scan was given (None when
    it was given none); ignore holds glob patterns of resource IDs to leave out of the inventory.
    cache lets checks share work, and keeps one client per SDK class.
    """

    credential: Any
    subscription_id: str
    resource_group: str | None
    state_ids: set[str] | None = None
    ignore: tuple[str, ...] = ()
    cache: dict[str, Any] = field(default_factory=dict)

    def client(self, client_class: type) -> Any:
        key = f"client:{client_class.__module__}.{client_class.__name__}"
        if key not in self.cache:
            self.cache[key] = client_class(self.credential, self.subscription_id)
        return self.cache[key]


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


def prop(obj: Any, name: str, default: Any = None) -> Any:
    """A model attribute, whether the SDK exposes it at the top or under .properties."""
    value = getattr(obj, name, None)
    if value is None:
        value = getattr(getattr(obj, "properties", None), name, None)
    return default if value is None else value


def text(value: Any) -> str:
    """A model value as lowercase text; SDK enums give their value, not their name."""
    if value is None:
        return ""
    return str(getattr(value, "value", value)).lower()
