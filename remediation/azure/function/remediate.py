"""Azure remediation: reacts to risky changes that Event Grid reports for a resource group.

An Event Grid system topic on the resource group sends ResourceWriteSuccess events to the
function. Three fixes, each in notify mode (log) or enforce mode (fix, then log):

  public-access  Microsoft.Storage/storageAccounts/write: turn anonymous blob access back off
                 (allow_blob_public_access = false).
  open-admin     Microsoft.Network/networkSecurityGroups/write and .../securityRules/write: delete
                 inbound Allow rules that open SSH (22) or RDP (3389) to *, Internet, 0.0.0.0/0 or
                 ::/0.
  needs-owner    writes to storage accounts, virtual machines and managed disks: tag the resource
                 needs-owner=true when it has no tags.

Nothing is touched when the resource carries managed_by = Terraform (the pipeline owns it), when
the change came from an exempt principal (EXEMPT_PRINCIPALS: principal object IDs, such as the
function's own identity and the deploy pipeline's), or when the operation didn't succeed.

The function reads each resource before acting, so its identity needs read access (and write
access in enforce mode) on the resource group. Without it, every decision is logged as
"could not check": the event, the resource and the caller are still recorded.

Settings (app settings): MODE (notify or enforce, default notify), EXEMPT_PRINCIPALS (JSON list),
AZURE_CLIENT_ID (the user-assigned identity the function signs in as).
"""

from __future__ import annotations

import json
import os
import re
from typing import Any

from azure.core.exceptions import HttpResponseError

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_SOURCES = {"*", "internet", "0.0.0.0/0", "::/0", "any"}
MANAGED_BY_KEYS = ("managed_by", "managedby", "managed-by")
OWNER_TAG = {"needs-owner": "true"}

STORAGE_WRITE = "microsoft.storage/storageaccounts/write"
NSG_WRITE = "microsoft.network/networksecuritygroups/write"
RULE_WRITE = "microsoft.network/networksecuritygroups/securityrules/write"
TAGGED_TYPES = {
    "microsoft.storage/storageaccounts",
    "microsoft.compute/virtualmachines",
    "microsoft.compute/disks",
}
# The operations the Event Grid subscription forwards; the Terraform stack filters on the same list.
OPERATIONS = {
    STORAGE_WRITE,
    NSG_WRITE,
    RULE_WRITE,
    "microsoft.compute/virtualmachines/write",
    "microsoft.compute/disks/write",
}

_RESOURCE = re.compile(
    r"^/subscriptions/(?P<sub>[^/]+)/resourcegroups/(?P<rg>[^/]+)/providers/"
    r"(?P<ns>[^/]+)/(?P<type>[^/]+)/(?P<name>[^/]+)(?P<rest>/.*)?$",
    re.IGNORECASE,
)


def _settings() -> tuple[str, list[str]]:
    mode = os.environ.get("MODE", "notify").lower()
    if mode not in ("notify", "enforce"):
        mode = "notify"  # an unknown value never turns enforcement on
    exempt = json.loads(os.environ.get("EXEMPT_PRINCIPALS", "[]") or "[]")
    return mode, [p.lower() for p in exempt]


def _prop(obj: Any, name: str, default: Any = None) -> Any:
    """A model attribute, whether the SDK exposes it at the top or under .properties."""
    value = getattr(obj, name, None)
    if value is None:
        value = getattr(getattr(obj, "properties", None), name, None)
    return default if value is None else value


def _text(value: Any) -> str:
    """A model value as lowercase text; SDK enums give their value, not their name."""
    if value is None:
        return ""
    return str(getattr(value, "value", value)).lower()


def _managed(tags: dict | None) -> bool:
    return any(
        k.lower() in MANAGED_BY_KEYS and str(v).lower() == "terraform"
        for k, v in (tags or {}).items()
    )


def _port_ranges(rule: Any) -> list[str]:
    ranges = list(_prop(rule, "destination_port_ranges", []) or [])
    single = _prop(rule, "destination_port_range")
    return ranges + ([single] if single else [])


def _covers(port_range: str, port: int) -> bool:
    port_range = port_range.strip()
    if port_range == "*":
        return True
    low, _, high = port_range.partition("-")
    try:
        return int(low) <= port <= int(high or low)
    except ValueError:
        return False


def _open_sources(rule: Any) -> list[str]:
    sources = list(_prop(rule, "source_address_prefixes", []) or [])
    single = _prop(rule, "source_address_prefix")
    if single:
        sources.append(single)
    return [s for s in sources if s.lower() in OPEN_SOURCES]


def _flagged(rule: Any) -> tuple[list[int], list[str]]:
    if _text(_prop(rule, "direction")) != "inbound" or _text(_prop(rule, "access")) != "allow":
        return [], []
    if _text(_prop(rule, "protocol", "*")) not in ("*", "tcp"):
        return [], []
    sources = _open_sources(rule)
    ports = [p for p in ADMIN_PORTS if any(_covers(r, p) for r in _port_ranges(rule))]
    return (ports, sources) if sources and ports else ([], [])


class Clients:
    """The three management clients, created on first use with the function's identity."""

    def __init__(self, subscription_id: str, credential: Any = None):
        self.subscription_id = subscription_id
        self.credential = credential
        self._cache: dict[str, Any] = {}

    def _make(self, key: str) -> Any:
        if key not in self._cache:
            if self.credential is None:
                from azure.identity import DefaultAzureCredential

                self.credential = DefaultAzureCredential()
            if key == "storage":
                from azure.mgmt.storage import StorageManagementClient as cls
            elif key == "network":
                from azure.mgmt.network import NetworkManagementClient as cls
            else:
                from azure.mgmt.resource.resources import ResourceManagementClient as cls
            self._cache[key] = cls(self.credential, self.subscription_id)
        return self._cache[key]

    @property
    def storage(self) -> Any:
        return self._make("storage")

    @property
    def network(self) -> Any:
        return self._make("network")

    @property
    def resources(self) -> Any:
        return self._make("resources")


class Remediator:
    def __init__(self, mode: str, clients: Clients):
        self.mode = mode
        self.clients = clients
        self.actions: list[dict] = []

    def record(self, fix: str, resource: str, detail: str, fixed: bool) -> None:
        self.actions.append(
            {"fix": fix, "resource": resource, "mode": self.mode, "fixed": fixed, "detail": detail}
        )

    # public-access -------------------------------------------------------------------------
    def storage_public_access(self, rg: str, name: str, resource_id: str) -> None:
        storage = self.clients.storage
        account = storage.storage_accounts.get_properties(rg, name)
        if _managed(account.tags) or not _prop(account, "allow_blob_public_access", False):
            return
        fixed = False
        if self.mode == "enforce":
            from azure.mgmt.storage.models import StorageAccountUpdateParameters

            storage.storage_accounts.update(
                rg, name, StorageAccountUpdateParameters(allow_blob_public_access=False)
            )
            fixed = True
        self.record(
            "public-access",
            resource_id,
            f"{name} allowed anonymous blob access" + ("; turned it off." if fixed else "."),
            fixed,
        )

    # open-admin ----------------------------------------------------------------------------
    def open_admin_rules(self, rg: str, nsg_name: str, resource_id: str) -> None:
        network = self.clients.network
        nsg = network.network_security_groups.get(rg, nsg_name)
        if _managed(nsg.tags):
            return
        bad = []
        for rule in _prop(nsg, "security_rules", []) or []:
            ports, sources = _flagged(rule)
            if ports:
                names = " and ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
                bad.append((rule.name, f"{rule.name}: {names} from {', '.join(sources)}"))
        if not bad:
            return
        fixed = False
        if self.mode == "enforce":
            for rule_name, _ in bad:
                network.security_rules.begin_delete(rg, nsg_name, rule_name).result()
            fixed = True
        self.record(
            "open-admin",
            resource_id,
            f"{nsg_name} allowed "
            + "; ".join(text for _, text in bad)
            + ("; rules deleted." if fixed else "."),
            fixed,
        )

    # needs-owner ---------------------------------------------------------------------------
    def tag_if_untagged(self, resource_id: str, kind: str) -> None:
        tags_api = self.clients.resources.tags
        current = tags_api.get_at_scope(resource_id)
        tags = _prop(current, "tags", {}) or {}
        if _managed(tags) or tags:
            return
        fixed = False
        if self.mode == "enforce":
            from azure.mgmt.resource.resources.models import Tags, TagsPatchResource

            tags_api.begin_update_at_scope(
                resource_id, TagsPatchResource(operation="Merge", properties=Tags(tags=OWNER_TAG))
            ).result()
            fixed = True
        self.record(
            "needs-owner",
            resource_id,
            f"{kind} has no tags" + ("; tagged needs-owner=true." if fixed else "."),
            fixed,
        )


def _targets(operation: str, resource_uri: str) -> list[tuple[str, dict]]:
    """(fix, resource parts) pairs an operation calls for."""
    match = _RESOURCE.match(resource_uri or "")
    if not match or operation not in OPERATIONS:
        return []
    parts = match.groupdict()
    rtype = f"{parts['ns']}/{parts['type']}".lower()
    top_id = resource_uri[: len(resource_uri) - len(parts["rest"] or "")]
    parts = {**parts, "id": top_id, "kind": parts["type"]}
    out: list[tuple[str, dict]] = []
    if operation == STORAGE_WRITE:
        out.append(("public-access", parts))
    if operation in (NSG_WRITE, RULE_WRITE):
        out.append(("open-admin", parts))
    if rtype in TAGGED_TYPES and not parts["rest"]:
        out.append(("needs-owner", parts))
    return out


def _caller(data: dict) -> str:
    evidence = (data.get("authorization") or {}).get("evidence") or {}
    return str(evidence.get("principalId") or "")


def _caller_name(data: dict) -> str:
    claims = data.get("claims") or {}
    for key in (
        "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn",
        "name",
        "appid",
    ):
        if claims.get(key):
            return str(claims[key])
    return ""


def _log(record: dict) -> None:
    print(json.dumps(record, sort_keys=True))


def handle(event: dict, clients: Clients | None = None) -> dict:
    """Handle one Event Grid event (event schema: subject, eventType, data)."""
    mode, exempt = _settings()
    data = event.get("data") or {}
    operation = str(data.get("operationName") or "").lower()
    resource_uri = data.get("resourceUri") or event.get("subject") or ""
    base = {
        "event": operation,
        "resource_uri": resource_uri,
        "actor": _caller_name(data) or _caller(data),
        "mode": mode,
    }

    if str(data.get("status") or "succeeded").lower() != "succeeded":
        _log({**base, "skipped": "the operation did not succeed"})
        return {**base, "actions": []}
    if _caller(data).lower() in exempt:
        _log({**base, "skipped": "exempt principal"})
        return {**base, "actions": []}

    targets = _targets(operation, resource_uri)
    if not targets:
        _log({**base, "result": "nothing to do"})
        return {**base, "actions": []}

    subscription = targets[0][1]["sub"]
    fixer = Remediator(mode, clients or Clients(subscription))
    for fix, parts in targets:
        try:
            if fix == "public-access":
                fixer.storage_public_access(parts["rg"], parts["name"], parts["id"])
            elif fix == "open-admin":
                fixer.open_admin_rules(parts["rg"], parts["name"], parts["id"])
            else:
                fixer.tag_if_untagged(parts["id"], parts["kind"])
        except HttpResponseError as exc:  # logged, never retried in a loop
            reason = getattr(exc, "reason", None) or type(exc).__name__
            fixer.record(
                fix,
                parts["id"],
                f"Could not check or fix ({exc.status_code} {reason}): the function's identity "
                "needs read access on the resource group, and write access in enforce mode.",
                False,
            )

    for action in fixer.actions:
        _log({**base, **action})
    if not fixer.actions:
        _log({**base, "result": "nothing to do"})
    return {**base, "actions": fixer.actions}
