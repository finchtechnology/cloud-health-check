"""EXP-01 storage accounts allowing anonymous blob access and EXP-02 SSH or RDP open to the
internet in network security groups."""

from __future__ import annotations

from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.storage import StorageManagementClient

from healthcheck.azure.context import AzureContext, prop, text
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Finding, Severity

ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_SOURCES = {"*", "internet", "0.0.0.0/0", "::/0", "any"}


@check(
    "EXP-01",
    "Storage account allows anonymous blob access",
    "azure",
    Severity.HIGH,
    ("Microsoft.Storage/storageAccounts/read",),
)
def storage_public_access(ctx: AzureContext) -> CheckResult:
    client = ctx.client(StorageManagementClient)
    if ctx.resource_group:
        accounts = client.storage_accounts.list_by_resource_group(ctx.resource_group)
    else:
        accounts = client.storage_accounts.list()
    findings = []
    for acct in accounts:
        if not prop(acct, "allow_blob_public_access", False):
            continue
        network = text(prop(acct, "public_network_access")) or "enabled"
        findings.append(
            Finding(
                "EXP-01",
                "Storage account allows anonymous blob access",
                Severity.HIGH,
                acct.id,
                f"{acct.name} lets containers be made public (anonymous read); public network "
                f"access is {network}.",
                "Set allow_blob_public_access to false; share data with SAS tokens or Entra ID "
                "instead.",
                acct.location or "",
            )
        )
    return CheckResult(findings)


def _port_ranges(rule) -> list[str]:
    ranges = list(prop(rule, "destination_port_ranges", []) or [])
    single = prop(rule, "destination_port_range")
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


def _open_sources(rule) -> list[str]:
    sources = list(prop(rule, "source_address_prefixes", []) or [])
    single = prop(rule, "source_address_prefix")
    if single:
        sources.append(single)
    return [s for s in sources if s.lower() in OPEN_SOURCES]


def _flagged(rule) -> tuple[list[int], list[str]]:
    if text(prop(rule, "direction")) != "inbound":
        return [], []
    if text(prop(rule, "access")) != "allow":
        return [], []
    if text(prop(rule, "protocol", "*")) not in ("*", "tcp"):
        return [], []
    sources = _open_sources(rule)
    ports = [p for p in ADMIN_PORTS if any(_covers(r, p) for r in _port_ranges(rule))]
    return (ports, sources) if sources and ports else ([], [])


@check(
    "EXP-02",
    "SSH or RDP open to the internet",
    "azure",
    Severity.HIGH,
    ("Microsoft.Network/networkSecurityGroups/read",),
)
def open_admin_ports(ctx: AzureContext) -> CheckResult:
    client = ctx.client(NetworkManagementClient)
    if ctx.resource_group:
        groups = client.network_security_groups.list(ctx.resource_group)
    else:
        groups = client.network_security_groups.list_all()
    findings = []
    for nsg in groups:
        for rule in prop(nsg, "security_rules", []) or []:
            ports, sources = _flagged(rule)
            if not ports:
                continue
            names = " and ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
            findings.append(
                Finding(
                    "EXP-02",
                    "SSH or RDP open to the internet",
                    Severity.HIGH,
                    rule.id or nsg.id,
                    f"{nsg.name} rule {rule.name} allows {names} from {', '.join(sources)}.",
                    "Deny the rule or limit it to known address ranges; reach VMs through Azure "
                    "Bastion or just-in-time access.",
                    nsg.location or "",
                )
            )
    return CheckResult(findings)
