"""HYG-02 unattached managed disks and HYG-03 unused public IP addresses."""

from __future__ import annotations

from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.network import NetworkManagementClient

from healthcheck.azure.context import AzureContext, prop, text
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Finding, Severity


@check(
    "HYG-02",
    "Unattached managed disk",
    "azure",
    Severity.MEDIUM,
    ("Microsoft.Compute/disks/read",),
)
def unattached_disks(ctx: AzureContext) -> CheckResult:
    client = ctx.client(ComputeManagementClient)
    if ctx.resource_group:
        disks = client.disks.list_by_resource_group(ctx.resource_group)
    else:
        disks = client.disks.list()
    findings = []
    for disk in disks:
        state = text(prop(disk, "disk_state"))
        if state != "unattached" or prop(disk, "managed_by"):
            continue
        size = prop(disk, "disk_size_gb", "?")
        findings.append(
            Finding(
                "HYG-02",
                "Unattached managed disk",
                Severity.MEDIUM,
                disk.id,
                f"{disk.name} ({size} GiB) is attached to nothing; it is still billed.",
                "Snapshot it if the data matters, then delete it.",
                disk.location or "",
            )
        )
    return CheckResult(findings)


@check(
    "HYG-03",
    "Unused public IP address",
    "azure",
    Severity.LOW,
    ("Microsoft.Network/publicIPAddresses/read",),
)
def unused_public_ips(ctx: AzureContext) -> CheckResult:
    client = ctx.client(NetworkManagementClient)
    if ctx.resource_group:
        ips = client.public_ip_addresses.list(ctx.resource_group)
    else:
        ips = client.public_ip_addresses.list_all()
    findings = []
    for ip in ips:
        if prop(ip, "ip_configuration") or prop(ip, "nat_gateway"):
            continue
        address = prop(ip, "ip_address", "not allocated")
        findings.append(
            Finding(
                "HYG-03",
                "Unused public IP address",
                Severity.LOW,
                ip.id,
                f"{ip.name} ({address}) is associated with nothing; Standard public IPs are "
                "billed hourly.",
                "Delete it, or associate it with the resource it was meant for.",
                ip.location or "",
            )
        )
    return CheckResult(findings)
