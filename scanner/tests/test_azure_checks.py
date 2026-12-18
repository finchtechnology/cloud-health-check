"""Azure checks against stubbed SDK clients that return real SDK models, shaped like the Project 2
Azure mess: an NSG allowing SSH from the internet, a storage account allowing anonymous access, a
loose disk and public IP, and one resource already managed by Terraform."""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from azure.mgmt.compute import ComputeManagementClient
from azure.mgmt.compute import models as cm
from azure.mgmt.network import NetworkManagementClient
from azure.mgmt.network import models as nm
from azure.mgmt.resource.resources import ResourceManagementClient
from azure.mgmt.resource.resources import models as rm
from azure.mgmt.storage import StorageManagementClient
from azure.mgmt.storage import models as sm
from conftest import SUBSCRIPTION

from healthcheck.azure.context import AzureContext, prop
from healthcheck.azure.coverage import code_coverage, untagged
from healthcheck.azure.exposure import open_admin_ports, storage_public_access
from healthcheck.azure.hygiene import unattached_disks, unused_public_ips
from healthcheck.azure.inventory import inventory
from healthcheck.findings import Severity

RG = "rg-demo"
BASE = f"/subscriptions/{SUBSCRIPTION}/resourceGroups/{RG}/providers"


def rid(kind: str, name: str) -> str:
    return f"{BASE}/{kind}/{name}"


def rule(name, port, source, access="Allow", direction="Inbound", protocol="Tcp", **extra):
    return nm.SecurityRule(
        id=rid("Microsoft.Network/networkSecurityGroups", f"app-nsg/securityRules/{name}"),
        name=name,
        properties=nm.SecurityRulePropertiesFormat(
            protocol=protocol,
            access=access,
            direction=direction,
            priority=100,
            source_address_prefix=source,
            destination_port_range=port,
            **extra,
        ),
    )


NSG = nm.NetworkSecurityGroup(
    id=rid("Microsoft.Network/networkSecurityGroups", "app-nsg"),
    name="app-nsg",
    location="eastus",
    properties=nm.NetworkSecurityGroupPropertiesFormat(
        security_rules=[
            rule("ssh", "22", "Internet"),
            rule("http", "80", "Internet"),
            rule("rdp-inside", "3389", "10.0.0.0/8"),
            rule("ssh-denied", "22", "*", access="Deny"),
            rule("outbound-any", "*", "*", direction="Outbound"),
            rule("range", "3000-4000", "0.0.0.0/0"),
            rule("udp", "22", "*", protocol="Udp"),
            nm.SecurityRule(
                id=rid("Microsoft.Network/networkSecurityGroups", "app-nsg/securityRules/list"),
                name="list",
                properties=nm.SecurityRulePropertiesFormat(
                    protocol="*",
                    access="Allow",
                    direction="Inbound",
                    priority=110,
                    source_address_prefixes=["203.0.113.0/24", "*"],
                    destination_port_ranges=["443", "20-25"],
                ),
            ),
        ]
    ),
)

STORAGE = [
    sm.StorageAccount(
        id=rid("Microsoft.Storage/storageAccounts", "openacct"),
        name="openacct",
        location="eastus",
        properties=sm.StorageAccountProperties(allow_blob_public_access=True),
    ),
    sm.StorageAccount(
        id=rid("Microsoft.Storage/storageAccounts", "lockedacct"),
        name="lockedacct",
        location="eastus",
        properties=sm.StorageAccountProperties(allow_blob_public_access=False),
    ),
]

DISKS = [
    cm.Disk(
        id=rid("Microsoft.Compute/disks", "loose"),
        name="loose",
        location="eastus",
        properties=cm.DiskProperties(disk_size_gb=4, disk_state="Unattached"),
    ),
    cm.Disk(
        id=rid("Microsoft.Compute/disks", "os"),
        name="os",
        location="eastus",
        managed_by=rid("Microsoft.Compute/virtualMachines", "vm"),
        properties=cm.DiskProperties(disk_size_gb=30, disk_state="Attached"),
    ),
]

IPS = [
    nm.PublicIPAddress(
        id=rid("Microsoft.Network/publicIPAddresses", "spare"),
        name="spare",
        location="eastus",
        properties=nm.PublicIPAddressPropertiesFormat(ip_address="198.51.100.7"),
    ),
    nm.PublicIPAddress(
        id=rid("Microsoft.Network/publicIPAddresses", "used"),
        name="used",
        location="eastus",
        properties=nm.PublicIPAddressPropertiesFormat(
            ip_configuration=nm.IPConfiguration(id="nic-ipconfig")
        ),
    ),
]


def generic(kind, name, tags=None):
    return rm.GenericResourceExpanded(
        id=rid(kind, name), name=name, type=kind, location="eastus", tags=tags
    )


RESOURCES = [
    generic("Microsoft.Network/virtualNetworks", "clickops-vnet"),
    generic("Microsoft.Network/networkSecurityGroups", "app-nsg"),
    generic("Microsoft.Storage/storageAccounts", "openacct", {"owner": "data"}),
    generic("Microsoft.Storage/storageAccounts", "lockedacct", {"managed_by": "Terraform"}),
    generic("Microsoft.Compute/disks", "loose"),
    generic("Microsoft.Network/publicIPAddresses", "spare"),
    generic("Microsoft.Network/networkWatchers", "NetworkWatcher_eastus"),
]


class _Calls:
    """Records which list method a check used, so scope handling can be checked."""

    def __init__(self, **methods):
        self.calls = []
        for name, items in methods.items():
            setattr(self, name, self._recorder(name, items))

    def _recorder(self, name, items):
        def method(*args):
            self.calls.append((name, args))
            return iter(items)

        return method


@pytest.fixture
def stubs():
    return {
        "resources": _Calls(list_by_resource_group=RESOURCES, list=RESOURCES),
        "nsgs": _Calls(list=[NSG], list_all=[NSG]),
        "ips": _Calls(list=IPS, list_all=IPS),
        "storage": _Calls(list_by_resource_group=STORAGE, list=STORAGE),
        "disks": _Calls(list_by_resource_group=DISKS, list=DISKS),
    }


def make_ctx(stubs, resource_group=RG):
    ctx = AzureContext(credential=None, subscription_id=SUBSCRIPTION, resource_group=resource_group)
    clients = {
        ResourceManagementClient: SimpleNamespace(resources=stubs["resources"]),
        NetworkManagementClient: SimpleNamespace(
            network_security_groups=stubs["nsgs"], public_ip_addresses=stubs["ips"]
        ),
        StorageManagementClient: SimpleNamespace(storage_accounts=stubs["storage"]),
        ComputeManagementClient: SimpleNamespace(disks=stubs["disks"]),
    }
    for cls, client in clients.items():
        ctx.cache[f"client:{cls.__module__}.{cls.__name__}"] = client
    return ctx


@pytest.fixture
def ctx(stubs):
    return make_ctx(stubs)


def test_prop_reads_flattened_and_nested():
    assert prop(STORAGE[0], "allow_blob_public_access") is True
    assert prop(SimpleNamespace(properties=SimpleNamespace(x=1)), "x") == 1
    assert prop(SimpleNamespace(), "x", "d") == "d"


def test_inventory_skips_network_watchers(ctx):
    names = [r.name for r in inventory(ctx)]
    assert "NetworkWatcher_eastus" not in names
    assert len(names) == 6


def test_coverage_by_tag(ctx):
    cov = code_coverage(ctx).coverage
    assert (cov.managed, cov.total, cov.method) == (1, 6, "tag")
    assert not any("lockedacct" in r for r in cov.unmanaged)


def test_coverage_by_state_ignores_case(ctx):
    from healthcheck.state import ids_from_state

    state = {
        "resources": [
            {
                "mode": "managed",
                "type": "azurerm_virtual_network",
                "instances": [
                    {
                        "attributes": {
                            "id": rid("microsoft.network/virtualnetworks", "clickops-vnet").upper()
                        }
                    }
                ],
            }
        ]
    }
    ctx.state_ids = ids_from_state(state)
    cov = code_coverage(ctx).coverage
    assert (cov.managed, cov.method) == (1, "state")
    assert not any("clickops-vnet" in r for r in cov.unmanaged)


def test_ignore(ctx):
    ctx.ignore = ("*/providers/Microsoft.Compute/*",)
    assert "loose" not in [r.name for r in inventory(ctx)]


def test_untagged(ctx):
    names = sorted(f.resource.rsplit("/", 1)[1] for f in untagged(ctx).findings)
    assert names == ["app-nsg", "clickops-vnet", "loose", "spare"]


def test_open_admin_ports(ctx):
    findings = open_admin_ports(ctx).findings
    by_rule = {f.resource.rsplit("/", 1)[1]: f.detail for f in findings}
    assert set(by_rule) == {"ssh", "list", "range"}
    assert "RDP (3389) from 0.0.0.0/0" in by_rule["range"]  # 3000-4000 takes in 3389
    assert "SSH (22) from Internet" in by_rule["ssh"]
    assert "SSH (22) from *" in by_rule["list"]
    assert all(f.severity is Severity.HIGH for f in findings)


def test_storage_public_access(ctx):
    findings = storage_public_access(ctx).findings
    assert [f.resource.rsplit("/", 1)[1] for f in findings] == ["openacct"]


def test_unattached_disks_and_ips(ctx):
    assert [f.resource.rsplit("/", 1)[1] for f in unattached_disks(ctx).findings] == ["loose"]
    ips = unused_public_ips(ctx).findings
    assert [f.resource.rsplit("/", 1)[1] for f in ips] == ["spare"]
    assert "198.51.100.7" in ips[0].detail


def test_resource_group_scope_uses_group_calls(stubs):
    ctx = make_ctx(stubs)
    for fn in (
        inventory,
        open_admin_ports,
        storage_public_access,
        unattached_disks,
        unused_public_ips,
    ):
        fn(ctx)
    assert stubs["resources"].calls == [("list_by_resource_group", (RG,))]
    assert stubs["nsgs"].calls == [("list", (RG,))]
    assert stubs["storage"].calls == [("list_by_resource_group", (RG,))]


def test_subscription_scope_uses_subscription_calls(stubs):
    ctx = make_ctx(stubs, resource_group=None)
    for fn in (
        inventory,
        open_admin_ports,
        storage_public_access,
        unattached_disks,
        unused_public_ips,
    ):
        fn(ctx)
    assert stubs["resources"].calls == [("list", ())]
    assert stubs["nsgs"].calls == [("list_all", ())]
    assert stubs["ips"].calls == [("list_all", ())]
    assert stubs["disks"].calls == [("list", ())]


def test_full_scan_from_cli(stubs, tmp_path, monkeypatch):
    from click.testing import CliRunner

    from healthcheck import cli
    from healthcheck.azure import context as azure_context

    def fake_build(subscription_id, resource_group, credential=None):
        return make_ctx(stubs, resource_group)

    monkeypatch.setattr(azure_context, "build_context", fake_build)
    monkeypatch.setattr("healthcheck.azure.build_context", fake_build)
    state = {
        "resources": [
            {
                "mode": "managed",
                "type": "azurerm_storage_account",
                "instances": [
                    {"attributes": {"id": rid("Microsoft.Storage/storageAccounts", "openacct")}}
                ],
            }
        ]
    }
    (tmp_path / "s.tfstate").write_text(json.dumps(state))
    out = tmp_path / "report"
    res = CliRunner().invoke(
        cli.main,
        [
            "scan",
            "azure",
            "--subscription-id",
            SUBSCRIPTION,
            "--resource-group",
            RG,
            "--state",
            str(tmp_path / "s.tfstate"),
            "--output-dir",
            str(out),
            "--fail-on",
            "high",
        ],
    )
    assert res.exit_code == 2, res.output
    md = (out / "report.md").read_text()
    assert "**Code coverage: 17%** (1 of 6 resources" in md
    assert "measured by Terraform state" in md
    assert "Checks run: COV-01, EXP-01, EXP-02, HYG-01, HYG-02, HYG-03" in md
    assert "Not covered by this scan" in md and "Entra ID" in md
    assert SUBSCRIPTION not in md
    assert SUBSCRIPTION not in (out / "report.html").read_text()
