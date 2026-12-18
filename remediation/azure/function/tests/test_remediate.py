"""Azure remediation against stubbed SDK clients that return real SDK models, in both modes.

The events are shaped like Event Grid ResourceWriteSuccess events for the Project 2 Azure mess: a
storage account allowing anonymous access, an NSG rule opening SSH to the internet, and resources
without tags. The subscription ID is all zeros, so no real ID is ever in the repo.
"""

from __future__ import annotations

import json
from types import SimpleNamespace

import pytest
from azure.core.exceptions import HttpResponseError
from azure.mgmt.network import models as nm
from azure.mgmt.resource.resources import models as rm
from azure.mgmt.storage import models as sm

import remediate

SUB = "00000000-0000-0000-0000-000000000000"
RG = "rg-demo"
BASE = f"/subscriptions/{SUB}/resourceGroups/{RG}/providers"
STORAGE_ID = f"{BASE}/Microsoft.Storage/storageAccounts/clickopsdata"
NSG_ID = f"{BASE}/Microsoft.Network/networkSecurityGroups/app-nsg"
DISK_ID = f"{BASE}/Microsoft.Compute/disks/loose-disk"
SELF = "principal-of-the-function"
PERSON = "principal-of-a-person"


def event(operation, uri, principal=PERSON, status="Succeeded"):
    return {
        "subject": uri,
        "eventType": "Microsoft.Resources.ResourceWriteSuccess",
        "data": {
            "operationName": operation,
            "resourceUri": uri,
            "status": status,
            "authorization": {"evidence": {"principalId": principal}},
            "claims": {"name": "Portal User"},
        },
    }


def rule(name, port, source, access="Allow"):
    return nm.SecurityRule(
        id=f"{NSG_ID}/securityRules/{name}",
        name=name,
        properties=nm.SecurityRulePropertiesFormat(
            protocol="Tcp",
            access=access,
            direction="Inbound",
            priority=100,
            source_address_prefix=source,
            destination_port_range=port,
        ),
    )


class Poller:
    def result(self):
        return None


class Stubs:
    """Records every write; reads return the models given."""

    def __init__(self, account=None, nsg=None, tags=None, deny=False):
        self.writes: list[tuple] = []
        self.deny = deny

        def read(value):
            def fn(*args, **kwargs):
                if self.deny:
                    raise HttpResponseError(
                        message="AuthorizationFailed",
                        response=SimpleNamespace(
                            status_code=403, reason="Forbidden", headers={}, text=lambda: ""
                        ),
                    )
                return value

            return fn

        def write(name):
            def fn(*args, **kwargs):
                self.writes.append((name, *args))
                return Poller()

            return fn

        self.storage = SimpleNamespace(
            storage_accounts=SimpleNamespace(
                get_properties=read(account), update=write("storage.update")
            )
        )
        self.network = SimpleNamespace(
            network_security_groups=SimpleNamespace(get=read(nsg)),
            security_rules=SimpleNamespace(begin_delete=write("rule.delete")),
        )
        self.resources = SimpleNamespace(
            tags=SimpleNamespace(
                get_at_scope=read(rm.TagsResource(properties=rm.Tags(tags=tags or {}))),
                begin_update_at_scope=write("tags.update"),
            )
        )


def public_account(tags=None, public=True):
    return sm.StorageAccount(
        id=STORAGE_ID,
        name="clickopsdata",
        location="eastus",
        tags=tags,
        properties=sm.StorageAccountProperties(allow_blob_public_access=public),
    )


def open_nsg(tags=None):
    return nm.NetworkSecurityGroup(
        id=NSG_ID,
        name="app-nsg",
        location="eastus",
        tags=tags,
        properties=nm.NetworkSecurityGroupPropertiesFormat(
            security_rules=[
                rule("ssh", "22", "Internet"),
                rule("http", "80", "Internet"),
                rule("rdp-inside", "3389", "10.0.0.0/8"),
                rule("ssh-denied", "22", "*", access="Deny"),
            ]
        ),
    )


@pytest.fixture(autouse=True)
def settings(monkeypatch):
    monkeypatch.delenv("MODE", raising=False)
    monkeypatch.setenv("EXEMPT_PRINCIPALS", json.dumps([SELF]))


def enforce(monkeypatch):
    monkeypatch.setenv("MODE", "enforce")


def run(evt, stubs):
    return remediate.handle(evt, clients=stubs)


# public-access -----------------------------------------------------------------------------
def test_public_storage_notify_logs_without_writing(capsys):
    stubs = Stubs(account=public_account(), tags={"environment": "demo"})
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID), stubs)
    assert [a["fix"] for a in out["actions"]] == ["public-access"]
    assert out["actions"][0]["fixed"] is False
    assert out["actor"] == "Portal User"
    assert stubs.writes == []
    line = json.loads(capsys.readouterr().out.strip().splitlines()[0])
    assert line["mode"] == "notify" and line["fix"] == "public-access"


def test_public_storage_enforce_turns_anonymous_access_off(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(account=public_account(), tags={"environment": "demo"})
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID), stubs)
    assert out["actions"][0]["fixed"] is True
    (name, rg, account, params) = stubs.writes[0]
    assert (name, rg, account) == ("storage.update", RG, "clickopsdata")
    assert params.as_dict() == {"properties": {"allowBlobPublicAccess": False}}


def test_private_storage_is_left_alone(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(account=public_account(public=False), tags={"environment": "demo"})
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID), stubs)
    assert out["actions"] == [] and stubs.writes == []


def test_terraform_managed_storage_is_left_alone(monkeypatch):
    enforce(monkeypatch)
    managed = {"managed_by": "Terraform"}
    stubs = Stubs(account=public_account(tags=managed), tags=managed)
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID), stubs)
    assert out["actions"] == [] and stubs.writes == []


# open-admin --------------------------------------------------------------------------------
def test_open_ssh_rule_notify(monkeypatch):
    stubs = Stubs(nsg=open_nsg())
    out = run(
        event(
            "Microsoft.Network/networkSecurityGroups/securityRules/write",
            f"{NSG_ID}/securityRules/ssh",
        ),
        stubs,
    )
    assert [a["fix"] for a in out["actions"]] == ["open-admin"]
    action = out["actions"][0]
    assert action["resource"] == NSG_ID
    assert "ssh: SSH (22) from Internet" in action["detail"]
    assert "rdp-inside" not in action["detail"] and "ssh-denied" not in action["detail"]
    assert stubs.writes == []


def test_open_ssh_rule_enforce_deletes_only_the_open_rule(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(nsg=open_nsg())
    out = run(event("Microsoft.Network/networkSecurityGroups/write", NSG_ID), stubs)
    assert out["actions"][0]["fixed"] is True
    assert stubs.writes == [("rule.delete", RG, "app-nsg", "ssh")]


def test_terraform_managed_nsg_is_left_alone(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(nsg=open_nsg(tags={"Managed_By": "terraform"}))
    out = run(event("Microsoft.Network/networkSecurityGroups/write", NSG_ID), stubs)
    assert out["actions"] == [] and stubs.writes == []


# needs-owner -------------------------------------------------------------------------------
def test_untagged_disk_notify_and_enforce(monkeypatch):
    stubs = Stubs(tags={})
    out = run(event("Microsoft.Compute/disks/write", DISK_ID), stubs)
    assert [(a["fix"], a["fixed"]) for a in out["actions"]] == [("needs-owner", False)]

    enforce(monkeypatch)
    stubs = Stubs(tags={})
    out = run(event("Microsoft.Compute/disks/write", DISK_ID), stubs)
    assert out["actions"][0]["fixed"] is True
    (name, scope, patch) = stubs.writes[0]
    assert (name, scope) == ("tags.update", DISK_ID)
    assert patch.operation == "Merge" and patch.properties.tags == {"needs-owner": "true"}


def test_tagged_resource_is_left_alone(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(tags={"owner": "data-team"})
    out = run(event("Microsoft.Compute/disks/write", DISK_ID), stubs)
    assert out["actions"] == [] and stubs.writes == []


def test_untagged_public_storage_gets_both_fixes(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(account=public_account(), tags={})
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID), stubs)
    assert [a["fix"] for a in out["actions"]] == ["public-access", "needs-owner"]
    assert [w[0] for w in stubs.writes] == ["storage.update", "tags.update"]


# skips and failures ------------------------------------------------------------------------
def test_exempt_principal_is_skipped(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(account=public_account(), tags={})
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID, principal=SELF), stubs)
    assert out["actions"] == [] and stubs.writes == []


def test_failed_operation_is_skipped(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(account=public_account(), tags={})
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID, status="Failed"), stubs)
    assert out["actions"] == []


def test_other_operations_do_nothing(monkeypatch):
    enforce(monkeypatch)
    stubs = Stubs(tags={})
    for operation, uri in [
        ("Microsoft.Resources/tags/write", STORAGE_ID),
        ("Microsoft.Web/sites/write", f"{BASE}/Microsoft.Web/sites/app"),
        ("Microsoft.Storage/storageAccounts/write", "/subscriptions/x/not-a-resource"),
    ]:
        assert run(event(operation, uri), stubs)["actions"] == []
    assert stubs.writes == []


def test_unknown_mode_stays_notify(monkeypatch):
    monkeypatch.setenv("MODE", "fix-everything")
    stubs = Stubs(account=public_account(), tags={"environment": "demo"})
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID), stubs)
    assert out["mode"] == "notify" and stubs.writes == []


def test_no_access_is_logged_not_raised():
    stubs = Stubs(account=public_account(), tags={}, deny=True)
    out = run(event("Microsoft.Storage/storageAccounts/write", STORAGE_ID), stubs)
    assert [a["fix"] for a in out["actions"]] == ["public-access", "needs-owner"]
    assert all("Could not check" in a["detail"] and "403" in a["detail"] for a in out["actions"])


def test_operations_match_the_terraform_filter():
    """The Event Grid subscription forwards exactly the operations the function handles."""
    from pathlib import Path

    main_tf = (Path(__file__).parents[3] / "terraform" / "azure" / "main.tf").read_text()
    forwarded = {
        op.lower()
        for op in main_tf.split("operations = [", 1)[1].split("]", 1)[0].replace('"', "").split(",")
        if op.strip()
    }
    assert {op.strip() for op in forwarded} == remediate.OPERATIONS
