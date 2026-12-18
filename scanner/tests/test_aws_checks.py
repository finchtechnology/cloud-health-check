"""AWS checks against a small hand-built environment in moto."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import boto3
import pytest
from conftest import ACCOUNT
from moto import mock_aws

from healthcheck.aws import build_context
from healthcheck.aws.coverage import code_coverage, tagged_terraform, untagged
from healthcheck.aws.exposure import bucket_public_access, open_admin_ports
from healthcheck.aws.hygiene import unattached_volumes, unused_eips
from healthcheck.aws.identity import access_key_age, old_keys, root_account
from healthcheck.aws.inventory import inventory
from healthcheck.findings import Severity

REGION = "us-east-1"
TF_TAG = [{"Key": "managed_by", "Value": "Terraform"}]


@pytest.fixture
def env():
    """A small mess: one tagged VPC, one untagged, open and closed rules, loose volume and IP,
    two buckets, a Terraform-tagged role and an untagged user."""
    with mock_aws():
        ec2 = boto3.client("ec2", region_name=REGION)
        s3 = boto3.client("s3", region_name=REGION)
        iam = boto3.client("iam")

        tagged_vpc = ec2.create_vpc(
            CidrBlock="10.1.0.0/16",
            TagSpecifications=[{"ResourceType": "vpc", "Tags": TF_TAG}],
        )["Vpc"]["VpcId"]
        vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
        subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.0.1.0/24")["Subnet"]["SubnetId"]

        ssh = ec2.create_security_group(GroupName="web", Description="x", VpcId=vpc)["GroupId"]
        ec2.authorize_security_group_ingress(
            GroupId=ssh,
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 22,
                    "ToPort": 22,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                },
            ],
        )
        inside = ec2.create_security_group(GroupName="rdp-inside", Description="x", VpcId=vpc)
        ec2.authorize_security_group_ingress(
            GroupId=inside["GroupId"],
            IpPermissions=[
                {
                    "IpProtocol": "tcp",
                    "FromPort": 3389,
                    "ToPort": 3389,
                    "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                }
            ],
        )
        anything = ec2.create_security_group(GroupName="all-v6", Description="x", VpcId=vpc)
        ec2.authorize_security_group_ingress(
            GroupId=anything["GroupId"],
            IpPermissions=[{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}],
        )

        ami = ec2.describe_images()["Images"][0]["ImageId"]
        instance = ec2.run_instances(
            ImageId=ami,
            MinCount=1,
            MaxCount=1,
            InstanceType="t4g.nano",
            SubnetId=subnet,
        )["Instances"][0]["InstanceId"]
        volume = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8)["VolumeId"]
        eip = ec2.allocate_address(Domain="vpc")["AllocationId"]

        s3.create_bucket(Bucket="finch-open")
        s3.create_bucket(Bucket="finch-locked")
        s3.put_public_access_block(
            Bucket="finch-locked",
            PublicAccessBlockConfiguration={
                s: True
                for s in (
                    "BlockPublicAcls",
                    "IgnorePublicAcls",
                    "BlockPublicPolicy",
                    "RestrictPublicBuckets",
                )
            },
        )
        s3.put_bucket_tagging(Bucket="finch-locked", Tagging={"TagSet": TF_TAG})

        iam.create_role(RoleName="app", AssumeRolePolicyDocument="{}", Tags=TF_TAG)
        iam.create_user(UserName="deploy")
        iam.create_access_key(UserName="deploy")

        ctx = build_context(None, [REGION])
        ctx.ids = {
            "tagged_vpc": tagged_vpc,
            "vpc": vpc,
            "subnet": subnet,
            "ssh": ssh,
            "all_v6": anything["GroupId"],
            "instance": instance,
            "volume": volume,
            "eip": eip,
        }
        yield ctx


def _types(ctx):
    return sorted(r.type for r in inventory(ctx))


def test_inventory_leaves_out_aws_defaults(env):
    resources = inventory(env)
    ids = {r.ids[1] for r in resources}
    assert env.ids["vpc"] in ids and env.ids["tagged_vpc"] in ids
    assert env.ids["volume"] in ids  # loose volume counted
    assert not any(r.type == "ec2:vpc" and r.ids[1] not in env.ids.values() for r in resources)
    assert not any(r.name == "default" for r in resources)
    # the instance's root volume is deleted with it, so it isn't counted on its own
    assert _types(env).count("ec2:volume") == 1
    assert {"s3:bucket", "iam:role", "iam:user", "ec2:instance", "ec2:elastic-ip"} <= set(
        _types(env)
    )


def test_coverage_by_tag(env):
    cov = code_coverage(env).coverage
    assert cov.method == "tag"
    assert cov.managed == 3  # tagged VPC, locked bucket, app role
    assert cov.total == len(inventory(env))
    assert "arn:aws:s3:::finch-open" in cov.unmanaged
    assert not any("finch-locked" in arn for arn in cov.unmanaged)


def test_coverage_by_state(env, tmp_path):
    state = {
        "version": 4,
        "resources": [
            {
                "mode": "managed",
                "type": "aws_vpc",
                "instances": [{"attributes": {"id": env.ids["vpc"], "arn": "x"}}],
            },
            {
                "mode": "managed",
                "type": "aws_subnet",
                "instances": [
                    {"attributes": {"id": env.ids["subnet"], "vpc_id": env.ids["tagged_vpc"]}}
                ],
            },
            {
                "mode": "managed",
                "type": "aws_s3_bucket",
                "instances": [{"attributes": {"id": "finch-open"}}],
            },
            {
                "mode": "data",
                "type": "aws_vpc",
                "instances": [{"attributes": {"id": env.ids["tagged_vpc"]}}],
            },
        ],
    }
    from healthcheck.state import load_state_ids

    (tmp_path / "a.tfstate").write_text(json.dumps(state))
    env.state_ids = load_state_ids([str(tmp_path)])
    cov = code_coverage(env).coverage
    assert cov.method == "state"
    assert cov.managed == 3  # vpc, subnet, finch-open; tags no longer count
    unmanaged = " ".join(cov.unmanaged)
    assert env.ids["tagged_vpc"] in unmanaged  # only referenced or read, not managed
    assert "finch-locked" in unmanaged


def test_ignore_globs(env):
    env.ignore = ("arn:aws:iam::*", "arn:aws:s3:::finch-open")
    types = _types(env)
    assert "iam:role" not in types and "iam:user" not in types
    assert not any(r.name == "finch-open" for r in inventory(env))


def test_tag_matching():
    assert tagged_terraform({"ManagedBy": "terraform"})
    assert tagged_terraform({"managed-by": "Terraform"})
    assert not tagged_terraform({"managed_by": "console"})
    assert not tagged_terraform({})


def test_untagged(env):
    found = {f.resource for f in untagged(env).findings}
    assert any(env.ids["vpc"] in r for r in found)
    assert not any(env.ids["tagged_vpc"] in r for r in found)
    assert "arn:aws:s3:::finch-open" in found
    assert all(f.severity is Severity.LOW for f in untagged(env).findings)


def test_open_admin_ports(env):
    findings = open_admin_ports(env).findings
    groups = {f.resource.rsplit("/", 1)[1]: f for f in findings}
    assert set(groups) == {env.ids["ssh"], env.ids["all_v6"]}
    assert "SSH (22) from 0.0.0.0/0" in groups[env.ids["ssh"]].detail
    assert "SSH (22) and RDP (3389) from ::/0" in groups[env.ids["all_v6"]].detail


def test_bucket_public_access(env):
    found = {f.resource for f in bucket_public_access(env).findings}
    assert found == {"arn:aws:s3:::finch-open"}


def test_account_level_block_covers_all_buckets(env):
    boto3.client("s3control", region_name=REGION).put_public_access_block(
        AccountId=env.account_id,
        PublicAccessBlockConfiguration={
            s: True
            for s in (
                "BlockPublicAcls",
                "IgnorePublicAcls",
                "BlockPublicPolicy",
                "RestrictPublicBuckets",
            )
        },
    )
    assert bucket_public_access(env).findings == []


def test_unattached_volume_and_eip(env):
    vols = unattached_volumes(env).findings
    assert [f.resource.rsplit("/", 1)[1] for f in vols] == [env.ids["volume"]]
    assert vols[0].severity is Severity.MEDIUM
    eips = unused_eips(env).findings
    assert [f.resource.rsplit("/", 1)[1] for f in eips] == [env.ids["eip"]]


def test_root_account(env):
    findings = root_account(env).findings
    assert [f.title for f in findings] == ["Root account without MFA"]
    assert findings[0].severity is Severity.CRITICAL


def test_new_access_key_is_not_old(env):
    assert access_key_age(env).findings == []


def test_old_keys_from_report():
    report = (
        "user,arn,access_key_1_active,access_key_1_last_rotated,"
        "access_key_2_active,access_key_2_last_rotated\n"
        "<root_account>,arn:root,true,2020-01-01T00:00:00+00:00,false,N/A\n"
        "old,arn:old,true,2026-01-01T00:00:00+00:00,true,2026-12-01T00:00:00+00:00\n"
        "off,arn:off,false,2020-01-01T00:00:00+00:00,false,N/A\n"
        "none,arn:none,false,N/A,false,N/A\n"
    )
    now = datetime(2026, 12, 18, tzinfo=UTC)
    assert old_keys(report, now) == [("arn:old", "1", 351)]


def test_full_scan_from_cli(env, tmp_path):
    from click.testing import CliRunner

    from healthcheck import cli

    state = {
        "version": 4,
        "resources": [
            {
                "mode": "managed",
                "type": "aws_vpc",
                "instances": [{"attributes": {"id": env.ids["vpc"]}}],
            }
        ],
    }
    (tmp_path / "s.tfstate").write_text(json.dumps(state))
    out = tmp_path / "report"
    res = CliRunner().invoke(
        cli.main,
        [
            "scan",
            "aws",
            "--output-dir",
            str(out),
            "--state",
            str(tmp_path / "s.tfstate"),
            "--ignore",
            "arn:aws:iam::*",
            "--fail-on",
            "critical",
        ],
    )
    assert res.exit_code == 2, res.output  # the root account has no MFA
    md = (out / "report.md").read_text()
    assert "measured by Terraform state" in md
    assert "Checks run: COV-01, EXP-01, EXP-02, HYG-01, HYG-02, HYG-03, IAM-01, IAM-02" in md
    assert ACCOUNT not in md  # moto's account ID is redacted
    assert ":user/deploy" not in md.split("## Findings")[0]  # ignored in the inventory


def test_bad_state_is_a_clean_error(env, tmp_path):
    from click.testing import CliRunner

    from healthcheck import cli

    res = CliRunner().invoke(
        cli.main, ["scan", "aws", "--output-dir", str(tmp_path), "--state", str(tmp_path / "no")]
    )
    assert res.exit_code == 1
    assert "Reading Terraform state failed" in res.output


def _patch_iam(env, monkeypatch, **methods):
    """Make every IAM client the checks create use these methods (clients aren't cached)."""
    make = env.client

    def client(service, region=None):
        c = make(service, region)
        if service == "iam":
            for name, fn in methods.items():
                setattr(c, name, fn)
        return c

    monkeypatch.setattr(env, "client", client)


def test_denied_tag_reads_are_noted_not_fatal(env, monkeypatch):
    """An organization policy can deny tag reads on resources another team owns."""
    from botocore.exceptions import ClientError

    def deny(**kwargs):
        raise ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "explicit deny"}}, "ListUserTags"
        )

    _patch_iam(env, monkeypatch, list_user_tags=deny)
    types = _types(env)
    assert "iam:user" not in types and "iam:role" in types
    assert env.cache["unreadable"] and env.cache["unreadable"][0].startswith("iam:user ")


def test_ignored_resources_are_never_read(env, monkeypatch):
    def boom(**kwargs):
        raise AssertionError("an ignored resource's tags were read")

    _patch_iam(env, monkeypatch, list_user_tags=boom)
    env.ignore = ("arn:aws:iam::*:user/*",)
    assert "iam:user" not in _types(env)
