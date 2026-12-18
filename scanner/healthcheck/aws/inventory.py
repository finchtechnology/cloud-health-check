"""The AWS resource inventory that code coverage and the tagging check count.

It lists the resource types a hand-built environment usually holds: VPCs, subnets, security
groups, internet gateways, instances, volumes, Elastic IPs, Lambda functions (per region), and S3
buckets, IAM roles and IAM users (global). AWS-made defaults are left out: the default VPC and its
subnets and internet gateway, default security groups, service-linked and reserved roles, and
instances' root volumes (Terraform manages them through the instance).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatch

from botocore.exceptions import ClientError

from healthcheck.aws.context import AwsContext

PERMISSIONS = (
    "ec2:DescribeVpcs",
    "ec2:DescribeSubnets",
    "ec2:DescribeSecurityGroups",
    "ec2:DescribeInternetGateways",
    "ec2:DescribeInstances",
    "ec2:DescribeVolumes",
    "ec2:DescribeAddresses",
    "lambda:ListFunctions",
    "lambda:ListTags",
    "s3:ListAllMyBuckets",
    "s3:GetBucketTagging",
    "iam:ListRoles",
    "iam:ListRoleTags",
    "iam:ListUsers",
    "iam:ListUserTags",
)


@dataclass(frozen=True)
class Resource:
    arn: str
    type: str  # such as "ec2:vpc" or "s3:bucket"
    name: str
    region: str
    tags: dict[str, str] = field(default_factory=dict, hash=False)
    ids: tuple[str, ...] = ()  # what Terraform state may hold for it: ARN, ID, name

    @property
    def label(self) -> str:
        return f"{self.type} {self.name}"


def _tags(items: list[dict] | None) -> dict[str, str]:
    return {t["Key"]: t.get("Value", "") for t in items or []}


def _paged(client, operation: str, key: str, **kwargs) -> list[dict]:
    out: list[dict] = []
    for page in client.get_paginator(operation).paginate(**kwargs):
        out += page.get(key, [])
    return out


def _ec2(ctx: AwsContext, region: str) -> list[Resource]:
    ec2 = ctx.client("ec2", region)
    acct = ctx.account_id

    def arn(kind: str, rid: str) -> str:
        return f"arn:aws:ec2:{region}:{acct}:{kind}/{rid}"

    def res(kind: str, rid: str, tags: dict[str, str]) -> Resource:
        return Resource(
            arn(kind, rid),
            f"ec2:{kind}",
            tags.get("Name", rid),
            region,
            tags,
            (arn(kind, rid), rid),
        )

    found: list[Resource] = []
    vpcs = _paged(ec2, "describe_vpcs", "Vpcs")
    default_vpcs = {v["VpcId"] for v in vpcs if v.get("IsDefault")}
    for v in vpcs:
        if v["VpcId"] not in default_vpcs:
            found.append(res("vpc", v["VpcId"], _tags(v.get("Tags"))))
    for s in _paged(ec2, "describe_subnets", "Subnets"):
        if s["VpcId"] not in default_vpcs:
            found.append(res("subnet", s["SubnetId"], _tags(s.get("Tags"))))
    for g in _paged(ec2, "describe_security_groups", "SecurityGroups"):
        if g["GroupName"] != "default":
            found.append(res("security-group", g["GroupId"], _tags(g.get("Tags"))))
    for igw in _paged(ec2, "describe_internet_gateways", "InternetGateways"):
        vpc_ids = {a.get("VpcId") for a in igw.get("Attachments", [])}
        if not vpc_ids & default_vpcs:
            found.append(res("internet-gateway", igw["InternetGatewayId"], _tags(igw.get("Tags"))))
    roots: set[tuple[str, str]] = set()  # (instance, root device name)
    for r in _paged(ec2, "describe_instances", "Reservations"):
        for i in r.get("Instances", []):
            if i["State"]["Name"] not in ("terminated", "shutting-down"):
                found.append(res("instance", i["InstanceId"], _tags(i.get("Tags"))))
                roots.add((i["InstanceId"], i.get("RootDeviceName", "")))
    for vol in _paged(ec2, "describe_volumes", "Volumes"):
        attached = {(a.get("InstanceId"), a.get("Device")) for a in vol.get("Attachments", [])}
        if attached & roots:
            continue
        found.append(res("volume", vol["VolumeId"], _tags(vol.get("Tags"))))
    for a in ec2.describe_addresses().get("Addresses", []):
        if "AllocationId" in a:
            found.append(res("elastic-ip", a["AllocationId"], _tags(a.get("Tags"))))
    return found


def _lambda(ctx: AwsContext, region: str) -> list[Resource]:
    client = ctx.client("lambda", region)
    found = []
    for fn in _paged(client, "list_functions", "Functions"):
        tags = client.list_tags(Resource=fn["FunctionArn"]).get("Tags", {})
        found.append(
            Resource(
                fn["FunctionArn"],
                "lambda:function",
                fn["FunctionName"],
                region,
                tags,
                (fn["FunctionArn"], fn["FunctionName"]),
            )
        )
    return found


def _s3(ctx: AwsContext) -> list[Resource]:
    s3 = ctx.client("s3")
    found = []
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            tags = _tags(s3.get_bucket_tagging(Bucket=name).get("TagSet"))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchTagSet":
                raise
            tags = {}
        arn = f"arn:aws:s3:::{name}"
        found.append(
            Resource(arn, "s3:bucket", name, b.get("BucketRegion", "global"), tags, (arn, name))
        )
    return found


def _iam(ctx: AwsContext) -> list[Resource]:
    iam = ctx.client("iam")
    found = []
    for role in _paged(iam, "list_roles", "Roles"):
        if role["Path"].startswith(("/aws-service-role/", "/aws-reserved/")):
            continue
        tags = _tags(iam.list_role_tags(RoleName=role["RoleName"]).get("Tags"))
        found.append(
            Resource(
                role["Arn"],
                "iam:role",
                role["RoleName"],
                "global",
                tags,
                (role["Arn"], role["RoleName"]),
            )
        )
    for user in _paged(iam, "list_users", "Users"):
        tags = _tags(iam.list_user_tags(UserName=user["UserName"]).get("Tags"))
        found.append(
            Resource(
                user["Arn"],
                "iam:user",
                user["UserName"],
                "global",
                tags,
                (user["Arn"], user["UserName"]),
            )
        )
    return found


def inventory(ctx: AwsContext) -> list[Resource]:
    """Every counted resource in the scanned regions, minus ignored ARNs. Cached per scan."""
    if "inventory" not in ctx.cache:
        found: list[Resource] = []
        for region in ctx.regions:
            found += _ec2(ctx, region) + _lambda(ctx, region)
        found += _s3(ctx) + _iam(ctx)
        ctx.cache["inventory"] = [
            r for r in found if not any(fnmatch(r.arn, pattern) for pattern in ctx.ignore)
        ]
    return ctx.cache["inventory"]
