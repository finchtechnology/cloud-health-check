"""EXP-01 S3 Block Public Access and EXP-02 SSH or RDP open to the internet."""

from __future__ import annotations

from botocore.exceptions import ClientError

from healthcheck.aws.context import AwsContext
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Finding, Severity

BPA_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_CIDRS = ("0.0.0.0/0", "::/0")


def _block(getter) -> dict[str, bool]:
    try:
        return getter()["PublicAccessBlockConfiguration"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] in (
            "NoSuchPublicAccessBlockConfiguration",
            "NoSuchPublicAccessBlock",
        ):
            return {}
        raise


def _all_on(config: dict[str, bool]) -> bool:
    return all(config.get(s) for s in BPA_SETTINGS)


@check(
    "EXP-01",
    "S3 bucket without Block Public Access",
    "aws",
    Severity.HIGH,
    ("s3:GetAccountPublicAccessBlock", "s3:ListAllMyBuckets", "s3:GetBucketPublicAccessBlock"),
)
def bucket_public_access(ctx: AwsContext) -> CheckResult:
    s3control = ctx.client("s3control")
    account = _block(lambda: s3control.get_public_access_block(AccountId=ctx.account_id))
    if _all_on(account):
        return CheckResult()  # the account-level block covers every bucket
    s3 = ctx.client("s3")
    findings = []
    for b in s3.list_buckets().get("Buckets", []):
        config = _block(lambda name=b["Name"]: s3.get_public_access_block(Bucket=name))
        effective = {s: bool(config.get(s) or account.get(s)) for s in BPA_SETTINGS}
        off = [s for s in BPA_SETTINGS if not effective[s]]
        if off:
            findings.append(
                Finding(
                    "EXP-01",
                    "S3 bucket without Block Public Access",
                    Severity.HIGH,
                    f"arn:aws:s3:::{b['Name']}",
                    f"Off for this bucket and the account: {', '.join(off)}.",
                    "Turn on all four Block Public Access settings for the account, or at least "
                    "for the bucket; serve public content through CloudFront instead.",
                    b.get("BucketRegion", ""),
                )
            )
    return CheckResult(findings)


def _covers(rule: dict, port: int) -> bool:
    if rule.get("IpProtocol") == "-1":
        return True
    if rule.get("IpProtocol") not in ("tcp", "6"):
        return False
    return rule.get("FromPort", 0) <= port <= rule.get("ToPort", 65535)


def _open_sources(rule: dict) -> list[str]:
    v4 = [r["CidrIp"] for r in rule.get("IpRanges", []) if r.get("CidrIp") in OPEN_CIDRS]
    v6 = [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", []) if r.get("CidrIpv6") in OPEN_CIDRS]
    return v4 + v6


@check(
    "EXP-02",
    "SSH or RDP open to the internet",
    "aws",
    Severity.HIGH,
    ("ec2:DescribeSecurityGroups",),
)
def open_admin_ports(ctx: AwsContext) -> CheckResult:
    findings = []
    for region in ctx.regions:
        ec2 = ctx.client("ec2", region)
        pages = ec2.get_paginator("describe_security_groups").paginate()
        for group in (g for page in pages for g in page["SecurityGroups"]):
            for rule in group.get("IpPermissions", []):
                sources = _open_sources(rule)
                ports = [p for p in ADMIN_PORTS if _covers(rule, p)]
                if not sources or not ports:
                    continue
                names = " and ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
                findings.append(
                    Finding(
                        "EXP-02",
                        "SSH or RDP open to the internet",
                        Severity.HIGH,
                        f"arn:aws:ec2:{region}:{ctx.account_id}:security-group/{group['GroupId']}",
                        f"{group['GroupName']} allows {names} from {', '.join(sources)}.",
                        "Remove the rule; reach instances through Session Manager, or allow only "
                        "known address ranges.",
                        region,
                    )
                )
    return CheckResult(findings)
