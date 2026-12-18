"""HYG-02 unattached EBS volumes and HYG-03 unassociated Elastic IPs."""

from __future__ import annotations

from healthcheck.aws.context import AwsContext
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Finding, Severity


@check("HYG-02", "Unattached EBS volume", "aws", Severity.MEDIUM, ("ec2:DescribeVolumes",))
def unattached_volumes(ctx: AwsContext) -> CheckResult:
    findings = []
    for region in ctx.regions:
        ec2 = ctx.client("ec2", region)
        pages = ec2.get_paginator("describe_volumes").paginate(
            Filters=[{"Name": "status", "Values": ["available"]}]
        )
        for vol in (v for page in pages for v in page["Volumes"]):
            findings.append(
                Finding(
                    "HYG-02",
                    "Unattached EBS volume",
                    Severity.MEDIUM,
                    f"arn:aws:ec2:{region}:{ctx.account_id}:volume/{vol['VolumeId']}",
                    f"{vol['Size']} GiB {vol['VolumeType']} volume attached to nothing; it is "
                    "still billed.",
                    "Snapshot it if the data matters, then delete it.",
                    region,
                )
            )
    return CheckResult(findings)


@check("HYG-03", "Unused Elastic IP", "aws", Severity.LOW, ("ec2:DescribeAddresses",))
def unused_eips(ctx: AwsContext) -> CheckResult:
    findings = []
    for region in ctx.regions:
        for addr in ctx.client("ec2", region).describe_addresses().get("Addresses", []):
            if addr.get("AssociationId"):
                continue
            findings.append(
                Finding(
                    "HYG-03",
                    "Unused Elastic IP",
                    Severity.LOW,
                    f"arn:aws:ec2:{region}:{ctx.account_id}:elastic-ip/{addr.get('AllocationId')}",
                    f"{addr.get('PublicIp')} is allocated but not associated; public IPv4 "
                    "addresses are billed hourly.",
                    "Release it, or associate it with the resource it was meant for.",
                    region,
                )
            )
    return CheckResult(findings)
