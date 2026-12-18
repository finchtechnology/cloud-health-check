"""COV-01 code coverage (the lead finding) and HYG-01 untagged resources."""

from __future__ import annotations

from healthcheck.aws.context import AwsContext
from healthcheck.aws.inventory import PERMISSIONS, Resource, inventory
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Coverage, Finding, Severity
from healthcheck.state import is_managed

MANAGED_BY_KEYS = ("managed_by", "managedby", "managed-by")


def tagged_terraform(tags: dict[str, str]) -> bool:
    """True for a managed_by = Terraform tag (key and value in any case)."""
    return any(k.lower() in MANAGED_BY_KEYS and v.lower() == "terraform" for k, v in tags.items())


def _managed(res: Resource, ctx: AwsContext) -> bool:
    if ctx.state_ids is not None:
        return is_managed(res.ids, ctx.state_ids)
    return tagged_terraform(res.tags)


@check("COV-01", "Code coverage", "aws", Severity.INFO, PERMISSIONS)
def code_coverage(ctx: AwsContext) -> CheckResult:
    resources = inventory(ctx)
    unmanaged = sorted((r for r in resources if not _managed(r, ctx)), key=lambda r: r.arn)
    method = "state" if ctx.state_ids is not None else "tag"
    coverage = Coverage(
        managed=len(resources) - len(unmanaged),
        total=len(resources),
        method=method,
        unmanaged=tuple(r.arn for r in unmanaged),
    )
    return CheckResult(coverage=coverage)


@check("HYG-01", "Untagged resource", "aws", Severity.LOW, PERMISSIONS)
def untagged(ctx: AwsContext) -> CheckResult:
    findings = [
        Finding(
            "HYG-01",
            "Untagged resource",
            Severity.LOW,
            r.arn,
            f"{r.label} has no tags besides Name, so its owner, environment and cost are unknown.",
            "Tag it with at least owner, environment and managed_by (default_tags in Terraform).",
            r.region,
        )
        for r in inventory(ctx)
        if not {k for k in r.tags if k != "Name"}
    ]
    return CheckResult(findings)
