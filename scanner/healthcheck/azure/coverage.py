"""COV-01 code coverage (the lead finding) and HYG-01 untagged resources."""

from __future__ import annotations

from healthcheck.aws.coverage import tagged_terraform
from healthcheck.azure.context import AzureContext
from healthcheck.azure.inventory import PERMISSIONS, Resource, inventory
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Coverage, Finding, Severity
from healthcheck.state import is_managed


def _managed(res: Resource, ctx: AzureContext) -> bool:
    if ctx.state_ids is not None:
        return is_managed([res.id], ctx.state_ids)
    return tagged_terraform(res.tags)


@check("COV-01", "Code coverage", "azure", Severity.INFO, PERMISSIONS)
def code_coverage(ctx: AzureContext) -> CheckResult:
    resources = inventory(ctx)
    unmanaged = sorted((r for r in resources if not _managed(r, ctx)), key=lambda r: r.id.lower())
    return CheckResult(
        coverage=Coverage(
            managed=len(resources) - len(unmanaged),
            total=len(resources),
            method="state" if ctx.state_ids is not None else "tag",
            unmanaged=tuple(r.id for r in unmanaged),
        )
    )


@check("HYG-01", "Untagged resource", "azure", Severity.LOW, PERMISSIONS)
def untagged(ctx: AzureContext) -> CheckResult:
    findings = [
        Finding(
            "HYG-01",
            "Untagged resource",
            Severity.LOW,
            r.id,
            f"{r.label} has no tags, so its owner, environment and cost are unknown.",
            "Tag it with at least owner, environment and managed_by (Azure Policy can require "
            "and inherit tags).",
            r.location,
        )
        for r in inventory(ctx)
        if not r.tags
    ]
    return CheckResult(findings)
