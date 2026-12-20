"""healthcheck: scan an AWS account or an Azure subscription and write a findings report."""

from __future__ import annotations

import sys
from pathlib import Path

import click

from healthcheck import __version__
from healthcheck.checks import checks_for
from healthcheck.findings import ScanResult, Severity
from healthcheck.redact import redact
from healthcheck.report import render
from healthcheck.scanner import run_scan

SEVERITY_NAMES = [s.name.lower() for s in Severity]


def _output_options(fn):
    fn = click.option(
        "--output-dir",
        type=click.Path(file_okay=False, path_type=Path),
        default=Path("report"),
        show_default=True,
        help="Folder for the report files (report.md, report.html, report.json).",
    )(fn)
    fn = click.option(
        "--format",
        "formats",
        type=click.Choice(["md", "html", "json"]),
        multiple=True,
        default=("md", "html"),
        show_default=True,
        help="Report format; repeat for more than one. json is for other tools.",
    )(fn)
    fn = click.option(
        "--show-ids",
        is_flag=True,
        help="Keep account, subscription and tenant IDs in the report (default: redacted).",
    )(fn)
    fn = click.option(
        "--only", multiple=True, metavar="CHECK_ID", help="Run only this check; repeat for more."
    )(fn)
    fn = click.option(
        "--fail-on",
        type=click.Choice(SEVERITY_NAMES),
        default=None,
        help="Exit with status 2 if any finding is at this severity or worse.",
    )(fn)
    return fn


def _finish(
    result: ScanResult, output_dir: Path, formats, show_ids: bool, fail_on: str | None
) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    for fmt in dict.fromkeys(formats):
        path = output_dir / f"report.{fmt}"
        path.write_text(render(result, fmt, show_ids=show_ids), encoding="utf-8")
        click.echo(f"wrote {path}")

    counts = result.counts()
    summary = ", ".join(f"{counts[s]} {s.value.lower()}" for s in Severity)
    coverage = f"{result.coverage.percent:.0f}% in code" if result.coverage else "coverage n/a"
    click.echo(f"{coverage}; findings: {summary}")
    for err in result.errors:
        click.echo(f"check error: {err}", err=True)

    if fail_on:
        limit = Severity[fail_on.upper()].rank
        if any(f.severity.rank <= limit for f in result.findings):
            sys.exit(2)


@click.group()
@click.version_option(__version__, prog_name="healthcheck")
def main() -> None:
    """Read-only health check for AWS accounts and Azure subscriptions."""


@main.command("checks")
@click.argument("cloud", type=click.Choice(["aws", "azure"]))
def list_checks(cloud: str) -> None:
    """List the checks for a cloud, with the read permissions each one needs."""
    import_checks(cloud)
    found = checks_for(cloud)
    if not found:
        click.echo(f"No {cloud} checks yet.")
    for chk in found:
        perms = ", ".join(chk.permissions) or "none"
        click.echo(f"{chk.id}\t{chk.severity.value}\t{chk.title}\t{perms}")


@main.group()
def scan() -> None:
    """Scan one cloud."""


@scan.command("aws")
@click.option("--profile", default=None, help="AWS profile; default: the credential chain.")
@click.option(
    "--region",
    "regions",
    multiple=True,
    default=("us-east-1",),
    show_default=True,
    help="Region to scan; repeat for more. The first one is used for global services.",
)
@click.option(
    "--state",
    "states",
    multiple=True,
    metavar="PATH_OR_S3_URI",
    help="Terraform state to measure coverage by resource ID instead of the managed_by tag: a "
    ".tfstate file, a folder, s3://bucket/key or s3://bucket/prefix/. Repeat for more. Read only; "
    "only resource IDs are kept.",
)
@click.option(
    "--ignore",
    multiple=True,
    metavar="ARN_GLOB",
    help="Leave resources whose ARN matches this glob out of the inventory, such as resources a "
    "platform team owns. Repeat for more.",
)
@_output_options
def scan_aws(
    profile, regions, states, ignore, output_dir, formats, show_ids, only, fail_on
) -> None:
    """Scan the AWS account the current credentials belong to."""
    from healthcheck.aws import build_context
    from healthcheck.state import load_state_ids

    import_checks("aws")
    try:
        ctx = build_context(profile, list(regions))
    except Exception as exc:  # shown as a clean CLI error
        raise click.ClickException(redact(f"AWS sign-in failed: {exc}")) from None
    ctx.ignore = tuple(ignore)
    if states:
        try:
            ctx.state_ids = load_state_ids(states, ctx.session)
        except Exception as exc:  # shown as a clean CLI error
            raise click.ClickException(redact(f"Reading Terraform state failed: {exc}")) from None
    result = run_scan("aws", ctx, f"AWS account {ctx.account_id}", list(regions), tuple(only))
    unreadable = sorted(set(ctx.cache.get("unreadable", [])))
    if unreadable:
        count = "1 resource was" if len(unreadable) == 1 else f"{len(unreadable)} resources were"
        result.notes.append(
            f"{count} left out because their tags couldn't be read "
            "(access denied, for example by an organization policy): "
            + ", ".join(unreadable)
            + ". Leave them out with --ignore if another team owns them."
        )
    _finish(result, output_dir, formats, show_ids, fail_on)


@scan.command("azure")
@click.option(
    "--subscription-id",
    envvar="AZURE_SUBSCRIPTION_ID",
    required=True,
    help="Subscription to scan (or AZURE_SUBSCRIPTION_ID).",
)
@click.option(
    "--resource-group",
    envvar="AZURE_RESOURCE_GROUP",
    default=None,
    help="Scan only this resource group (or AZURE_RESOURCE_GROUP); needs Reader on it only.",
)
@click.option(
    "--state",
    "states",
    multiple=True,
    metavar="PATH_OR_BLOB_URL",
    help="Terraform state to measure coverage by resource ID instead of the managed_by tag: a "
    ".tfstate file, a folder, or https://ACCOUNT.blob.core.windows.net/CONTAINER/key (or "
    ".../CONTAINER/prefix/). Repeat for more. Read only; only resource IDs are kept.",
)
@click.option(
    "--ignore",
    multiple=True,
    metavar="ID_GLOB",
    help="Leave resources whose ID matches this glob (any case) out of the inventory. Repeat for "
    "more.",
)
@_output_options
def scan_azure(
    subscription_id,
    resource_group,
    states,
    ignore,
    output_dir,
    formats,
    show_ids,
    only,
    fail_on,
) -> None:
    """Scan an Azure subscription, or one resource group in it."""
    from healthcheck.azure import build_context
    from healthcheck.azure.checks import IDENTITY_NOTE
    from healthcheck.state import load_state_ids

    import_checks("azure")
    try:
        ctx = build_context(subscription_id, resource_group)
    except Exception as exc:  # shown as a clean CLI error
        raise click.ClickException(redact(f"Azure sign-in failed: {exc}")) from None
    ctx.ignore = tuple(ignore)
    if states:
        try:
            ctx.state_ids = load_state_ids(states, azure_credential=ctx.credential)
        except Exception as exc:  # shown as a clean CLI error
            raise click.ClickException(redact(f"Reading Terraform state failed: {exc}")) from None
    scope = f"Azure subscription {subscription_id}"
    if resource_group:
        scope += f", resource group {resource_group}"
    result = run_scan("azure", ctx, scope, [], tuple(only))
    result.notes.append(IDENTITY_NOTE)
    _finish(result, output_dir, formats, show_ids, fail_on)


def import_checks(cloud: str) -> None:
    """Import a cloud's check modules, which registers them. Kept lazy so `checks aws` doesn't
    import the Azure SDK and the other way round."""
    if cloud == "aws":
        import healthcheck.aws.checks  # noqa: F401
    else:
        import healthcheck.azure.checks  # noqa: F401


if __name__ == "__main__":
    main()
