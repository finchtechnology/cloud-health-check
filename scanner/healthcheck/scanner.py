"""Runs the registered checks for one cloud and collects their results."""

from __future__ import annotations

from typing import Any

from healthcheck.checks import checks_for
from healthcheck.findings import ScanResult
from healthcheck.redact import redact


def run_scan(
    cloud: str, ctx: Any, scope: str, regions: list[str], only: tuple[str, ...] = ()
) -> ScanResult:
    """Run every check for the cloud (or only the given ids). A check that fails is recorded as an
    error and the scan goes on, so one missing permission doesn't lose the whole report."""
    result = ScanResult(cloud=cloud, scope=scope, regions=regions)
    for chk in checks_for(cloud, only):
        result.checks_run.append(chk.id)
        try:
            out = chk.run(ctx)
        except Exception as exc:  # reported, not raised
            result.errors.append(redact(f"{chk.id}: {type(exc).__name__}: {exc}"))
            continue
        result.findings.extend(out.findings)
        if out.coverage is not None:
            result.coverage = out.coverage
    return result
