"""Renders a ScanResult as Markdown, HTML or JSON.

Account, subscription and tenant IDs are redacted from the whole rendered text unless show_ids is
set, so a report can be shared or committed as it is.
"""

from __future__ import annotations

import json

from jinja2 import Environment, PackageLoader, select_autoescape

from healthcheck import __version__
from healthcheck.findings import ScanResult, Severity
from healthcheck.redact import redact

FORMATS = {"md": "report.md.j2", "html": "report.html.j2", "json": None}
JSON_SCHEMA_VERSION = 1
CLOUD_NAMES = {"aws": "AWS", "azure": "Azure"}

_env = Environment(
    loader=PackageLoader("healthcheck", "report/templates"),
    autoescape=select_autoescape(enabled_extensions=("html.j2",), default_for_string=False),
    trim_blocks=True,
    lstrip_blocks=True,
    keep_trailing_newline=True,
)


def _md_cell(value: str) -> str:
    """Keep a value inside one Markdown table cell."""
    return value.replace("|", "\\|").replace("\n", " ")


_env.filters["md_cell"] = _md_cell


def render(result: ScanResult, fmt: str, show_ids: bool = False) -> str:
    if fmt not in FORMATS:
        raise ValueError(f"unknown report format {fmt!r}; use one of {sorted(FORMATS)}")
    if fmt == "json":
        text = to_json(result)
        return text if show_ids else redact(text)
    findings = result.sorted_findings()
    groups = [
        (sev, [f for f in findings if f.severity is sev])
        for sev in Severity
        if any(f.severity is sev for f in findings)
    ]
    text = _env.get_template(FORMATS[fmt]).render(
        r=result,
        cloud_name=CLOUD_NAMES.get(result.cloud, result.cloud),
        counts=result.counts(),
        groups=groups,
        severities=list(Severity),
        version=__version__,
        generated=result.started_at.strftime("%Y-%m-%d %H:%M UTC"),
    )
    return text if show_ids else redact(text)


def to_json(result: ScanResult) -> str:
    """The scan as JSON for other tools: coverage, findings and counts, in a stable order."""
    cov = result.coverage
    data = {
        "schema_version": JSON_SCHEMA_VERSION,
        "tool": {"name": "cloud-health-check", "version": __version__},
        "cloud": result.cloud,
        "scope": result.scope,
        "regions": list(result.regions),
        "generated": result.started_at.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "checks_run": sorted(result.checks_run),
        "coverage": None
        if cov is None
        else {
            "method": cov.method,
            "managed": cov.managed,
            "total": cov.total,
            "percent": round(cov.percent, 1),
            "unmanaged": sorted(cov.unmanaged),
        },
        "counts": {sev.value.lower(): n for sev, n in result.counts().items()},
        "findings": [
            {
                "check_id": f.check_id,
                "title": f.title,
                "severity": f.severity.value.lower(),
                "resource": f.resource,
                "region": f.region,
                "detail": f.detail,
                "fix": f.fix,
            }
            for f in result.sorted_findings()
        ],
        "notes": list(result.notes),
        "errors": list(result.errors),
    }
    return json.dumps(data, indent=2) + "\n"
