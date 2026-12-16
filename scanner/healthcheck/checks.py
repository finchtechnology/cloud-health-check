"""The check registry. Each check is a function that takes a cloud context and returns a result.

A check module registers itself with the @check decorator; healthcheck.aws and healthcheck.azure
import their check modules, so importing those packages fills the registry.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from healthcheck.findings import Coverage, Finding, Severity


@dataclass
class CheckResult:
    """What one check returns: findings, and code coverage from the coverage check."""

    findings: list[Finding] = field(default_factory=list)
    coverage: Coverage | None = None


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    cloud: str
    severity: Severity
    permissions: tuple[str, ...]
    run: Callable[[Any], CheckResult]


_REGISTRY: dict[str, Check] = {}


def check(
    id: str,  # the check's public id
    title: str,
    cloud: str,
    severity: Severity,
    permissions: tuple[str, ...] = (),
) -> Callable[[Callable[[Any], CheckResult]], Callable[[Any], CheckResult]]:
    """Register a check. The id is unique per cloud, such as COV-01 on aws and on azure."""

    def decorator(fn: Callable[[Any], CheckResult]) -> Callable[[Any], CheckResult]:
        key = f"{cloud}:{id}"
        if key in _REGISTRY:
            raise ValueError(f"check {key} registered twice")
        _REGISTRY[key] = Check(id, title, cloud, severity, permissions, fn)
        return fn

    return decorator


def checks_for(cloud: str, only: tuple[str, ...] = ()) -> list[Check]:
    """Checks for one cloud in id order, coverage (COV) first; only limits them to those ids."""
    wanted = {o.upper() for o in only}
    found = [c for c in _REGISTRY.values() if c.cloud == cloud and (not wanted or c.id in wanted)]
    return sorted(found, key=lambda c: (not c.id.startswith("COV"), c.id))
