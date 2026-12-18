"""The data a scan produces: findings, code coverage and the scan result that holds them."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import Enum


class Severity(Enum):
    """Finding severity, most severe first. The value is the label shown in reports."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @property
    def rank(self) -> int:
        """0 for the most severe, so sorting by rank puts critical findings first."""
        return list(Severity).index(self)


@dataclass(frozen=True)
class Finding:
    """One problem on one resource, with the fix."""

    check_id: str
    title: str
    severity: Severity
    resource: str
    detail: str
    fix: str
    region: str = ""


@dataclass(frozen=True)
class Coverage:
    """How much of the scanned scope is managed by Terraform.

    method is "tag" (resources carrying managed_by = Terraform) or "state" (resources matched by ID
    in the Terraform state files the scanner was given).
    """

    managed: int
    total: int
    method: str
    unmanaged: tuple[str, ...] = ()

    @property
    def percent(self) -> float:
        return 100.0 * self.managed / self.total if self.total else 0.0


@dataclass
class ScanResult:
    """Everything one scan found, ready for a report."""

    cloud: str  # "aws" or "azure"
    scope: str  # account or subscription (and resource group) the scan covered
    regions: list[str]
    checks_run: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    coverage: Coverage | None = None
    errors: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # what this scan can't cover, and why
    started_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def sorted_findings(self) -> list[Finding]:
        """Findings by severity, then check, then resource, so reports are stable."""
        return sorted(self.findings, key=lambda f: (f.severity.rank, f.check_id, f.resource))

    def counts(self) -> dict[Severity, int]:
        counts = dict.fromkeys(Severity, 0)
        for finding in self.findings:
            counts[finding.severity] += 1
        return counts
