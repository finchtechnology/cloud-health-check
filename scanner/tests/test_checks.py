import pytest

from healthcheck.checks import CheckResult, check, checks_for
from healthcheck.findings import Severity
from healthcheck.scanner import run_scan


def _register(cid, cloud="aws", fn=None):
    check(cid, f"title {cid}", cloud, Severity.HIGH)(fn or (lambda ctx: CheckResult()))


def test_coverage_first_then_by_id(registry):
    for cid in ("HYG-01", "EXP-01", "COV-01"):
        _register(cid)
    _register("EXP-01", cloud="azure")
    assert [c.id for c in checks_for("aws")] == ["COV-01", "EXP-01", "HYG-01"]
    assert [c.id for c in checks_for("azure")] == ["EXP-01"]
    assert [c.id for c in checks_for("aws", ("exp-01",))] == ["EXP-01"]


def test_duplicate_registration_fails(registry):
    _register("EXP-01")
    with pytest.raises(ValueError):
        _register("EXP-01")


def test_failing_check_is_recorded_and_scan_continues(registry):
    from conftest import ACCOUNT

    def boom(ctx):
        raise RuntimeError(f"AccessDenied for arn:aws:iam::{ACCOUNT}:user/x")

    _register("EXP-01", fn=boom)
    _register("HYG-01")
    result = run_scan("aws", None, "scope", ["us-east-1"])
    assert result.checks_run == ["EXP-01", "HYG-01"]
    assert len(result.errors) == 1
    assert "AccessDenied" in result.errors[0]
    assert ACCOUNT not in result.errors[0]
