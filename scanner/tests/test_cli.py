from types import SimpleNamespace

from click.testing import CliRunner
from conftest import SUBSCRIPTION
from moto import mock_aws

from healthcheck import cli
from healthcheck.azure import context as azure_context
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Finding, Severity


def _high_finding_check(registry, cloud):
    @check("EXP-02", "SSH open", cloud, Severity.HIGH)
    def _run(ctx):
        return CheckResult([Finding("EXP-02", "SSH open", Severity.HIGH, "sg-1", "d", "f")])


@mock_aws
def test_scan_aws_writes_redacted_reports(tmp_path, registry):
    runner = CliRunner()
    out = tmp_path / "out"
    res = runner.invoke(cli.main, ["scan", "aws", "--output-dir", str(out)])
    assert res.exit_code == 0, res.output
    md = (out / "report.md").read_text()
    assert "AWS account 000000000000" in md  # moto's account, redacted
    assert (out / "report.html").exists()
    assert "coverage n/a" in res.output


@mock_aws
def test_fail_on(tmp_path, registry):
    _high_finding_check(registry, "aws")
    runner = CliRunner()
    args = ["scan", "aws", "--output-dir", str(tmp_path), "--format", "md"]
    assert runner.invoke(cli.main, [*args, "--fail-on", "critical"]).exit_code == 0
    assert runner.invoke(cli.main, [*args, "--fail-on", "high"]).exit_code == 2
    assert not (tmp_path / "report.html").exists()


class _StubGroups:
    def __init__(self, calls):
        self.calls = calls

    def get(self, name):
        self.calls.append(("get", name))
        return SimpleNamespace(name=name)

    def list(self):
        self.calls.append(("list",))
        return iter([])


def _stub_resource_client(calls):
    def factory(credential, subscription_id):
        calls.append(("client", subscription_id))
        return SimpleNamespace(resource_groups=_StubGroups(calls))

    return factory


def test_azure_context_checks_resource_group(monkeypatch):
    calls = []
    monkeypatch.setattr(azure_context, "ResourceManagementClient", _stub_resource_client(calls))
    ctx = azure_context.build_context(SUBSCRIPTION, "rg-demo", credential=object())
    assert ctx.resource_group == "rg-demo"
    assert ("get", "rg-demo") in calls
    azure_context.build_context(SUBSCRIPTION, None, credential=object())
    assert ("list",) in calls


def test_scan_azure_redacts_subscription(tmp_path, monkeypatch, registry):
    calls = []
    monkeypatch.setattr(azure_context, "ResourceManagementClient", _stub_resource_client(calls))
    monkeypatch.setattr(azure_context, "DefaultAzureCredential", lambda: object())
    _high_finding_check(registry, "azure")
    res = CliRunner().invoke(
        cli.main,
        [
            "scan",
            "azure",
            "--subscription-id",
            SUBSCRIPTION,
            "--resource-group",
            "rg-demo",
            "--output-dir",
            str(tmp_path),
        ],
    )
    assert res.exit_code == 0, res.output
    md = (tmp_path / "report.md").read_text()
    assert SUBSCRIPTION not in md
    assert "resource group rg-demo" in md
    assert "| High | 1 |" in md


def test_azure_sign_in_error_is_clean(tmp_path, monkeypatch):
    def fail(*_args, **_kwargs):
        raise RuntimeError(f"no access to /subscriptions/{SUBSCRIPTION}")

    monkeypatch.setattr(azure_context, "DefaultAzureCredential", lambda: object())
    monkeypatch.setattr(azure_context, "ResourceManagementClient", fail)
    res = CliRunner().invoke(cli.main, ["scan", "azure", "--subscription-id", SUBSCRIPTION])
    assert res.exit_code == 1
    assert "Azure sign-in failed" in res.output
    assert SUBSCRIPTION not in res.output


def test_checks_command_lists_nothing_yet(registry):
    res = CliRunner().invoke(cli.main, ["checks", "aws"])
    assert res.exit_code == 0
    assert "No aws checks yet." in res.output
