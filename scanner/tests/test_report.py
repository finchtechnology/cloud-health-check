import pytest
from conftest import ACCOUNT

from healthcheck.findings import Coverage, Finding, ScanResult, Severity
from healthcheck.report import render


@pytest.fixture
def result():
    r = ScanResult("aws", f"AWS account {ACCOUNT}", ["us-east-1"])
    r.checks_run = ["COV-01", "EXP-02"]
    r.coverage = Coverage(3, 12, "tag", ("arn:aws:s3:::finch-clickops-abc",))
    r.findings = [
        Finding(
            "EXP-02",
            "SSH open to the internet",
            Severity.HIGH,
            f"arn:aws:ec2:us-east-1:{ACCOUNT}:security-group/sg-0abc",
            "Port 22 from 0.0.0.0/0 | <script>",
            "Remove the rule.",
            "us-east-1",
        ),
        Finding("HYG-01", "Untagged", Severity.LOW, "vol-1", "No tags", "Tag it."),
    ]
    return r


def test_markdown_summary_and_groups(result):
    md = render(result, "md")
    assert "**Code coverage: 25%** (3 of 12 resources" in md
    assert "| High | 1 |" in md
    assert md.index("### High (1)") < md.index("### Low (1)")
    assert "Port 22 from 0.0.0.0/0 \\| <script>" in md
    assert "`arn:aws:s3:::finch-clickops-abc`" in md


def test_ids_redacted_unless_asked(result):
    assert ACCOUNT not in render(result, "md")
    assert ACCOUNT not in render(result, "html")
    assert ACCOUNT in render(result, "md", show_ids=True)


def test_html_escapes_and_shows_coverage(result):
    html = render(result, "html")
    assert "&lt;script&gt;" in html
    assert "<script>" not in html
    assert "25% in code" in html


def test_no_coverage_no_findings():
    r = ScanResult("azure", "Azure subscription x", [])
    md = render(r, "md")
    assert "Code coverage: not measured" in md
    assert "No findings." in md
    assert "Cloud health check: Azure" in md


def test_unknown_format(result):
    with pytest.raises(ValueError):
        render(result, "pdf")


def test_json_for_tools(result):
    import json

    data = json.loads(render(result, "json"))
    assert data["schema_version"] == 1
    assert data["coverage"] == {
        "method": "tag",
        "managed": 3,
        "total": 12,
        "percent": 25.0,
        "unmanaged": ["arn:aws:s3:::finch-clickops-abc"],
    }
    assert data["counts"]["high"] == 1 and data["counts"]["critical"] == 0
    assert [f["check_id"] for f in data["findings"]] == ["EXP-02", "HYG-01"]
    assert data["findings"][0]["severity"] == "high"


def test_json_redacted_unless_asked(result):
    assert ACCOUNT not in render(result, "json")
    assert ACCOUNT in render(result, "json", show_ids=True)


def test_json_without_coverage():
    import json

    data = json.loads(render(ScanResult("azure", "Azure subscription x", []), "json"))
    assert data["coverage"] is None
    assert data["findings"] == []
