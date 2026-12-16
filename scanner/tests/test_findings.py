from healthcheck.findings import Coverage, Finding, ScanResult, Severity


def finding(sev, check="X-01", resource="r"):
    return Finding(check, "title", sev, resource, "detail", "fix")


def test_sorted_by_severity_then_check_then_resource():
    result = ScanResult("aws", "scope", [])
    result.findings = [
        finding(Severity.LOW),
        finding(Severity.HIGH, "B-01"),
        finding(Severity.HIGH, "A-01", "z"),
        finding(Severity.HIGH, "A-01", "a"),
        finding(Severity.CRITICAL),
    ]
    order = [(f.severity, f.check_id, f.resource) for f in result.sorted_findings()]
    assert order == [
        (Severity.CRITICAL, "X-01", "r"),
        (Severity.HIGH, "A-01", "a"),
        (Severity.HIGH, "A-01", "z"),
        (Severity.HIGH, "B-01", "r"),
        (Severity.LOW, "X-01", "r"),
    ]


def test_counts_include_every_severity():
    result = ScanResult("aws", "scope", [], findings=[finding(Severity.HIGH)] * 2)
    counts = result.counts()
    assert counts[Severity.HIGH] == 2
    assert set(counts) == set(Severity)
    assert counts[Severity.INFO] == 0


def test_coverage_percent():
    assert Coverage(3, 4, "tag").percent == 75.0
    assert Coverage(0, 0, "tag").percent == 0.0
