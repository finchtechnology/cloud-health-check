"""IAM-01 old access keys and IAM-02 root account without MFA or with access keys."""

from __future__ import annotations

import csv
import io
import time
from datetime import UTC, datetime

from botocore.exceptions import ClientError

from healthcheck.aws.context import AwsContext
from healthcheck.checks import CheckResult, check
from healthcheck.findings import Finding, Severity

MAX_KEY_AGE_DAYS = 90


def credential_report(ctx: AwsContext, wait_seconds: float = 20.0) -> str:
    """The IAM credential report as CSV text, generating it first if needed."""
    iam = ctx.client("iam")
    deadline = time.monotonic() + wait_seconds
    while True:
        if iam.generate_credential_report()["State"] == "COMPLETE":
            break
        if time.monotonic() > deadline:
            raise TimeoutError("the IAM credential report took too long to generate")
        time.sleep(2)
    try:
        content = iam.get_credential_report()["Content"]
    except ClientError as exc:  # generated between the two calls; one retry is enough
        if exc.response["Error"]["Code"] != "ReportNotPresent":
            raise
        content = iam.get_credential_report()["Content"]
    return content.decode("utf-8") if isinstance(content, bytes) else content


def old_keys(report_csv: str, now: datetime) -> list[tuple[str, str, int]]:
    """(user ARN, key slot, age in days) for each active key older than the limit."""
    out = []
    for row in csv.DictReader(io.StringIO(report_csv)):
        if row.get("user") == "<root_account>":
            continue
        for slot in ("1", "2"):
            if row.get(f"access_key_{slot}_active") != "true":
                continue
            rotated = row.get(f"access_key_{slot}_last_rotated", "N/A")
            if rotated in ("N/A", "not_supported", ""):
                continue
            age = (now - datetime.fromisoformat(rotated.replace("Z", "+00:00"))).days
            if age > MAX_KEY_AGE_DAYS:
                out.append((row["arn"], slot, age))
    return out


@check(
    "IAM-01",
    "Access key older than 90 days",
    "aws",
    Severity.HIGH,
    ("iam:GenerateCredentialReport", "iam:GetCredentialReport"),
)
def access_key_age(ctx: AwsContext) -> CheckResult:
    now = datetime.now(UTC)
    findings = [
        Finding(
            "IAM-01",
            "Access key older than 90 days",
            Severity.HIGH,
            arn,
            f"Access key {slot} is active and was last rotated {age} days ago.",
            "Replace long-lived keys with roles (SSO, OIDC for CI); otherwise rotate and remove "
            "the old key.",
        )
        for arn, slot, age in old_keys(credential_report(ctx), now)
    ]
    return CheckResult(findings)


@check("IAM-02", "Root account protection", "aws", Severity.CRITICAL, ("iam:GetAccountSummary",))
def root_account(ctx: AwsContext) -> CheckResult:
    summary = ctx.client("iam").get_account_summary()["SummaryMap"]
    root = f"arn:aws:iam::{ctx.account_id}:root"
    findings = []
    if not summary.get("AccountMFAEnabled"):
        findings.append(
            Finding(
                "IAM-02",
                "Root account without MFA",
                Severity.CRITICAL,
                root,
                "The root user has no MFA device.",
                "Add an MFA device (a hardware key or passkey) to the root user.",
            )
        )
    if summary.get("AccountAccessKeysPresent"):
        findings.append(
            Finding(
                "IAM-02",
                "Root account has access keys",
                Severity.CRITICAL,
                root,
                "The root user has access keys.",
                "Delete the root access keys; use IAM roles instead.",
            )
        )
    return CheckResult(findings)
