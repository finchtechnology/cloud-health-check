"""docs/policies/aws-scanner.json must grant exactly what the AWS checks declare, and only reads."""

import json
from pathlib import Path

from healthcheck.checks import checks_for

POLICY = Path(__file__).resolve().parents[2] / "docs" / "policies" / "aws-scanner.json"
# Read-only verbs, plus the credential report, which IAM must generate before it can be read.
READ_PREFIXES = ("Describe", "List", "Get")
ALLOWED_OTHER = {"iam:GenerateCredentialReport"}


def _policy_actions() -> set[str]:
    doc = json.loads(POLICY.read_text())
    return {a for st in doc["Statement"] for a in st["Action"]}


def test_policy_matches_the_checks():
    declared = {p for c in checks_for("aws") for p in c.permissions}
    assert declared, "AWS checks should be registered"
    assert _policy_actions() == declared


def test_policy_is_read_only():
    for action in _policy_actions():
        verb = action.split(":", 1)[1]
        assert verb.startswith(READ_PREFIXES) or action in ALLOWED_OTHER, action


AZURE_ROLE = POLICY.parent / "azure-scanner-role.json"


def test_azure_role_matches_the_checks_and_only_reads():
    role = json.loads(AZURE_ROLE.read_text())
    declared = {p for c in checks_for("azure") for p in c.permissions}
    assert declared, "Azure checks should be registered"
    assert set(role["Actions"]) == declared
    assert all(a.endswith("/read") for a in role["Actions"])
    assert role["DataActions"] == [] and role["NotActions"] == []
