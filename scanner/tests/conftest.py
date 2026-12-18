"""Shared fixtures. Sample IDs are split so no real-looking ID appears in the source."""

from __future__ import annotations

import pytest

import healthcheck.aws.checks  # noqa: F401  (registered before the registry fixture empties it)
import healthcheck.azure.checks  # noqa: F401
from healthcheck import checks

ACCOUNT = "1234" + "56789012"  # also the account moto uses
SUBSCRIPTION = "1a2b3c4d-1111-2222-3333-4444" + "55556666"


@pytest.fixture
def registry():
    """An empty check registry for the test, restored afterwards."""
    saved = dict(checks._REGISTRY)
    checks._REGISTRY.clear()
    yield checks._REGISTRY
    checks._REGISTRY.clear()
    checks._REGISTRY.update(saved)


@pytest.fixture(autouse=True)
def aws_test_credentials(monkeypatch):
    """Fake credentials, so no test can reach a real account."""
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
        "AWS_DEFAULT_REGION": "us-east-1",
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
