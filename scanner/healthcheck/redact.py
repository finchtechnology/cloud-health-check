"""Replaces cloud account identifiers in report text with all-zero placeholders.

The same rules as scripts/redact.sh, so a report and a redacted Terraform file agree:
AWS account IDs (12 digits), GUIDs (Azure subscription, tenant and client IDs), IAM unique IDs
(the account ID can be decoded from them) and S3 canonical user IDs.
"""

from __future__ import annotations

import re

_GUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_ACCOUNT = re.compile(r"(?<![0-9])[0-9]{12}(?![0-9])")
_IAM_UNIQUE = re.compile(
    r"(?<![A-Z0-9])(A(?:ROA|IPA|IDA|GPA|KIA|SIA|NPA|NVA|CCA|PKA|SCA))([A-Z0-9]{16,17})(?![A-Z0-9])"
)
_CANONICAL = re.compile(r"(?<![0-9a-zA-Z:])[0-9a-f]{64}(?![0-9a-zA-Z])")

GUID_PLACEHOLDER = "00000000-0000-0000-0000-000000000000"
ACCOUNT_PLACEHOLDER = "000000000000"


def redact(text: str) -> str:
    """Return text with every account, subscription and tenant identifier replaced."""
    text = _GUID.sub(GUID_PLACEHOLDER, text)
    text = _ACCOUNT.sub(ACCOUNT_PLACEHOLDER, text)
    text = _IAM_UNIQUE.sub(lambda m: m.group(1) + "0" * len(m.group(2)), text)
    return _CANONICAL.sub("0" * 64, text)
