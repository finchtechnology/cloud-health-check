"""Imports every Azure check module so the checks register."""

from healthcheck.azure import coverage, exposure, hygiene

__all__ = ["coverage", "exposure", "hygiene"]

# Identity checks have no Azure counterpart here: old credentials and MFA live in Entra ID, which
# a Reader on a subscription or resource group can't read. The CLI notes this in every report.
IDENTITY_NOTE = (
    "Identity (IAM-01, IAM-02): credentials and MFA live in Entra ID, which Reader on a "
    "subscription or resource group can't read. Review them in Entra ID (MFA registration and "
    "app credentials)."
)
