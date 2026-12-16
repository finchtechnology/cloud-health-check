"""AWS sign-in for a scan: the default credential chain, read-only use only."""

from __future__ import annotations

from dataclasses import dataclass

import boto3


@dataclass
class AwsContext:
    """What every AWS check gets: a session, the account and the regions to scan."""

    session: boto3.Session
    account_id: str
    regions: list[str]

    def client(self, service: str, region: str | None = None):
        return self.session.client(service, region_name=region or self.regions[0])


def build_context(profile: str | None, regions: list[str]) -> AwsContext:
    """Sign in with the default chain (environment, profile, SSO, role) and find the account.

    Nothing is stored: credentials stay with boto3. sts:GetCallerIdentity needs no permissions.
    """
    session = boto3.Session(profile_name=profile, region_name=regions[0])
    account_id = session.client("sts").get_caller_identity()["Account"]
    return AwsContext(session=session, account_id=account_id, regions=regions)
