"""AWS remediation: reacts to risky changes that CloudTrail reports through EventBridge.

Three fixes, each in notify mode (log and alert) or enforce mode (fix, then log and alert):

  public-access  CreateBucket, PutBucketPolicy, PutBucketAcl, PutBucketPublicAccessBlock and
                 DeleteBucketPublicAccessBlock: turn all four Block Public Access settings back on
                 for the bucket.
  open-admin     AuthorizeSecurityGroupIngress: revoke rules that open SSH (22) or RDP (3389) to
                 0.0.0.0/0 or ::/0.
  needs-owner    CreateBucket, RunInstances, CreateVolume: tag the new resource needs-owner=true
                 when it has no tags besides Name.

Nothing is touched when the resource carries managed_by = Terraform (the pipeline owns it), when
the change came from an exempt principal (EXEMPT_PRINCIPALS, ARN globs such as the pipeline's
role), or when the API call failed. Every decision is logged as one JSON line; every finding is
published to the SNS topic in TOPIC_ARN.

Settings (environment variables): MODE (notify or enforce, default notify), TOPIC_ARN,
EXEMPT_PRINCIPALS (JSON list of ARN globs).
"""

from __future__ import annotations

import json
import os
from fnmatch import fnmatch
from typing import Any

import boto3
from botocore.exceptions import ClientError

BPA_SETTINGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
ADMIN_PORTS = {22: "SSH", 3389: "RDP"}
OPEN_CIDRS = ("0.0.0.0/0", "::/0")
MANAGED_BY_KEYS = ("managed_by", "managedby", "managed-by")
OWNER_TAG = {"Key": "needs-owner", "Value": "true"}

BUCKET_EXPOSURE_EVENTS = {
    "CreateBucket",
    "PutBucketPolicy",
    "PutBucketAcl",
    "PutBucketPublicAccessBlock",
    "DeleteBucketPublicAccessBlock",
}
TAGGED_ON_CREATE = {"CreateBucket", "RunInstances", "CreateVolume"}


def _settings() -> tuple[str, str | None, list[str]]:
    mode = os.environ.get("MODE", "notify").lower()
    if mode not in ("notify", "enforce"):
        mode = "notify"  # an unknown value never turns enforcement on
    exempt = json.loads(os.environ.get("EXEMPT_PRINCIPALS", "[]") or "[]")
    return mode, os.environ.get("TOPIC_ARN") or None, exempt


def _managed(tags: list[dict] | None) -> bool:
    return any(
        t.get("Key", "").lower() in MANAGED_BY_KEYS and t.get("Value", "").lower() == "terraform"
        for t in tags or []
    )


def _untagged(tags: list[dict] | None) -> bool:
    return not [t for t in tags or [] if t.get("Key") != "Name"]


def _bucket_tags(s3, bucket: str) -> list[dict]:
    try:
        return s3.get_bucket_tagging(Bucket=bucket).get("TagSet", [])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchTagSet":
            return []
        raise


class Remediator:
    def __init__(self, mode: str, region: str, session: Any = None):
        self.mode = mode
        self.region = region
        self.session = session or boto3.Session(region_name=region)
        self.actions: list[dict] = []

    def client(self, service: str):
        return self.session.client(service, region_name=self.region)

    def record(self, fix: str, resource: str, detail: str, fixed: bool) -> None:
        self.actions.append(
            {
                "fix": fix,
                "resource": resource,
                "mode": self.mode,
                "fixed": fixed,
                "detail": detail,
            }
        )

    # public-access -------------------------------------------------------------------------
    def bucket_public_access(self, bucket: str) -> None:
        s3 = self.client("s3")
        if _managed(_bucket_tags(s3, bucket)):
            return
        try:
            config = s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchPublicAccessBlockConfiguration":
                raise
            config = {}
        off = [s for s in BPA_SETTINGS if not config.get(s)]
        if not off:
            return
        fixed = False
        if self.mode == "enforce":
            s3.put_public_access_block(
                Bucket=bucket,
                PublicAccessBlockConfiguration=dict.fromkeys(BPA_SETTINGS, True),
            )
            fixed = True
        self.record(
            "public-access",
            f"arn:aws:s3:::{bucket}",
            f"Block Public Access was off ({', '.join(off)})"
            + ("; turned all four back on." if fixed else "."),
            fixed,
        )

    # open-admin ----------------------------------------------------------------------------
    def open_admin_rules(self, group_id: str) -> None:
        ec2 = self.client("ec2")
        group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        if _managed(group.get("Tags")):
            return
        rules = ec2.describe_security_group_rules(
            Filters=[{"Name": "group-id", "Values": [group_id]}]
        )["SecurityGroupRules"]
        bad = []
        for rule in rules:
            if rule.get("IsEgress"):
                continue
            source = rule.get("CidrIpv4") or rule.get("CidrIpv6")
            if source not in OPEN_CIDRS:
                continue
            proto = rule.get("IpProtocol")
            ports = [
                p
                for p in ADMIN_PORTS
                if proto == "-1"
                or (proto in ("tcp", "6") and rule.get("FromPort", 0) <= p <= rule.get("ToPort", 0))
            ]
            if ports:
                names = " and ".join(f"{ADMIN_PORTS[p]} ({p})" for p in ports)
                bad.append((rule["SecurityGroupRuleId"], f"{names} from {source}"))
        if not bad:
            return
        fixed = False
        if self.mode == "enforce":
            ec2.revoke_security_group_ingress(
                GroupId=group_id, SecurityGroupRuleIds=[rule_id for rule_id, _ in bad]
            )
            fixed = True
        self.record(
            "open-admin",
            group_id,
            f"{group.get('GroupName', group_id)} allowed "
            + "; ".join(text for _, text in bad)
            + ("; rules revoked." if fixed else "."),
            fixed,
        )

    # needs-owner ---------------------------------------------------------------------------
    def tag_if_untagged(self, kind: str, resource_id: str) -> None:
        if kind == "bucket":
            s3 = self.client("s3")
            tags = _bucket_tags(s3, resource_id)
            resource = f"arn:aws:s3:::{resource_id}"
        else:
            ec2 = self.client("ec2")
            if kind == "instance":
                reservations = ec2.describe_instances(InstanceIds=[resource_id])["Reservations"]
                tags = reservations[0]["Instances"][0].get("Tags", [])
            else:
                tags = ec2.describe_volumes(VolumeIds=[resource_id])["Volumes"][0].get("Tags", [])
            resource = resource_id
        if _managed(tags) or not _untagged(tags):
            return
        fixed = False
        if self.mode == "enforce":
            if kind == "bucket":
                s3.put_bucket_tagging(Bucket=resource_id, Tagging={"TagSet": [*tags, OWNER_TAG]})
            else:
                ec2.create_tags(Resources=[resource_id], Tags=[OWNER_TAG])
            fixed = True
        self.record(
            "needs-owner",
            resource,
            f"New {kind} has no tags besides Name"
            + ("; tagged needs-owner=true." if fixed else "."),
            fixed,
        )


def _targets(name: str, detail: dict) -> list[tuple[str, str]]:
    """(fix, resource id) pairs an event calls for."""
    params = detail.get("requestParameters") or {}
    response = detail.get("responseElements") or {}
    out: list[tuple[str, str]] = []
    bucket = params.get("bucketName")
    if name in BUCKET_EXPOSURE_EVENTS and bucket:
        out.append(("public-access", bucket))
    if name == "CreateBucket" and bucket:
        out.append(("tag:bucket", bucket))
    if name == "AuthorizeSecurityGroupIngress" and params.get("groupId"):
        out.append(("open-admin", params["groupId"]))
    if name == "RunInstances":
        items = (response.get("instancesSet") or {}).get("items") or []
        out += [("tag:instance", i["instanceId"]) for i in items if i.get("instanceId")]
    if name == "CreateVolume" and response.get("volumeId"):
        out.append(("tag:volume", response["volumeId"]))
    return out


def _log(record: dict) -> None:
    print(json.dumps(record, sort_keys=True))


def handler(event: dict, context: Any = None, session: Any = None) -> dict:
    mode, topic_arn, exempt = _settings()
    detail = event.get("detail") or {}
    name = detail.get("eventName", "")
    region = detail.get("awsRegion") or event.get("region") or os.environ.get("AWS_REGION")
    actor = (detail.get("userIdentity") or {}).get("arn", "")
    base = {"event": name, "actor": actor, "region": region, "mode": mode}

    if detail.get("errorCode"):
        _log({**base, "skipped": "the API call failed"})
        return {**base, "actions": []}
    if any(fnmatch(actor, pattern) for pattern in exempt):
        _log({**base, "skipped": "exempt principal"})
        return {**base, "actions": []}

    fixer = Remediator(mode, region, session)
    for fix, resource_id in _targets(name, detail):
        try:
            if fix == "public-access":
                fixer.bucket_public_access(resource_id)
            elif fix == "open-admin":
                fixer.open_admin_rules(resource_id)
            else:
                fixer.tag_if_untagged(fix.split(":", 1)[1], resource_id)
        except ClientError as exc:  # logged and alerted, never retried in a loop
            fixer.record(fix, resource_id, f"Could not check or fix: {exc}", False)

    publisher = fixer.client("sns") if topic_arn and fixer.actions else None
    for action in fixer.actions:
        record = {**base, **action}
        _log(record)
        if publisher:
            verb = "Fixed" if action["fixed"] else "Found"
            publisher.publish(
                TopicArn=topic_arn,
                Subject=f"cloud-health-check: {verb} {action['fix']} on {action['resource']}"[:99],
                Message=json.dumps(record, indent=2, sort_keys=True),
            )
    if not fixer.actions:
        _log({**base, "result": "nothing to do"})
    return {**base, "actions": fixer.actions}
