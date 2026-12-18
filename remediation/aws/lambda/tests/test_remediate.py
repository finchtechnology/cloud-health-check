"""The remediation handler against moto, with CloudTrail-shaped EventBridge events."""

from __future__ import annotations

import json

import boto3
import pytest
from moto import mock_aws

import remediate

REGION = "us-east-1"
ACTOR = "arn:aws:sts::000000000000:assumed-role/console-user/someone"
BPA_ON = dict.fromkeys(remediate.BPA_SETTINGS, True)


@pytest.fixture(autouse=True)
def aws(monkeypatch):
    for key, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_DEFAULT_REGION": REGION,
    }.items():
        monkeypatch.setenv(key, value)
    monkeypatch.delenv("MODE", raising=False)
    monkeypatch.delenv("TOPIC_ARN", raising=False)
    monkeypatch.delenv("EXEMPT_PRINCIPALS", raising=False)
    with mock_aws():
        yield


@pytest.fixture
def alerts(monkeypatch):
    """An SNS topic with an SQS queue on it, so tests can read what was published."""
    sns = boto3.client("sns", region_name=REGION)
    sqs = boto3.client("sqs", region_name=REGION)
    topic = sns.create_topic(Name="healthcheck-alerts")["TopicArn"]
    queue = sqs.create_queue(QueueName="alerts")["QueueUrl"]
    queue_arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=queue_arn)
    monkeypatch.setenv("TOPIC_ARN", topic)

    def read() -> list[dict]:
        msgs = sqs.receive_message(QueueUrl=queue, MaxNumberOfMessages=10).get("Messages", [])
        return [json.loads(json.loads(m["Body"])["Message"]) for m in msgs]

    return read


def event(name: str, request: dict | None = None, response: dict | None = None, **detail):
    return {
        "detail-type": "AWS API Call via CloudTrail",
        "region": REGION,
        "detail": {
            "eventName": name,
            "awsRegion": REGION,
            "userIdentity": {"arn": ACTOR},
            "requestParameters": request or {},
            "responseElements": response or {},
            **detail,
        },
    }


def open_group(name="web", rules=None, tags=None):
    ec2 = boto3.client("ec2", region_name=REGION)
    vpc = ec2.create_vpc(CidrBlock="10.0.0.0/16")["Vpc"]["VpcId"]
    kwargs = {"GroupName": name, "Description": "x", "VpcId": vpc}
    if tags:
        kwargs["TagSpecifications"] = [{"ResourceType": "security-group", "Tags": tags}]
    group = ec2.create_security_group(**kwargs)["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=group,
        IpPermissions=rules
        or [
            {
                "IpProtocol": "tcp",
                "FromPort": 22,
                "ToPort": 22,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 443,
                "ToPort": 443,
                "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            },
            {
                "IpProtocol": "tcp",
                "FromPort": 3389,
                "ToPort": 3389,
                "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
            },
        ],
    )
    return ec2, group


def ingress(ec2, group):
    rules = ec2.describe_security_group_rules(Filters=[{"Name": "group-id", "Values": [group]}])
    return sorted(
        (r.get("FromPort"), r.get("CidrIpv4") or r.get("CidrIpv6"))
        for r in rules["SecurityGroupRules"]
        if not r["IsEgress"]
    )


# public-access -------------------------------------------------------------------------------


def test_public_bucket_notify_only_alerts(alerts):
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="finch-open")
    s3.put_bucket_tagging(Bucket="finch-open", Tagging={"TagSet": [{"Key": "owner", "Value": "a"}]})
    out = remediate.handler(event("PutBucketPolicy", {"bucketName": "finch-open"}))
    assert [a["fix"] for a in out["actions"]] == ["public-access"]
    assert out["actions"][0]["fixed"] is False
    with pytest.raises(s3.exceptions.ClientError):
        s3.get_public_access_block(Bucket="finch-open")  # untouched
    sent = alerts()
    assert sent[0]["fix"] == "public-access" and sent[0]["actor"] == ACTOR


def test_public_bucket_enforce_turns_block_on(monkeypatch, alerts):
    monkeypatch.setenv("MODE", "enforce")
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="finch-open")
    s3.put_public_access_block(
        Bucket="finch-open",
        PublicAccessBlockConfiguration={**BPA_ON, "BlockPublicPolicy": False},
    )
    out = remediate.handler(event("PutBucketPublicAccessBlock", {"bucketName": "finch-open"}))
    assert out["actions"][0]["fixed"] is True
    assert "BlockPublicPolicy" in out["actions"][0]["detail"]
    config = s3.get_public_access_block(Bucket="finch-open")["PublicAccessBlockConfiguration"]
    assert all(config[s] for s in remediate.BPA_SETTINGS)


def test_bucket_already_blocked_is_left_alone():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="finch-ok")
    s3.put_public_access_block(Bucket="finch-ok", PublicAccessBlockConfiguration=BPA_ON)
    s3.put_bucket_tagging(Bucket="finch-ok", Tagging={"TagSet": [{"Key": "owner", "Value": "a"}]})
    assert remediate.handler(event("CreateBucket", {"bucketName": "finch-ok"}))["actions"] == []


def test_terraform_managed_bucket_is_skipped(monkeypatch):
    monkeypatch.setenv("MODE", "enforce")
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="finch-tf")
    s3.put_bucket_tagging(
        Bucket="finch-tf", Tagging={"TagSet": [{"Key": "managed_by", "Value": "Terraform"}]}
    )
    assert remediate.handler(event("CreateBucket", {"bucketName": "finch-tf"}))["actions"] == []
    with pytest.raises(s3.exceptions.ClientError):
        s3.get_public_access_block(Bucket="finch-tf")


# open-admin ----------------------------------------------------------------------------------


def test_open_ssh_notify_keeps_rule():
    ec2, group = open_group()
    out = remediate.handler(event("AuthorizeSecurityGroupIngress", {"groupId": group}))
    assert [a["fix"] for a in out["actions"]] == ["open-admin"]
    assert "SSH (22) from 0.0.0.0/0" in out["actions"][0]["detail"]
    assert (22, "0.0.0.0/0") in ingress(ec2, group)


def test_open_ssh_enforce_revokes_only_that_rule(monkeypatch):
    monkeypatch.setenv("MODE", "enforce")
    ec2, group = open_group()
    out = remediate.handler(event("AuthorizeSecurityGroupIngress", {"groupId": group}))
    assert out["actions"][0]["fixed"] is True
    assert ingress(ec2, group) == [(443, "0.0.0.0/0"), (3389, "10.0.0.0/8")]


def test_all_traffic_from_ipv6_counts(monkeypatch):
    monkeypatch.setenv("MODE", "enforce")
    ec2, group = open_group(rules=[{"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}])
    out = remediate.handler(event("AuthorizeSecurityGroupIngress", {"groupId": group}))
    assert "SSH (22) and RDP (3389) from ::/0" in out["actions"][0]["detail"]
    assert ingress(ec2, group) == []


def test_terraform_managed_group_is_skipped(monkeypatch):
    monkeypatch.setenv("MODE", "enforce")
    ec2, group = open_group(tags=[{"Key": "managed_by", "Value": "Terraform"}])
    assert (
        remediate.handler(event("AuthorizeSecurityGroupIngress", {"groupId": group}))["actions"]
        == []
    )
    assert (22, "0.0.0.0/0") in ingress(ec2, group)


# needs-owner ---------------------------------------------------------------------------------


def test_new_untagged_bucket_gets_needs_owner(monkeypatch):
    monkeypatch.setenv("MODE", "enforce")
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="finch-new")
    out = remediate.handler(event("CreateBucket", {"bucketName": "finch-new"}))
    assert sorted(a["fix"] for a in out["actions"]) == ["needs-owner", "public-access"]
    tags = s3.get_bucket_tagging(Bucket="finch-new")["TagSet"]
    assert remediate.OWNER_TAG in tags


def test_new_instance_and_volume(monkeypatch):
    monkeypatch.setenv("MODE", "enforce")
    ec2 = boto3.client("ec2", region_name=REGION)
    ami = ec2.describe_images()["Images"][0]["ImageId"]
    named = ec2.run_instances(
        ImageId=ami,
        MinCount=1,
        MaxCount=1,
        InstanceType="t4g.nano",
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "Name", "Value": "x"}]}],
    )["Instances"][0]["InstanceId"]
    owned = ec2.run_instances(
        ImageId=ami,
        MinCount=1,
        MaxCount=1,
        InstanceType="t4g.nano",
        TagSpecifications=[{"ResourceType": "instance", "Tags": [{"Key": "owner", "Value": "a"}]}],
    )["Instances"][0]["InstanceId"]
    items = {"items": [{"instanceId": named}, {"instanceId": owned}]}
    out = remediate.handler(event("RunInstances", response={"instancesSet": items}))
    assert [a["resource"] for a in out["actions"]] == [named]
    tags = ec2.describe_instances(InstanceIds=[named])["Reservations"][0]["Instances"][0]["Tags"]
    assert remediate.OWNER_TAG in tags

    volume = ec2.create_volume(AvailabilityZone=f"{REGION}a", Size=8)["VolumeId"]
    out = remediate.handler(event("CreateVolume", response={"volumeId": volume}))
    assert out["actions"][0]["fixed"] is True
    assert remediate.OWNER_TAG in ec2.describe_volumes(VolumeIds=[volume])["Volumes"][0]["Tags"]


# guards --------------------------------------------------------------------------------------


def test_failed_calls_and_exempt_principals_are_skipped(monkeypatch):
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="finch-open")
    failed = event("PutBucketPolicy", {"bucketName": "finch-open"}, errorCode="AccessDenied")
    assert remediate.handler(failed)["actions"] == []
    monkeypatch.setenv("EXEMPT_PRINCIPALS", json.dumps(["arn:aws:sts::*:assumed-role/console-*"]))
    assert (
        remediate.handler(event("PutBucketPolicy", {"bucketName": "finch-open"}))["actions"] == []
    )


def test_unknown_mode_falls_back_to_notify(monkeypatch):
    monkeypatch.setenv("MODE", "fix-everything")
    ec2, group = open_group()
    out = remediate.handler(event("AuthorizeSecurityGroupIngress", {"groupId": group}))
    assert out["mode"] == "notify" and out["actions"][0]["fixed"] is False
    assert (22, "0.0.0.0/0") in ingress(ec2, group)


def test_missing_resource_is_recorded_not_raised():
    out = remediate.handler(event("PutBucketPolicy", {"bucketName": "finch-gone"}))
    assert out["actions"][0]["detail"].startswith("Could not check or fix")


def test_unrelated_event_does_nothing(capsys):
    out = remediate.handler(event("DescribeInstances"))
    assert out["actions"] == []
    assert '"result": "nothing to do"' in capsys.readouterr().out
