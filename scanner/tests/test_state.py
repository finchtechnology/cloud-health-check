import json

import boto3
import pytest
from moto import mock_aws

from healthcheck.state import ids_from_state, is_managed, load_state_ids

STATE = {
    "version": 4,
    "resources": [
        {
            "mode": "managed",
            "type": "aws_iam_role",
            "instances": [
                {
                    "attributes": {
                        "id": "App",
                        "arn": "arn:aws:iam::0:role/App",
                        "assume_role_policy": '{"secret": "x"}',
                    }
                }
            ],
        },
        {
            "mode": "managed",
            "type": "aws_subnet",
            "instances": [
                {"attributes": {"id": "subnet-1", "vpc_id": "vpc-1", "tags": {"a": "b"}}}
            ],
        },
        {"mode": "data", "type": "aws_vpc", "instances": [{"attributes": {"id": "vpc-2"}}]},
    ],
}


def test_only_ids_and_arns_of_managed_resources():
    assert ids_from_state(STATE) == {"app", "arn:aws:iam::0:role/app", "subnet-1"}


def test_is_managed_is_case_insensitive():
    ids = ids_from_state(STATE)
    assert is_managed(["arn:aws:iam::0:role/APP"], ids)
    assert not is_managed(["vpc-1", ""], ids)


def test_local_file_and_folder(tmp_path):
    (tmp_path / "x").mkdir()
    (tmp_path / "x" / "one.tfstate").write_text(json.dumps(STATE))
    (tmp_path / "x" / "notes.txt").write_text("ignored")
    assert "subnet-1" in load_state_ids([str(tmp_path)])
    assert "subnet-1" in load_state_ids([str(tmp_path / "x" / "one.tfstate")])


def test_errors(tmp_path):
    with pytest.raises(ValueError, match="no such file"):
        load_state_ids([str(tmp_path / "missing.tfstate")])
    with pytest.raises(ValueError, match="no .tfstate files"):
        load_state_ids([str(tmp_path)])
    bad = tmp_path / "bad.tfstate"
    bad.write_text("not json")
    with pytest.raises(ValueError, match="not JSON"):
        load_state_ids([str(bad)])
    with pytest.raises(ValueError, match="needs AWS credentials"):
        load_state_ids(["s3://bucket/key"])


@mock_aws
def test_s3_key_and_prefix():
    s3 = boto3.client("s3", region_name="us-east-1")
    s3.create_bucket(Bucket="tfstate")
    s3.put_object(Bucket="tfstate", Key="live/aws/terraform.tfstate", Body=json.dumps(STATE))
    s3.put_object(Bucket="tfstate", Key="live/aws/terraform.tfstate.backup", Body="x")
    session = boto3.Session(region_name="us-east-1")
    assert "subnet-1" in load_state_ids(["s3://tfstate/live/aws/terraform.tfstate"], session)
    assert "subnet-1" in load_state_ids(["s3://tfstate/live/"], session)
    with pytest.raises(ValueError, match="no .tfstate files"):
        load_state_ids(["s3://tfstate/other/"], session)
