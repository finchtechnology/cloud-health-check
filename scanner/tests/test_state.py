import json
from types import SimpleNamespace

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


class _Blob:
    def __init__(self, text):
        self.text = text

    def readall(self):
        return self.text.encode()


class _Container:
    blobs = {
        "env/prod.tfstate": json.dumps(STATE),
        "env/prod.tfstate.backup": "x",
        "env/notes.md": "x",
    }

    def __init__(self, account_url, container, credential=None):
        assert account_url == "https://acct.blob.core.windows.net"
        assert container == "tfstate"
        assert credential == "cred"

    def list_blobs(self, name_starts_with=None):
        return [SimpleNamespace(name=n) for n in self.blobs if n.startswith(name_starts_with or "")]

    def download_blob(self, name):
        return _Blob(self.blobs[name])


def test_azure_blob_key_and_prefix(monkeypatch):
    import azure.storage.blob

    monkeypatch.setattr(azure.storage.blob, "ContainerClient", _Container)
    url = "https://acct.blob.core.windows.net/tfstate/"
    assert "subnet-1" in load_state_ids([url + "env/prod.tfstate"], azure_credential="cred")
    assert "subnet-1" in load_state_ids([url + "env/"], azure_credential="cred")
    assert "subnet-1" in load_state_ids([url], azure_credential="cred")
    with pytest.raises(ValueError, match="needs Azure credentials"):
        load_state_ids([url])
    with pytest.raises(ValueError, match="no .tfstate files"):
        load_state_ids([url + "other/"], azure_credential="cred")


class _NoContainer:
    def __init__(self, *args, **kwargs):
        raise AssertionError("no request should be made to a non-Azure host")


@pytest.mark.parametrize(
    "url",
    [
        "https://acct.blob.example.com/tfstate/prod.tfstate",
        "https://acct.blob.core.windows.net.example.com/tfstate/prod.tfstate",
        "https://acct.blob.core.windows.net@example.com/tfstate/prod.tfstate",
        "https://user@acct.blob.core.windows.net/tfstate/prod.tfstate",
        "https://acct.blob.core.windows.net:8443/tfstate/prod.tfstate",
        "http://acct.blob.core.windows.net/tfstate/prod.tfstate",
        "https://example.com/tfstate/prod.tfstate",
    ],
)
def test_non_azure_blob_url_is_refused_before_any_request(monkeypatch, url):
    import azure.storage.blob

    monkeypatch.setattr(azure.storage.blob, "ContainerClient", _NoContainer)
    with pytest.raises(ValueError, match="not a supported state location"):
        load_state_ids([url], azure_credential="cred")


@pytest.mark.parametrize(
    ("url", "account_url"),
    [
        ("https://ACCT.Blob.Core.Windows.Net/tfstate/", "https://acct.blob.core.windows.net"),
        (
            "https://acct.blob.core.usgovcloudapi.net/tfstate/",
            "https://acct.blob.core.usgovcloudapi.net",
        ),
        (
            "https://acct.blob.core.chinacloudapi.cn/tfstate/",
            "https://acct.blob.core.chinacloudapi.cn",
        ),
        (
            "https://acct.z12.blob.storage.azure.net/tfstate/",
            "https://acct.z12.blob.storage.azure.net",
        ),
    ],
)
def test_azure_blob_endpoints_in_every_cloud(monkeypatch, url, account_url):
    import azure.storage.blob

    seen = []

    class _Recording(_Container):
        def __init__(self, account_url, container, credential=None):
            seen.append(account_url)

    monkeypatch.setattr(azure.storage.blob, "ContainerClient", _Recording)
    assert "subnet-1" in load_state_ids([url], azure_credential="cred")
    assert seen == [account_url]
