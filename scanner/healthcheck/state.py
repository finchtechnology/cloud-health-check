"""Reads Terraform state files for exact code coverage.

Only resource identifiers are kept: the id and arn attributes of each managed resource instance.
Attributes that point at other resources (vpc_id, role_arn) are skipped, so a console-built VPC
doesn't count as managed because a Terraform subnet refers to it. The rest of the state, which
can hold secrets, is never stored, printed or written. Sources are read-only: a local file or
folder, an S3 object or prefix (s3://bucket/key or s3://bucket/prefix/), or an Azure Blob or
prefix (https://ACCOUNT.blob.core.windows.net/CONTAINER/key, or .../CONTAINER/prefix/).

An https location is only read if its host is an Azure Blob endpoint, since the scanner sends it an
Azure access token. Any other URL is refused before a request is made.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

_ID_KEYS = ("id", "arn")

# Blob endpoints in Azure public, US Government and China clouds, and Azure DNS zone endpoints
# (ACCOUNT.zNN.blob.storage.azure.net).
_BLOB_HOST_SUFFIXES = (
    ".blob.core.windows.net",
    ".blob.core.usgovcloudapi.net",
    ".blob.core.chinacloudapi.cn",
    ".blob.storage.azure.net",
)


def ids_from_state(document: dict[str, Any]) -> set[str]:
    """Identifiers of the managed resources in one state document (format version 4)."""
    found: set[str] = set()
    for resource in document.get("resources", []):
        if resource.get("mode") != "managed":
            continue
        for instance in resource.get("instances", []):
            attributes = instance.get("attributes") or {}
            for key, value in attributes.items():
                if not isinstance(value, str) or not value:
                    continue
                if key in _ID_KEYS:
                    found.add(value)
    return {_normalize(v) for v in found}


def _normalize(value: str) -> str:
    """IDs compare case-insensitively (Azure resource IDs vary in case between APIs)."""
    return value.lower()


def _parse(text: str, source: str) -> set[str]:
    try:
        document = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"{source} is not a Terraform state file (not JSON)") from exc
    if not isinstance(document, dict) or "resources" not in document:
        raise ValueError(f"{source} is not a Terraform state file (no resources)")
    return ids_from_state(document)


def _local(path: Path) -> Iterable[tuple[str, str]]:
    files = sorted(path.rglob("*.tfstate")) if path.is_dir() else [path]
    for file in files:
        yield str(file), file.read_text(encoding="utf-8")


def _s3(uri: str, session: Any) -> Iterable[tuple[str, str]]:
    bucket, _, key = uri[len("s3://") :].partition("/")
    s3 = session.client("s3")
    if key and not key.endswith("/"):
        keys = [key]
    else:
        keys = []
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket, Prefix=key):
            keys += [o["Key"] for o in page.get("Contents", []) if o["Key"].endswith(".tfstate")]
    for k in keys:
        body = s3.get_object(Bucket=bucket, Key=k)["Body"].read().decode("utf-8")
        yield f"s3://{bucket}/{k}", body


def _azure_blob(url: str, credential: Any) -> Iterable[tuple[str, str]]:
    from azure.storage.blob import ContainerClient

    parsed = urlparse(url)
    host = parsed.hostname or ""
    container, _, key = parsed.path.lstrip("/").partition("/")
    if not container:
        raise ValueError(f"{url}: give at least the container")
    client = ContainerClient(f"https://{host}", container, credential=credential)
    if key and not key.endswith("/"):
        names = [key]
    else:
        names = [b.name for b in client.list_blobs(name_starts_with=key or None)]
        names = [n for n in names if n.endswith(".tfstate")]
    for name in names:
        text = client.download_blob(name).readall().decode("utf-8")
        yield f"{host}/{container}/{name}", text


def _is_azure_blob(source: str) -> bool:
    """True for an https URL whose host is an Azure Blob endpoint, with no user, password or port,
    so the Azure token only ever goes to Azure Storage."""
    parsed = urlparse(source)
    host = parsed.hostname or ""
    return (
        parsed.scheme == "https"
        and parsed.netloc.lower() == host
        and host.endswith(_BLOB_HOST_SUFFIXES)
    )


def load_state_ids(
    sources: Iterable[str], aws_session: Any = None, azure_credential: Any = None
) -> set[str]:
    """All resource identifiers in the given state sources; ValueError on an unreadable one."""
    ids: set[str] = set()
    for source in sources:
        if source.startswith("s3://"):
            if aws_session is None:
                raise ValueError(f"{source}: S3 state needs AWS credentials")
            documents = _s3(source, aws_session)
        elif _is_azure_blob(source):
            if azure_credential is None:
                raise ValueError(f"{source}: Azure Blob state needs Azure credentials")
            documents = _azure_blob(source, azure_credential)
        elif "://" in source:
            raise ValueError(
                f"{source}: not a supported state location; give a local path, "
                "s3://bucket/key or https://ACCOUNT.blob.core.windows.net/CONTAINER/key"
            )
        else:
            path = Path(source)
            if not path.exists():
                raise ValueError(f"{source}: no such file or folder")
            documents = _local(path)
        count = 0
        for name, text in documents:
            ids |= _parse(text, name)
            count += 1
        if count == 0:
            raise ValueError(f"{source}: no .tfstate files found")
    return ids


def is_managed(identifiers: Iterable[str], state_ids: set[str]) -> bool:
    """True when any of a resource's identifiers (ARN, ID) is in the state."""
    return any(_normalize(i) in state_ids for i in identifiers if i)
