from conftest import ACCOUNT, SUBSCRIPTION

from healthcheck.redact import ACCOUNT_PLACEHOLDER, GUID_PLACEHOLDER, redact


def test_account_id_in_arn():
    assert redact(f"arn:aws:iam::{ACCOUNT}:role/x") == f"arn:aws:iam::{ACCOUNT_PLACEHOLDER}:role/x"


def test_guid():
    assert redact(f"/subscriptions/{SUBSCRIPTION}/rg") == f"/subscriptions/{GUID_PLACEHOLDER}/rg"


def test_adjacent_ids_and_other_numbers():
    other = "9876" + "54321098"
    assert redact(f"{ACCOUNT}:{other}") == f"{ACCOUNT_PLACEHOLDER}:{ACCOUNT_PLACEHOLDER}"
    assert redact("size 1234567890123 port 22") == "size 1234567890123 port 22"


def test_iam_unique_id_keeps_prefix():
    assert redact("AROA" + "EXAMPLE2EXAMPLE3X") == "AROA" + "0" * 17


def test_canonical_id_but_not_lock_hash():
    canon = "b81a" + "a" * 60
    assert redact(f"id {canon}") == "id " + "0" * 64
    assert redact(f"zh:{canon}") == f"zh:{canon}"
