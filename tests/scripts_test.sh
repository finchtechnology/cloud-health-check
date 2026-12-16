#!/usr/bin/env bash
# Tests for scripts/redact.sh and scripts/check-ids.sh. Run: tests/scripts_test.sh
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

check() { # name, expected, actual
  if [ "$2" = "$3" ]; then
    echo "ok: $1"
  else
    echo "FAIL: $1"
    echo "  expected: $2"
    echo "  actual:   $3"
    failures=$((failures + 1))
  fi
}

# Sample values only; none of these is a real account or subscription.
acct="1234""56789012"
other="9876""54321098"
sub="1a2b3c4d-1111-2222-3333-4444""55556666"
role_uid="AROA""EXAMPLE2EXAMPLE3X"
canon="b81a""$(printf 'a%.0s' $(seq 1 60))"

check "account ID in an ARN" \
  'arn:aws:iam::000000000000:role/healthcheck-demo' \
  "$(printf 'arn:aws:iam::%s:role/healthcheck-demo\n' "$acct" | "$root/scripts/redact.sh")"

check "GUID in an Azure resource ID" \
  'id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg"' \
  "$(printf 'id = "/subscriptions/%s/resourceGroups/rg"\n' "$sub" | "$root/scripts/redact.sh")"

check "two account IDs next to each other" \
  '000000000000:000000000000' \
  "$(printf '%s:%s\n' "$acct" "$other" | "$root/scripts/redact.sh")"

check "longer and shorter numbers stay" \
  'size = 1234567890123 port = 22 ami = "ami-0abc12345678901234"' \
  "$(printf 'size = 1234567890123 port = 22 ami = "ami-0abc12345678901234"\n' | "$root/scripts/redact.sh")"

printf 'owner = "%s"\n' "$acct" > "$work/main.tf"
"$root/scripts/redact.sh" "$work/main.tf" > /dev/null
check "rewrites a file in place" 'owner = "000000000000"' "$(cat "$work/main.tf")"

if "$root/scripts/check-ids.sh" "$work/main.tf" > /dev/null; then r=pass; else r=fail; fi
check "check-ids passes placeholders" pass "$r"

printf 'tenant_id = "%s"\n' "$sub" > "$work/leak.tf"
if out="$("$root/scripts/check-ids.sh" "$work/leak.tf")"; then r=pass; else r=fail; fi
check "check-ids fails on a GUID" fail "$r"
case "$out" in *"$sub"*) r=printed ;; *) r=hidden ;; esac
check "check-ids doesn't print the value" hidden "$r"

printf 'role = "arn:aws:iam::%s:role/x"\n' "$acct" > "$work/leak2.tf"
if "$root/scripts/check-ids.sh" "$work/leak2.tf" > /dev/null; then r=pass; else r=fail; fi
check "check-ids fails on an account ID" fail "$r"

check "IAM unique ID keeps its prefix" \
  'unique_id = "AROA00000000000000000"' \
  "$(printf 'unique_id = "%s"\n' "$role_uid" | "$root/scripts/redact.sh")"

check "S3 canonical user ID" \
  "id = \"$(printf '0%.0s' $(seq 1 64))\"" \
  "$(printf 'id = "%s"\n' "$canon" | "$root/scripts/redact.sh")"

check "lock file hashes stay" \
  "\"zh:${canon}\"" \
  "$(printf '"zh:%s"\n' "$canon" | "$root/scripts/redact.sh")"

printf 'unique_id = "%s"\nid = "%s"\n' "$role_uid" "$canon" > "$work/leak3.tf"
if out="$("$root/scripts/check-ids.sh" "$work/leak3.tf")"; then r=pass; else r=fail; fi
check "check-ids fails on IAM unique and canonical IDs" fail "$r"
check "check-ids reports both" 2 "$(printf '%s\n' "$out" | grep -c 'looks like')"

"$root/scripts/redact.sh" "$work/leak3.tf" > /dev/null
if "$root/scripts/check-ids.sh" "$work/leak3.tf" > /dev/null; then r=pass; else r=fail; fi
check "check-ids passes their placeholders" pass "$r"

printf '"zh:%s"\n' "$canon" > "$work/lock.hcl"
if "$root/scripts/check-ids.sh" "$work/lock.hcl" > /dev/null; then r=pass; else r=fail; fi
check "check-ids skips lock file hashes" pass "$r"

if [ "$failures" -ne 0 ]; then
  echo "${failures} test(s) failed"
  exit 1
fi
echo "All tests passed."
