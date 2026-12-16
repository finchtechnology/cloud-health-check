#!/usr/bin/env bash
# Fails if a file holds something that looks like an AWS account ID (12 digits), a GUID (Azure
# subscription, tenant or client ID), an IAM unique ID (AROA..., AIPA...) or an S3 canonical user ID
# (64 hex characters; Terraform lock file hashes, which follow "zh:", and lines that name a SHA-256
# checksum are skipped). The all-zero placeholders from scripts/redact.sh pass, and so
# does any value listed in .id-allowlist (one per line, # for comments): use it only for public
# values, such as an AWS-owned account that publishes AMIs.
#
# Usage: scripts/check-ids.sh [FILE...]   with no files, checks every file git tracks
set -euo pipefail

guid='[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
iam='A(ROA|IPA|IDA|GPA|KIA|SIA|NPA|NVA|CCA|PKA|SCA)[A-Z0-9]{16,17}'
canonical='[0-9a-f]{64}'
pattern="${guid}|(^|[^0-9])[0-9]{12}([^0-9]|\$)|(^|[^A-Z0-9])${iam}([^A-Z0-9]|\$)|(^|[^0-9a-zA-Z:])${canonical}([^0-9a-zA-Z]|\$)"
root="$(cd "$(dirname "$0")/.." && pwd)"
allowlist="${root}/.id-allowlist"

if [ "$#" -eq 0 ]; then
  files="$(git -C "$root" ls-files)"
  cd "$root"
else
  files="$(printf '%s\n' "$@")"
fi

found=0
while IFS= read -r file; do
  [ -n "$file" ] && [ -f "$file" ] || continue
  # -I skips binary files; -o prints each match on its own line.
  matches="$(grep -I -n -o -E "$pattern" "$file" || true)"
  [ -n "$matches" ] || continue
  while IFS= read -r match; do
    line="${match%%:*}"
    value="$(printf '%s' "${match#*:}" | grep -o -E "${guid}|${iam}|${canonical}|[0-9]{12}" | head -n 1)"
    # The placeholders from scripts/redact.sh: all zeros, or an IAM prefix followed by zeros.
    if printf '%s' "$value" | grep -q -x -E '0{12}|0{8}-0{4}-0{4}-0{4}-0{12}|0{64}|A[A-Z]{3}0{16,17}'; then
      continue
    fi
    if printf '%s' "$value" | grep -q -x -E "$canonical" && sed -n "${line}p" "$file" | grep -q -i 'sha256'; then
      continue
    fi
    if [ -f "$allowlist" ] && grep -v '^#' "$allowlist" | grep -q -x -F "$value"; then
      continue
    fi
    echo "${file}:${line}: looks like an account, subscription or tenant ID, or an ID that reveals one (run scripts/redact.sh)"
    found=1
  done <<<"$matches"
done <<<"$files"

if [ "$found" -ne 0 ]; then
  exit 1
fi
echo "No account, subscription or tenant IDs found."
