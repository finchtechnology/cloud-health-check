#!/usr/bin/env bash
# Replaces cloud account identifiers with all-zero placeholders, so generated Terraform can be
# committed:
#   - AWS account IDs (12 digits) become 000000000000.
#   - GUIDs (Azure subscription, tenant, principal and client IDs) become
#     00000000-0000-0000-0000-000000000000.
#   - IAM unique IDs (AROA..., AIPA..., AIDA... and the like) keep their prefix and the rest becomes
#     zeros: the account ID can be decoded from them.
#   - S3 canonical user IDs (64 hex characters, in bucket ACL grants) become 64 zeros: they identify
#     the account too.
# The placeholders keep each value's format, and scripts/check-ids.sh accepts only them.
#
# Usage: scripts/redact.sh FILE...   rewrites each file in place
#        scripts/redact.sh < in > out
#
# Needs bash and perl (both ship with macOS and Linux runners); runs on macOS bash 3.2.
set -euo pipefail

redact() {
  # perl rather than sed, for lookarounds: a 12-digit run with no digit on either side, so IDs next
  # to each other (123...:456...) are both caught and longer numbers are left alone.
  perl -pe '
    s/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}/00000000-0000-0000-0000-000000000000/g;
    s/(?<![0-9])[0-9]{12}(?![0-9])/000000000000/g;
    s/(?<![A-Z0-9])(A(?:ROA|IPA|IDA|GPA|KIA|SIA|NPA|NVA|CCA|PKA|SCA))([A-Z0-9]{16,17})(?![A-Z0-9])/$1 . ("0" x length($2))/ge;
    s/(?<![0-9a-zA-Z:])[0-9a-f]{64}(?![0-9a-zA-Z])/"0" x 64/ge;
  '
}

if [ "$#" -eq 0 ]; then
  redact
  exit 0
fi

for file in "$@"; do
  tmp="$(mktemp)"
  redact < "$file" > "$tmp"
  if cmp -s "$file" "$tmp"; then
    rm -f "$tmp"
  else
    cat "$tmp" > "$file" # keeps the file's permissions
    rm -f "$tmp"
    echo "redacted: $file"
  fi
done
