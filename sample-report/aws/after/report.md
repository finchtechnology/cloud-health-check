# Cloud health check: AWS

Scope: AWS account 000000000000 (us-east-1)

Generated 2026-12-18 18:12 UTC by cloud-health-check 0.1.0, read-only.

## Summary

**Code coverage: 86%** (12 of 14 resources managed by Terraform, measured by Terraform state)

| Severity | Findings |
| --- | --- |
| Critical | 1 |
| High | 0 |
| Medium | 0 |
| Low | 0 |
| Info | 0 |

Checks run: COV-01, EXP-01, EXP-02, HYG-01, HYG-02, HYG-03, IAM-01, IAM-02

### Not covered by this scan

- 1 resources were left out because their tags couldn't be read (access denied, for example by an organization policy): iam:role pluralsight-labs-limit-concurrency-function-role. Leave them out with --ignore if another team owns them.

## Not in code

Resources built outside Terraform:

- `arn:aws:iam::000000000000:role/cfst-1449-d68b00a67619a650ba0ae09f029e38-LambdaRole-a2BJOVcZeHPz`
- `arn:aws:lambda:us-east-1:000000000000:function:cfst-1449-d68b00a67619a650ba0ae09f029-InitFunction-0KhHSVFGvcoj`

## Findings

### Critical (1)

| Check | Finding | Resource | Fix |
| --- | --- | --- | --- |
| IAM-02 | Root account without MFA: The root user has no MFA device. | `arn:aws:iam::000000000000:root` | Add an MFA device (a hardware key or passkey) to the root user. |

