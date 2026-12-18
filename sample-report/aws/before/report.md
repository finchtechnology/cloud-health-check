# Cloud health check: AWS

Scope: AWS account 000000000000 (us-east-1)

Generated 2026-12-18 18:04 UTC by cloud-health-check 0.1.0, read-only.

## Summary

**Code coverage: 9%** (1 of 11 resources managed by Terraform, measured by the managed_by = Terraform tag)

| Severity | Findings |
| --- | --- |
| Critical | 1 |
| High | 2 |
| Medium | 0 |
| Low | 8 |
| Info | 0 |

Checks run: COV-01, EXP-01, EXP-02, HYG-01, HYG-02, HYG-03, IAM-01, IAM-02

### Not covered by this scan

- 1 resources were left out because their tags couldn't be read (access denied, for example by an organization policy): iam:role pluralsight-labs-limit-concurrency-function-role. Leave them out with --ignore if another team owns them.

## Not in code

Resources built outside Terraform:

- `arn:aws:ec2:us-east-1:000000000000:instance/i-01367d5088b77559a`
- `arn:aws:ec2:us-east-1:000000000000:internet-gateway/igw-0dfdd0246c7816c4f`
- `arn:aws:ec2:us-east-1:000000000000:security-group/sg-0d2d9467fee50b359`
- `arn:aws:ec2:us-east-1:000000000000:subnet/subnet-003ac604ed63e314c`
- `arn:aws:ec2:us-east-1:000000000000:subnet/subnet-0fb6d0587666d0793`
- `arn:aws:ec2:us-east-1:000000000000:vpc/vpc-0f20cefefe64f22ed`
- `arn:aws:iam::000000000000:role/cfst-1449-d68b00a67619a650ba0ae09f029e38-LambdaRole-a2BJOVcZeHPz`
- `arn:aws:iam::000000000000:role/clickops-app-role`
- `arn:aws:lambda:us-east-1:000000000000:function:cfst-1449-d68b00a67619a650ba0ae09f029-InitFunction-0KhHSVFGvcoj`
- `arn:aws:s3:::finch-clickops-c0825eb6`

## Findings

### Critical (1)

| Check | Finding | Resource | Fix |
| --- | --- | --- | --- |
| IAM-02 | Root account without MFA: The root user has no MFA device. | `arn:aws:iam::000000000000:root` | Add an MFA device (a hardware key or passkey) to the root user. |

### High (2)

| Check | Finding | Resource | Fix |
| --- | --- | --- | --- |
| EXP-01 | S3 bucket without Block Public Access: Off for this bucket and the account: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. | `arn:aws:s3:::finch-clickops-c0825eb6` | Turn on all four Block Public Access settings for the account, or at least for the bucket; serve public content through CloudFront instead. |
| EXP-02 | SSH or RDP open to the internet: clickops-app allows SSH (22) from 0.0.0.0/0. | `arn:aws:ec2:us-east-1:000000000000:security-group/sg-0d2d9467fee50b359` (us-east-1) | Remove the rule; reach instances through Session Manager, or allow only known address ranges. |

### Low (8)

| Check | Finding | Resource | Fix |
| --- | --- | --- | --- |
| HYG-01 | Untagged resource: ec2:instance i-01367d5088b77559a has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:ec2:us-east-1:000000000000:instance/i-01367d5088b77559a` (us-east-1) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |
| HYG-01 | Untagged resource: ec2:internet-gateway igw-0dfdd0246c7816c4f has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:ec2:us-east-1:000000000000:internet-gateway/igw-0dfdd0246c7816c4f` (us-east-1) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |
| HYG-01 | Untagged resource: ec2:security-group sg-0d2d9467fee50b359 has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:ec2:us-east-1:000000000000:security-group/sg-0d2d9467fee50b359` (us-east-1) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |
| HYG-01 | Untagged resource: ec2:subnet subnet-003ac604ed63e314c has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:ec2:us-east-1:000000000000:subnet/subnet-003ac604ed63e314c` (us-east-1) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |
| HYG-01 | Untagged resource: ec2:subnet subnet-0fb6d0587666d0793 has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:ec2:us-east-1:000000000000:subnet/subnet-0fb6d0587666d0793` (us-east-1) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |
| HYG-01 | Untagged resource: ec2:vpc vpc-0f20cefefe64f22ed has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:ec2:us-east-1:000000000000:vpc/vpc-0f20cefefe64f22ed` (us-east-1) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |
| HYG-01 | Untagged resource: iam:role clickops-app-role has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:iam::000000000000:role/clickops-app-role` (global) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |
| HYG-01 | Untagged resource: s3:bucket finch-clickops-c0825eb6 has no tags besides Name, so its owner, environment and cost are unknown. | `arn:aws:s3:::finch-clickops-c0825eb6` (global) | Tag it with at least owner, environment and managed_by (default_tags in Terraform). |

