# Permissions

The scanner only reads. It needs no write access in either cloud, and it never stores credentials: it uses the standard credential chain on AWS and `DefaultAzureCredential` on Azure.

## AWS

Attach [policies/aws-scanner.json](policies/aws-scanner.json) to the role or user that runs the scan, or create a role with it from [scanner/terraform/aws-scanner-role](../scanner/terraform/aws-scanner-role). It grants exactly the actions below, on `*` (none of these calls can be scoped to a resource). A test keeps the policy and the checks in step, and fails if a check needs an action the policy lacks or the policy grants anything but a read.

| Check | What it finds | Severity | Actions |
| --- | --- | --- | --- |
| COV-01 | Code coverage: share of resources managed by Terraform (lead finding) | Info | `ec2:DescribeVpcs`, `ec2:DescribeSubnets`, `ec2:DescribeSecurityGroups`, `ec2:DescribeInternetGateways`, `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeAddresses`, `lambda:ListFunctions`, `lambda:ListTags`, `s3:ListAllMyBuckets`, `s3:GetBucketTagging`, `iam:ListRoles`, `iam:ListRoleTags`, `iam:ListUsers`, `iam:ListUserTags` |
| HYG-01 | Resources with no tags besides `Name` | Low | Same as COV-01 (shares its inventory) |
| IAM-01 | Active access keys older than 90 days | High | `iam:GenerateCredentialReport`, `iam:GetCredentialReport` |
| IAM-02 | Root user without MFA, or with access keys | Critical | `iam:GetAccountSummary` |
| EXP-01 | S3 buckets without Block Public Access (bucket or account level) | High | `s3:GetAccountPublicAccessBlock`, `s3:ListAllMyBuckets`, `s3:GetBucketPublicAccessBlock` |
| EXP-02 | Security groups allowing SSH (22) or RDP (3389) from `0.0.0.0/0` or `::/0` | High | `ec2:DescribeSecurityGroups` |
| HYG-02 | EBS volumes attached to nothing | Medium | `ec2:DescribeVolumes` |
| HYG-03 | Elastic IPs associated with nothing | Low | `ec2:DescribeAddresses` |

`iam:GenerateCredentialReport` is the one call that isn't a pure read: it asks IAM to build the account's credential report so it can be read. It changes no resource.

### What code coverage counts

The inventory covers VPCs, subnets, security groups, internet gateways, EC2 instances, EBS volumes, Elastic IPs and Lambda functions in each scanned region, plus S3 buckets, IAM roles and IAM users. It leaves out what AWS creates on its own: the default VPC with its subnets and internet gateway, default security groups, service-linked and reserved roles, and instances' root volumes (managed through the instance). `--ignore ARN_GLOB` leaves out more, such as resources another team owns.

A resource counts as managed when it carries a `managed_by = Terraform` tag (`ManagedBy` and `managed-by` work too, in any case). When the scan is given Terraform state with `--state`, it counts a resource as managed only if its ID or ARN appears in that state instead, which doesn't depend on tagging.

### Reading Terraform state (optional)

`--state` takes local `.tfstate` files or folders, or S3 locations (`s3://bucket/key`, or `s3://bucket/prefix/` for every `.tfstate` under it). For S3, the scanning identity also needs [policies/aws-scanner-state.json](policies/aws-scanner-state.json), with `STATE_BUCKET` replaced by the bucket name: `s3:GetObject` on the state objects and `s3:ListBucket` on the bucket. If the bucket uses a customer managed KMS key, add `kms:Decrypt` on that key.

State can hold secrets. The scanner keeps only each managed resource's `id` and `arn` and never writes or prints the rest.

## Azure

Reader on the scanned resource group, or on the subscription for a subscription-wide scan. The per-check table arrives with the Azure checks.
