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

`lambda:ListFunctions` returns each function's environment variables along with its name and ARN, and those often hold secrets. AWS has no list call that leaves them out. The scanner reads only the name and ARN, and never stores, prints or writes the rest. Anyone who can assume the scanning role can still read the variables, though, so limit who can assume it. The [scanner role](../scanner/terraform/aws-scanner-role) trusts only the IAM users or roles in `trusted_principal_arns`, which is required and doesn't accept the account root. If you attach the policy to a role of your own instead, give it the same narrow trust policy.

### What code coverage counts

The inventory covers VPCs, subnets, security groups, internet gateways, EC2 instances, EBS volumes, Elastic IPs and Lambda functions in each scanned region, plus S3 buckets, IAM roles and IAM users. It leaves out what AWS creates on its own: the default VPC with its subnets and internet gateway, default security groups, service-linked and reserved roles, and instances' root volumes (managed through the instance). `--ignore ARN_GLOB` leaves out more, such as resources another team owns.

A resource counts as managed when it carries a `managed_by = Terraform` tag (`ManagedBy` and `managed-by` work too, in any case). When the scan is given Terraform state with `--state`, it counts a resource as managed only if its ID or ARN appears in that state instead, which doesn't depend on tagging.

### Reading Terraform state (optional)

`--state` takes local `.tfstate` files or folders, or S3 locations (`s3://bucket/key`, or `s3://bucket/prefix/` for every `.tfstate` under it). For S3, the scanning identity also needs [policies/aws-scanner-state.json](policies/aws-scanner-state.json), with `STATE_BUCKET` replaced by the bucket name: `s3:GetObject` on the state objects and `s3:ListBucket` on the bucket. If the bucket uses a customer managed KMS key, add `kms:Decrypt` on that key.

State can hold secrets. The scanner keeps only each managed resource's `id` and `arn` and never writes or prints the rest.

## Azure

Assign the built-in **Reader** role on the scanned resource group, or on the subscription for a subscription-wide scan. Reader grants far more than the scan uses; for exactly what it uses, create the custom role in [policies/azure-scanner-role.json](policies/azure-scanner-role.json) (replace `SUBSCRIPTION_ID` in `AssignableScopes`) and assign that instead. A test keeps the role and the checks in step and fails if the role holds anything but `read` actions.

The scanner lists resources through Azure Resource Manager and each service's SDK (storage, network, compute), not Azure Resource Graph, so it also works where Resource Graph isn't available.

| Check | What it finds | Severity | Actions |
| --- | --- | --- | --- |
| COV-01 | Code coverage: share of resources managed by Terraform (lead finding) | Info | `Microsoft.Resources/subscriptions/resourceGroups/read`, `Microsoft.Resources/subscriptions/resourceGroups/resources/read` (one resource group) or `Microsoft.Resources/subscriptions/resources/read` (subscription) |
| HYG-01 | Resources with no tags | Low | Same as COV-01 (shares its inventory) |
| EXP-01 | Storage accounts that allow anonymous blob access (`allow_blob_public_access`) | High | `Microsoft.Storage/storageAccounts/read` |
| EXP-02 | NSG rules allowing SSH (22) or RDP (3389) inbound from `*`, `Internet`, `0.0.0.0/0` or `::/0`, port ranges and lists included | High | `Microsoft.Network/networkSecurityGroups/read` |
| HYG-02 | Managed disks attached to nothing | Medium | `Microsoft.Compute/disks/read` |
| HYG-03 | Public IP addresses associated with nothing | Low | `Microsoft.Network/publicIPAddresses/read` |

Identity checks (IAM-01, IAM-02) have no Azure counterpart in the scanner: credentials and MFA live in Entra ID, which Reader on a subscription or resource group can't read. Every Azure report says so under "Not covered by this scan".

### What code coverage counts

The inventory is every top-level resource in scope, as Azure Resource Manager lists it; child resources such as subnets and NSG rules belong to their parent. It leaves out what Azure creates on its own: Network Watchers and their flow logs, and Application Insights smart detection rules. `--ignore ID_GLOB` (any case) leaves out more.

A resource counts as managed when it carries a `managed_by = Terraform` tag (`ManagedBy` and `managed-by` work too, in any case). With `--state`, it counts as managed only if its resource ID appears in that state (compared in any case, since Azure APIs vary the case of IDs).

### Reading Terraform state (optional)

`--state` takes local `.tfstate` files or folders, or Azure Blob locations: `https://ACCOUNT.blob.core.windows.net/CONTAINER/key`, or `.../CONTAINER/prefix/` (or just the container) for every `.tfstate` under it. The scanning identity also needs **Storage Blob Data Reader** on that container or storage account (data action `Microsoft.Storage/storageAccounts/blobServices/containers/blobs/read`). The scanner signs in to Blob storage with the same `DefaultAzureCredential`, never with account keys. Because that sends an Azure access token, an https location is read only when its host is an Azure Blob endpoint (`*.blob.core.windows.net`, the US Government and China equivalents, or `*.blob.storage.azure.net`), with no user name or port. Any other URL is refused before a request is made.

State can hold secrets. The scanner keeps only each managed resource's `id` and never writes or prints the rest.

## Remediation functions

The remediation functions are separate from the scanner and get their own, smaller access. Both read the changed resource before acting, and get write actions only in enforce mode.

| Fix | AWS (notify) | AWS (enforce adds) | Azure (notify) | Azure (enforce adds) |
| --- | --- | --- | --- | --- |
| public-access | `s3:GetBucketPublicAccessBlock`, `s3:GetBucketTagging` | `s3:PutBucketPublicAccessBlock` | `Microsoft.Storage/storageAccounts/read` | `Microsoft.Storage/storageAccounts/write` |
| open-admin | `ec2:DescribeSecurityGroups`, `ec2:DescribeSecurityGroupRules` | `ec2:RevokeSecurityGroupIngress` | `Microsoft.Network/networkSecurityGroups/read` | `Microsoft.Network/networkSecurityGroups/securityRules/delete` |
| needs-owner | `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `s3:GetBucketTagging` | `ec2:CreateTags` (only the `needs-owner` key), `s3:PutBucketTagging` | `Microsoft.Resources/tags/read` | `Microsoft.Resources/tags/write` |

On AWS the Terraform stack builds the function's role from this list for the chosen mode, plus logging and publishing to the alert topic. On Azure, `assign_roles = true` creates a custom role with the same actions on the watched resource group and assigns it to the function's identity. Where role assignments aren't allowed, the Azure function still logs every change it sees, with who made it, but can't check or fix it.
