# aws-scanner-role

A read-only IAM role for `healthcheck scan aws`, with exactly the actions in [docs/policies/aws-scanner.json](../../../docs/policies/aws-scanner.json) and, when `state_bucket` is set, read access to one Terraform state bucket. Running the scan under this role shows the scanner needs nothing more.

```bash
terraform init
terraform apply -var 'trusted_principal_arns=["arn:aws:iam::<account>:role/<who-runs-the-scan>"]'

# then add a profile that assumes it, and scan with it
aws configure set profile.healthcheck.role_arn "$(terraform output -raw role_arn)"
aws configure set profile.healthcheck.source_profile default
healthcheck scan aws --profile healthcheck
```

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17 |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | ~> 6.0 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_aws"></a> [aws](#provider\_aws) | 6.75.0 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [aws_iam_role.scanner](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role_policy.read](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_iam_role_policy.state](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_caller_identity.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/caller_identity) | data source |
| [aws_partition.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/partition) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_max_session_hours"></a> [max\_session\_hours](#input\_max\_session\_hours) | Longest session the role allows, in hours (1 to 12). | `number` | `1` | no |
| <a name="input_name"></a> [name](#input\_name) | Name of the scanner role. | `string` | `"healthcheck-scanner"` | no |
| <a name="input_state_bucket"></a> [state\_bucket](#input\_state\_bucket) | S3 bucket holding Terraform state to read with --state. Null grants no state access. | `string` | `null` | no |
| <a name="input_tags"></a> [tags](#input\_tags) | Tags for the role. | `map(string)` | `{}` | no |
| <a name="input_trusted_principal_arns"></a> [trusted\_principal\_arns](#input\_trusted\_principal\_arns) | IAM principals allowed to assume the role, such as the user or SSO role that runs the scan. Empty means any principal in this account that is itself allowed sts:AssumeRole on it. | `list(string)` | `[]` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_role_arn"></a> [role\_arn](#output\_role\_arn) | ARN of the scanner role, for `aws sts assume-role` or an AWS profile's role\_arn. |
<!-- END_TF_DOCS -->
