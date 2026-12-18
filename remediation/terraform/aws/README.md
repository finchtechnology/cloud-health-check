# AWS remediation stack

Deploys the [remediation function](../../aws/lambda/remediate.py) and what feeds it:

- a single-region CloudTrail trail, since EventBridge only receives "AWS API Call via CloudTrail" events while a trail is logging, with its own bucket (`finch-healthcheck-trail-<random>`: public access blocked, TLS only, versioned, encrypted, expiring)
- two EventBridge rules: bucket changes (`CreateBucket`, `PutBucketPolicy`, `PutBucketAcl`, `PutBucketPublicAccessBlock`, `DeleteBucketPublicAccessBlock`) and EC2 changes (`AuthorizeSecurityGroupIngress`, `RunInstances`, `CreateVolume`)
- the function (`healthcheck-remediate`, Python 3.14, arm64), its log group and role
- an SNS topic for alerts, with an optional email subscription

`mode = "notify"` (the default) logs and alerts, and the role can only read. `mode = "enforce"` also fixes, and only then does the role get the write actions: Block Public Access and tagging on buckets, revoking security group ingress, and creating the `needs-owner` tag (no other tag key) on instances and volumes. Resources tagged `managed_by = Terraform` are never touched, and neither are changes made by `exempt_principal_arns` (by default, GitHub Actions sessions).

EventBridge rules are regional: deploy the stack once per region you want watched.

The pipeline deploys it: `plan-aws` posts the plan on pull requests, and `apply-aws` applies it when a change reaches `main`, after an approval. To try enforce mode, apply with `-var mode=enforce`, or change the default in a pull request.

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17 |
| <a name="requirement_archive"></a> [archive](#requirement\_archive) | ~> 2.7 |
| <a name="requirement_aws"></a> [aws](#requirement\_aws) | ~> 6.0 |
| <a name="requirement_random"></a> [random](#requirement\_random) | ~> 3.7 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_archive"></a> [archive](#provider\_archive) | 2.8.1 |
| <a name="provider_aws"></a> [aws](#provider\_aws) | 6.75.0 |
| <a name="provider_random"></a> [random](#provider\_random) | 3.9.1 |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [aws_cloudtrail.this](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudtrail) | resource |
| [aws_cloudwatch_event_rule.ec2](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_rule) | resource |
| [aws_cloudwatch_event_rule.s3](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_rule) | resource |
| [aws_cloudwatch_event_target.function](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_event_target) | resource |
| [aws_cloudwatch_log_group.function](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/cloudwatch_log_group) | resource |
| [aws_iam_role.function](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role) | resource |
| [aws_iam_role_policy.function](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/iam_role_policy) | resource |
| [aws_lambda_function.remediate](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_function) | resource |
| [aws_lambda_permission.events](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/lambda_permission) | resource |
| [aws_s3_bucket.trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket) | resource |
| [aws_s3_bucket_lifecycle_configuration.trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_lifecycle_configuration) | resource |
| [aws_s3_bucket_ownership_controls.trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_ownership_controls) | resource |
| [aws_s3_bucket_policy.trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_policy) | resource |
| [aws_s3_bucket_public_access_block.trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_public_access_block) | resource |
| [aws_s3_bucket_server_side_encryption_configuration.trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_server_side_encryption_configuration) | resource |
| [aws_s3_bucket_versioning.trail](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/s3_bucket_versioning) | resource |
| [aws_sns_topic.alerts](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/sns_topic) | resource |
| [aws_sns_topic_subscription.email](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/sns_topic_subscription) | resource |
| [random_id.suffix](https://registry.terraform.io/providers/hashicorp/random/latest/docs/resources/id) | resource |
| [archive_file.function](https://registry.terraform.io/providers/hashicorp/archive/latest/docs/data-sources/file) | data source |
| [aws_caller_identity.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/caller_identity) | data source |
| [aws_partition.current](https://registry.terraform.io/providers/hashicorp/aws/latest/docs/data-sources/partition) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_alert_email"></a> [alert\_email](#input\_alert\_email) | Email address to subscribe to the alert topic (it must confirm the subscription). Null adds no subscription. | `string` | `null` | no |
| <a name="input_environment"></a> [environment](#input\_environment) | Value of the environment tag. | `string` | `"sandbox"` | no |
| <a name="input_exempt_principal_arns"></a> [exempt\_principal\_arns](#input\_exempt\_principal\_arns) | ARN globs of principals whose changes are never remediated, such as the deploy pipeline. The default covers GitHub Actions sessions from aws-actions/configure-aws-credentials, whose resources Terraform tags after creating them. | `list(string)` | <pre>[<br/>  "arn:aws:sts::*:assumed-role/*/GitHubActions"<br/>]</pre> | no |
| <a name="input_force_destroy"></a> [force\_destroy](#input\_force\_destroy) | Let terraform destroy empty the trail bucket. Leave false outside short-lived sandboxes. | `bool` | `false` | no |
| <a name="input_log_retention_days"></a> [log\_retention\_days](#input\_log\_retention\_days) | Days to keep the function's logs. | `number` | `30` | no |
| <a name="input_mode"></a> [mode](#input\_mode) | notify logs and alerts only; enforce also fixes. Start with notify, and switch only with the account owner's written approval. | `string` | `"notify"` | no |
| <a name="input_name_prefix"></a> [name\_prefix](#input\_name\_prefix) | Prefix for every resource name. | `string` | `"healthcheck"` | no |
| <a name="input_region"></a> [region](#input\_region) | Region to watch. EventBridge rules are regional: deploy the stack once per region. | `string` | `"us-east-1"` | no |
| <a name="input_trail_retention_days"></a> [trail\_retention\_days](#input\_trail\_retention\_days) | Days to keep CloudTrail log files in the trail bucket. | `number` | `30` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_alert_topic_arn"></a> [alert\_topic\_arn](#output\_alert\_topic\_arn) | SNS topic that receives every finding. |
| <a name="output_function_name"></a> [function\_name](#output\_function\_name) | The remediation function; its log group is /aws/lambda/<name>. |
| <a name="output_mode"></a> [mode](#output\_mode) | notify or enforce. |
| <a name="output_trail_bucket"></a> [trail\_bucket](#output\_trail\_bucket) | Bucket holding the CloudTrail log files. |
<!-- END_TF_DOCS -->
