# Sample reports

Real scanner output from a short-lived sandbox AWS account and Azure subscription, before and after the [ClickOps to code](https://github.com/finchtechnology/clickops-to-terraform) import. IDs are redacted (the scanner's default), and the sandboxes no longer exist.

| | AWS before | AWS after | Azure before | Azure after |
| --- | --- | --- | --- | --- |
| Code coverage | 9% (1 of 11, by the `managed_by` tag) | 86% (12 of 14, by Terraform state) | 0% (0 of 3, by the `managed_by` tag) | 100% (4 of 4, by Terraform state) |
| Critical | 1 | 1 | 0 | 0 |
| High | 2 | 0 | 2 | 0 |
| Low | 8 | 0 | 3 | 0 |

## AWS

- [before/report.md](aws/before/report.md) ([HTML](aws/before/report.html)): the console-built environment. An S3 bucket without Block Public Access, SSH open to the internet, and eight untagged resources. The one resource in code is the scanner's own read-only role.
- [after/report.md](aws/after/report.md) ([HTML](aws/after/report.html)): after importing the same resources into Terraform and applying the refactored, module-based stack. Coverage is measured exactly, from the Terraform state, so a tag alone doesn't count.

What is left in the "after" report, and why:

- **Root account without MFA (critical):** only the account owner can fix this, in the console. Terraform can't.
- **Two resources not in code:** a role and a function from the sandbox platform's own CloudFormation stack. Like resources a platform team owns in a client account, they are reported, not imported. The refactored stack also adds three resources of its own, which is why the total grows from 11 to 14.

## Azure

- [before/report.md](azure/before/report.md) ([HTML](azure/before/report.html)): the portal-built environment in one resource group. A storage account that allows anonymous blob access, an NSG rule open to SSH from the internet, and three untagged resources.
- [after/report.md](azure/after/report.md) ([HTML](azure/after/report.html)): after importing the same resources and applying the refactored stack locally. Coverage comes from the Terraform state; the refactored stack adds one resource of its own, so the total grows from 3 to 4.

Both reports list identity (IAM-01, IAM-02) under "Not covered by this scan": credentials and MFA live in Entra ID, which a resource group Reader can't read. The resource group's name is replaced with `rg-demo`.

## Remediation

- [aws/remediation.md](aws/remediation.md): the AWS function's log lines from the same session, in notify mode and then in enforce mode.
- [azure/remediation.md](azure/remediation.md): the Azure function's log lines in notify mode. The sandbox doesn't allow role assignments, so the function caught and logged each change but couldn't read the resources.

## How they were made

```sh
healthcheck scan aws --profile healthcheck --output-dir report/aws-before --ignore '<platform resources>'
# import and apply the refactored stack, then:
healthcheck scan aws --profile healthcheck --output-dir report/aws-after \
  --state s3://<state bucket>/clickops-to-terraform/aws/terraform.tfstate \
  --state scanner/terraform/aws-scanner-role/terraform.tfstate --ignore '<platform resources>'
```

```sh
healthcheck scan azure --subscription-id "$ARM_SUBSCRIPTION_ID" --resource-group "$AZURE_RESOURCE_GROUP" --output-dir report/azure-before
# import and apply the refactored stack locally, then:
healthcheck scan azure --subscription-id "$ARM_SUBSCRIPTION_ID" --resource-group "$AZURE_RESOURCE_GROUP" --output-dir report/azure-after \
  --state <path to the local terraform.tfstate>
```

The `healthcheck` profile assumes the read-only role from [scanner/terraform/aws-scanner-role](../scanner/terraform/aws-scanner-role), so both scans ran with only the documented policy. `--ignore` left out the sandbox platform's login user, admin role, deploy roles, state bucket and its own functions. One more platform role couldn't be read at all (an organization policy denies it), so the report lists it as left out; its name is withheld here.
