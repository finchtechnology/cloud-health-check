# cloud-health-check

A read-only scanner that reports what in an AWS account or Azure subscription is managed by Terraform and what was built by hand, plus what is risky, and event-driven functions that catch risky changes as they happen. Work in progress: the full README arrives with the first release.

## Status

Reference implementation, built in a sandbox. Under construction.

## Scanner (work in progress)

Python 3.12 or later.

```bash
cd scanner
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest

# AWS: uses the standard credential chain (environment, profile, SSO)
healthcheck scan aws --region us-east-1 --output-dir ../report
# exact coverage from Terraform state instead of tags
healthcheck scan aws --state s3://my-state-bucket/live/ --output-dir ../report

# Azure: signs in with DefaultAzureCredential (for example after `az login`)
healthcheck scan azure --subscription-id "$AZURE_SUBSCRIPTION_ID" --resource-group my-rg --output-dir ../report
# exact coverage from Terraform state instead of tags
healthcheck scan azure --subscription-id "$AZURE_SUBSCRIPTION_ID" \
  --state https://mystateaccount.blob.core.windows.net/tfstate/ --output-dir ../report
```

Reports (`report.md`, `report.html`) open with a summary page: code coverage, then findings by severity. Account, subscription and tenant IDs are redacted unless you pass `--show-ids`. `--fail-on high` exits with status 2 when a finding is high or critical, for use in CI. `healthcheck checks aws` lists the checks.

AWS checks: code coverage (COV-01, the lead finding), untagged resources (HYG-01), access keys older than 90 days (IAM-01), root user without MFA or with keys (IAM-02), S3 Block Public Access (EXP-01), SSH or RDP open to the internet (EXP-02), unattached EBS volumes (HYG-02) and unused Elastic IPs (HYG-03).

Azure checks: code coverage (COV-01), untagged resources (HYG-01), storage accounts allowing anonymous blob access (EXP-01), NSG rules with SSH or RDP open to the internet (EXP-02), unattached managed disks (HYG-02) and unused public IPs (HYG-03). They use Azure Resource Manager and the per-service SDKs, not Resource Graph. Entra ID identity checks are out of reach of a Reader, and each Azure report says so.

The scanner only reads. [docs/permissions.md](docs/permissions.md) lists the actions each check needs. On AWS, [scanner/terraform/aws-scanner-role](scanner/terraform/aws-scanner-role) creates a role with exactly those; on Azure, Reader works, or the custom role in [docs/policies/azure-scanner-role.json](docs/policies/azure-scanner-role.json) grants exactly what the checks use.

## Remediation

Event-driven functions that catch risky changes as they happen, with the same three fixes on both clouds:

- **public-access:** a bucket created or changed without all four Block Public Access settings gets them back (AWS); a storage account allowing anonymous blob access has it turned off (Azure)
- **open-admin:** a security group or network security group rule opening SSH or RDP to the internet is revoked or deleted
- **needs-owner:** a new bucket, instance or volume (AWS), or storage account, virtual machine or managed disk (Azure), with no tags is tagged `needs-owner=true` (on AWS, a `Name` tag alone counts as none)

Both run in `notify` mode by default: they log each finding as JSON and only read. `enforce` mode fixes too, and only then gets write access. Resources tagged `managed_by = Terraform` and changes made by the deploy pipeline are left alone.

| | AWS | Azure |
| --- | --- | --- |
| Events | CloudTrail trail to EventBridge rules | Event Grid system topic on the resource group (`ResourceWriteSuccess`) |
| Function | Lambda, Python 3.14 ([remediation/aws/lambda](remediation/aws/lambda/remediate.py)) | Azure Functions, Python 3.12, Flex Consumption ([remediation/azure/function](remediation/azure/function/remediate.py)) |
| Alerts | SNS topic, optional email | Application Insights traces |
| Deploy | [remediation/terraform/aws](remediation/terraform/aws), through the pipeline behind an approval | [remediation/terraform/azure](remediation/terraform/azure), applied locally |

The permissions each fix needs, per mode, are in [docs/permissions.md](docs/permissions.md#remediation-functions).

## Repo layout

```
scanner/        Python CLI (healthcheck), tests with moto and stubbed Azure clients,
                and a Terraform module for the read-only scanner role
remediation/    event-driven fixes: AWS Lambda, Azure function and the Terraform for each
sample-report/  sanitized reports (coming)
scripts/        redact.sh and check-ids.sh keep account, subscription and tenant IDs out of the repo
```

---

Built in a sandbox. Want this in your environment? Finch delivers it as a fixed-scope project: [finchtechsolutions.com](https://finchtechsolutions.com)
