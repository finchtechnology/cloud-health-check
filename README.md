# cloud-health-check

A read-only scanner that reports how much of an AWS account or Azure subscription is managed by Terraform, and what is risky, plus event-driven functions that catch risky changes in seconds and, once approved, fix them. Built and run in a sandbox on both clouds; the real reports are in [sample-report](sample-report), and the write-up is on our site: [Cloud Health Check](https://finchtechsolutions.com/cloud-health-check).

## Problem

> "We don't know what we have, what's in code, or what's exposed. We need a starting point before we change anything."

Before an environment can be brought under code, someone has to say what's in it: which resources Terraform manages, which were built by hand, and which settings are a risk today. After it's in code, the console still works, so the same risky change can come back the next afternoon. A one-off audit answers the first question and does nothing about the second.

## Architecture

```mermaid
flowchart LR
    subgraph scan[Scanner: read-only]
        creds[Read-only role<br/>or Reader] --> cli[healthcheck scan<br/>aws or azure]
        state[(Terraform state<br/>optional)] --> cli
        cli --> report[report.md + report.html<br/>coverage first, IDs redacted]
    end
    subgraph remediate[Remediation: event-driven]
        change[Change in the<br/>console or portal] --> events[CloudTrail + EventBridge<br/>or Event Grid]
        events --> fn[Lambda or<br/>Azure Function]
        fn -->|notify| alert[SNS alert or<br/>App Insights trace]
        fn -->|enforce, approved| fix[Rule revoked, public<br/>access off, owner tag]
    end
```

## What it does

### Scanner

`healthcheck scan aws` and `healthcheck scan azure` write a Markdown and an HTML report. The summary page leads with code coverage, then findings by severity. `--format json` also writes `report.json` (coverage, counts and findings, IDs redacted the same way) for other tools to read.

| Check | AWS | Azure |
| --- | --- | --- |
| COV-01 Code coverage (the lead finding) | `managed_by = Terraform` tag, or exact from Terraform state (local or S3) | Same, with state from a file or Azure Blob |
| HYG-01 Untagged resources | Yes | Yes |
| IAM-01 Access keys older than 90 days | Yes | Not in a Reader's reach (Entra ID); the report says so |
| IAM-02 Root user without MFA or with keys | Yes | Not in a Reader's reach (Entra ID); the report says so |
| EXP-01 Public storage | S3 Block Public Access | Storage accounts allowing anonymous blob access |
| EXP-02 SSH or RDP open to the internet | Security groups | NSG rules |
| HYG-02 Unattached disks | EBS volumes | Managed disks |
| HYG-03 Unused public IPs | Elastic IPs | Public IP addresses |

- Coverage by state matches resource IDs, so a tag alone doesn't count. The report says which method it used.
- Account, subscription and tenant IDs are redacted unless you pass `--show-ids`. `--ignore` leaves out resources by glob (a platform team's own roles, for example). Resources whose tags a policy hides are listed, not failed.
- `--fail-on high` exits with status 2 on a high or critical finding, for CI.
- Azure uses Resource Manager and the per-service SDKs, not Resource Graph, so it needs no Resource Graph access.

### Remediation

The same three fixes on both clouds:

- **public-access:** a bucket without all four Block Public Access settings gets them back (AWS); a storage account allowing anonymous blob access has it turned off (Azure).
- **open-admin:** a security group or NSG rule opening SSH or RDP to the internet is revoked or deleted.
- **needs-owner:** a new bucket, instance or volume (AWS), or storage account, virtual machine or managed disk (Azure), with no tags is tagged `needs-owner=true`.

| | AWS | Azure |
| --- | --- | --- |
| Events | CloudTrail trail to EventBridge rules | Event Grid system topic on the resource group, filtered to the handled operations |
| Function | Lambda, Python 3.14 ([remediation/aws/lambda](remediation/aws/lambda/remediate.py)) | Azure Functions, Python 3.12, Flex Consumption or Linux Consumption ([remediation/azure/function](remediation/azure/function/remediate.py)) |
| Alerts | SNS topic, optional email | Application Insights traces |
| Deploy | [remediation/terraform/aws](remediation/terraform/aws), through the pipeline behind an approval | [remediation/terraform/azure](remediation/terraform/azure), applied locally |

Both start in `notify` mode: they log each finding as JSON with the resource and who made the change, and only read. `enforce` mode fixes too, and only then gets write access. Resources tagged `managed_by = Terraform` and changes made by the deploy pipeline are left alone, so the functions never fight Terraform.

### Layout

| Folder | What's in it |
| --- | --- |
| `scanner/` | The `healthcheck` CLI, tests with moto and stubbed Azure clients, and a Terraform module for the read-only AWS role |
| `remediation/` | The Lambda and Azure Function, and the Terraform stack for each, with mocked tests |
| `sample-report/` | Real reports and function logs from the sandbox runs, IDs redacted |
| `docs/` | [`permissions.md`](docs/permissions.md): every action each check and fix needs, and the [policies](docs/policies) built from it |
| `scripts/` | `redact.sh` and `check-ids.sh` keep account, subscription and tenant IDs out of the repo |

## Key decisions

1. **Code coverage is the lead finding.** The first question in any engagement is how much is in code. Tags are a quick estimate; Terraform state is exact, so the scanner reads it when given and says which method it used. In the sandbox runs the same environments went from 9% to 86% on AWS and 0% to 100% on Azure after import ([sample-report](sample-report)).
2. **Read-only, with the policy written down.** Every check lists the actions it needs in [docs/permissions.md](docs/permissions.md), and tests fail if the AWS policy or the Azure custom role drifts from what the code calls. The AWS sample reports were made under that policy alone.
3. **Notify first, enforce on approval.** Automatic fixes change other people's resources, so the functions ship in notify mode with read-only access. Enforce is one variable, and it is the only thing that adds write permissions.
4. **Never fight Terraform.** The functions skip anything tagged `managed_by = Terraform` and the pipeline's own changes. Code stays the way to change managed resources; remediation covers what is still built by hand.
5. **No identifiers in output.** Reports redact account, subscription and tenant IDs by default, and a CI check fails any pull request that commits one, so reports can be shared and committed safely.

## How to run it

### Scanner

Python 3.12 or later.

```bash
cd scanner
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
pytest

healthcheck checks aws           # list the checks
```

**AWS.** Uses the standard credential chain. For a scan under only the documented policy, apply [scanner/terraform/aws-scanner-role](scanner/terraform/aws-scanner-role) and use a profile that assumes its role.

```bash
healthcheck scan aws --profile healthcheck --region us-east-1 --output-dir report/aws
# exact coverage from Terraform state instead of tags
healthcheck scan aws --profile healthcheck --state s3://my-state-bucket/live/terraform.tfstate --output-dir report/aws
```

**Azure.** Signs in with `DefaultAzureCredential` (for example after `az login`). Reader on the subscription or resource group works, or the custom role in [docs/policies/azure-scanner-role.json](docs/policies/azure-scanner-role.json).

```bash
healthcheck scan azure --subscription-id "$AZURE_SUBSCRIPTION_ID" --resource-group my-rg --output-dir report/azure
# exact coverage from Terraform state instead of tags
healthcheck scan azure --subscription-id "$AZURE_SUBSCRIPTION_ID" --resource-group my-rg \
  --state https://mystateaccount.blob.core.windows.net/tfstate/terraform.tfstate --output-dir report/azure
```

### Remediation

**AWS.** The `plan-aws` and `apply-aws` workflows plan on pull requests and apply on merge behind the `sandbox` environment's approval, through the shared workflows in [infra-pipelines](https://github.com/finchtechnology/infra-pipelines). They need a GitHub OIDC plan role and apply role, an S3 state bucket, and the repo variables `AWS_PLAN_ROLE_ARN`, `AWS_ROLE_ARN`, `TF_STATE_BUCKET` and `SANDBOX_EXPIRES`; see [infra-pipelines/docs/oidc-setup.md](https://github.com/finchtechnology/infra-pipelines/blob/main/docs/oidc-setup.md). Set `alert_email` to get alerts by email. Wait a few minutes after the first deploy before testing: changes in the first minute or two after the trail is created don't reach EventBridge.

**Azure.** Applied locally, signed in with `az login`:

```bash
cd remediation/terraform/azure
terraform init
terraform apply -var resource_group_name="$AZURE_RESOURCE_GROUP" -var assign_roles=true
```

`assign_roles = true` gives the function's identity a custom role with only the actions its mode needs. Where you can't create roles, leave it off and have an administrator assign one to the `identity_principal_id` output; until then the function logs each change as "could not check". Where Flex Consumption isn't allowed, add `-var hosting_plan=consumption`. The function's log lines are in the Application Insights traces.

The mocked tests run without an account: `terraform init -backend=false && terraform test` in either stack, and `pytest` in either function folder.

## Cost and teardown

The scanner only reads, and costs nothing beyond API calls. On AWS the remediation stack is one CloudTrail trail (the first copy of management events is free), its S3 bucket, two EventBridge rules, a Lambda function and an SNS topic: cents a month at sandbox volumes. On Azure it is a Consumption function app, a storage account, an Event Grid system topic and Application Insights, also cents a month. To remove either, run `terraform destroy` in its stack folder (on AWS, through the pipeline's state).

## Status

Reference implementation, built in a sandbox. Both clouds were run end to end on 2026-12-18 against the [ClickOps to code](https://github.com/finchtechnology/clickops-to-terraform) environments: before and after reports for each, the AWS function in notify and enforce mode, and the Azure function in notify mode. The sandbox doesn't allow role assignments, so the Azure function caught each change but couldn't read or fix it there ([sample-report/azure/remediation.md](sample-report/azure/remediation.md)).

---

Built in a sandbox. Want this in your environment? Finch delivers it as a fixed-scope project. [finchtechsolutions.com](https://finchtechsolutions.com)
