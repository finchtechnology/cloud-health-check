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

# Azure: signs in with DefaultAzureCredential (for example after `az login`)
healthcheck scan azure --subscription-id "$AZURE_SUBSCRIPTION_ID" --resource-group my-rg --output-dir ../report
```

Reports (`report.md`, `report.html`) open with a summary page: code coverage, then findings by severity. Account, subscription and tenant IDs are redacted unless you pass `--show-ids`. `--fail-on high` exits with status 2 when a finding is high or critical, for use in CI.

## Repo layout

```
scanner/        Python CLI (healthcheck), tests with moto and stubbed Azure clients
remediation/    event-driven fixes for AWS and Azure (coming)
sample-report/  sanitized reports (coming)
scripts/        redact.sh and check-ids.sh keep account, subscription and tenant IDs out of the repo
```

---

Built in a sandbox. Want this in your environment? Finch delivers it as a fixed-scope project: [finchtechsolutions.com](https://finchtechsolutions.com)
