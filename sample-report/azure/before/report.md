# Cloud health check: Azure

Scope: Azure subscription 00000000-0000-0000-0000-000000000000, resource group 1-f4b1730d-playground-sandbox

Generated 2026-12-18 21:51 UTC by cloud-health-check 0.1.0, read-only.

## Summary

**Code coverage: 0%** (0 of 3 resources managed by Terraform, measured by the managed_by = Terraform tag)

| Severity | Findings |
| --- | --- |
| Critical | 0 |
| High | 2 |
| Medium | 0 |
| Low | 3 |
| Info | 0 |

Checks run: COV-01, EXP-01, EXP-02, HYG-01, HYG-02, HYG-03

### Not covered by this scan

- Identity (IAM-01, IAM-02): credentials and MFA live in Entra ID, which Reader on a subscription or resource group can't read. Review them in Entra ID (MFA registration and app credentials).

## Not in code

Resources built outside Terraform:

- `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Network/networkSecurityGroups/clickops-app-nsg`
- `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Network/virtualNetworks/clickops-vnet`
- `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Storage/storageAccounts/clickopsa7ccc61a`

## Findings

### High (2)

| Check | Finding | Resource | Fix |
| --- | --- | --- | --- |
| EXP-01 | Storage account allows anonymous blob access: clickopsa7ccc61a lets containers be made public (anonymous read); public network access is enabled. | `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Storage/storageAccounts/clickopsa7ccc61a` (eastus) | Set allow_blob_public_access to false; share data with SAS tokens or Entra ID instead. |
| EXP-02 | SSH or RDP open to the internet: clickops-app-nsg rule SSH allows SSH (22) from Internet. | `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Network/networkSecurityGroups/clickops-app-nsg/securityRules/SSH` (eastus) | Deny the rule or limit it to known address ranges; reach VMs through Azure Bastion or just-in-time access. |

### Low (3)

| Check | Finding | Resource | Fix |
| --- | --- | --- | --- |
| HYG-01 | Untagged resource: Microsoft.Network/networkSecurityGroups clickops-app-nsg has no tags, so its owner, environment and cost are unknown. | `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Network/networkSecurityGroups/clickops-app-nsg` (eastus) | Tag it with at least owner, environment and managed_by (Azure Policy can require and inherit tags). |
| HYG-01 | Untagged resource: Microsoft.Network/virtualNetworks clickops-vnet has no tags, so its owner, environment and cost are unknown. | `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Network/virtualNetworks/clickops-vnet` (eastus) | Tag it with at least owner, environment and managed_by (Azure Policy can require and inherit tags). |
| HYG-01 | Untagged resource: Microsoft.Storage/storageAccounts clickopsa7ccc61a has no tags, so its owner, environment and cost are unknown. | `/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/1-f4b1730d-playground-sandbox/providers/Microsoft.Storage/storageAccounts/clickopsa7ccc61a` (eastus) | Tag it with at least owner, environment and managed_by (Azure Policy can require and inherit tags). |

