# Azure remediation: sample output

Log lines from the remediation function (Application Insights traces for `healthcheck-insights`) in the same sandbox session as the reports. The stack was applied locally with `hosting_plan = "consumption"` and `assign_roles = false`: the sandbox's policy refused the Flex Consumption plan, and the sandbox user can't create role definitions or role assignments. The subscription ID is redacted and the resource group name is replaced with `rg-demo`. Each change below was made with the Azure CLI by the sandbox user, like a change made by hand in the portal.

## Notify mode (the default)

A new storage account that allows anonymous blob access, and a new NSG with a rule allowing SSH from the internet. Each change reached the function within seconds through Event Grid, and the function chose the right fix for it. Because its identity has no role on the resource group, it couldn't read the resources, so it logged each one as "could not check" with the resource and who made the change:

```json
{"actor": "<sandbox user>", "detail": "Could not check or fix (403 Forbidden): the function's identity needs read access on the resource group, and write access in enforce mode.", "event": "microsoft.storage/storageaccounts/write", "fix": "public-access", "fixed": false, "mode": "notify", "resource": "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-demo/providers/Microsoft.Storage/storageAccounts/demopublic17779"}
{"actor": "<sandbox user>", "detail": "Could not check or fix (403 Forbidden): the function's identity needs read access on the resource group, and write access in enforce mode.", "event": "microsoft.storage/storageaccounts/write", "fix": "needs-owner", "fixed": false, "mode": "notify", "resource": "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-demo/providers/Microsoft.Storage/storageAccounts/demopublic17779"}
{"actor": "<sandbox user>", "detail": "Could not check or fix (403 Forbidden): the function's identity needs read access on the resource group, and write access in enforce mode.", "event": "microsoft.network/networksecuritygroups/write", "fix": "open-admin", "fixed": false, "mode": "notify", "resource": "/subscriptions/00000000-0000-0000-0000-000000000000/resourcegroups/rg-demo/providers/Microsoft.Network/networkSecurityGroups/demo-open-nsg"}
{"actor": "<sandbox user>", "detail": "Could not check or fix (403 Forbidden): the function's identity needs read access on the resource group, and write access in enforce mode.", "event": "microsoft.network/networksecuritygroups/securityrules/write", "fix": "open-admin", "fixed": false, "mode": "notify", "resource": "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.Network/networkSecurityGroups/demo-open-nsg"}
```

(`resource_uri` is left out of each line above; it repeats the resource.)

## What this shows, and what it doesn't

- Shown: the Event Grid subscription filters the resource group's write events down to the five operations the function handles, and the function maps each one to the right fix and logs it in seconds.
- Not shown here: the read and the fix themselves. They need the function's identity to hold a role on the resource group (`assign_roles = true`, or a role an administrator assigns to the `identity_principal_id` output). The same fixes are covered by the function's unit tests, and the AWS function ran both modes end to end in its own session ([aws/remediation.md](../aws/remediation.md)).
- Enforce mode wasn't run on Azure, because it needs the same role assignment.
