# Azure remediation stack

Deploys the [remediation function](../../azure/function/remediate.py) and what feeds it, into one existing resource group:

- an Event Grid system topic on the resource group, with a subscription that forwards successful writes (`ResourceWriteSuccess`) to storage accounts, network security groups and their rules, virtual machines and managed disks
- the function app (`healthcheck-remediate-<random>`, Python 3.12) on the Flex Consumption plan, or on Linux Consumption with `hosting_plan = "consumption"` where Flex isn't available
- a user-assigned identity the function signs in as, its host storage account, and Application Insights on a Log Analytics workspace for its logs

`mode = "notify"` (the default) only logs. `mode = "enforce"` also fixes: anonymous blob access turned off, open SSH or RDP rules deleted, `needs-owner = true` added to untagged resources. Resources tagged `managed_by = Terraform` are never touched, and neither are changes made by the function's own identity or by `exempt_principal_ids`.

The function reads each resource before acting, so its identity needs access to the resource group: `assign_roles = true` creates a custom role with only the actions the mode needs (read in notify mode; read plus the three fix actions in enforce mode) and assigns it. Where role assignments aren't allowed, leave it off: the function still logs every change it sees, with the resource and who made it, as "could not check".

Apply it locally, signed in with the Azure CLI (`az login`): the apply also deploys the function package with `az functionapp deployment source config-zip --build-remote true`, because the Event Grid subscription can only be created once the function exists.

```sh
terraform init
terraform apply -var resource_group_name=<resource group>
```

The function's log lines are in Application Insights, under traces:

```kusto
traces
| where message has "cloud-health-check" or message startswith "{"
| order by timestamp desc
```

<!-- BEGIN_TF_DOCS -->
## Requirements

| Name | Version |
| ---- | ------- |
| <a name="requirement_terraform"></a> [terraform](#requirement\_terraform) | >= 1.17 |
| <a name="requirement_archive"></a> [archive](#requirement\_archive) | ~> 2.7 |
| <a name="requirement_azurerm"></a> [azurerm](#requirement\_azurerm) | ~> 5.0 |
| <a name="requirement_random"></a> [random](#requirement\_random) | ~> 3.7 |

## Providers

| Name | Version |
| ---- | ------- |
| <a name="provider_archive"></a> [archive](#provider\_archive) | 2.8.1 |
| <a name="provider_azurerm"></a> [azurerm](#provider\_azurerm) | 5.16.0 |
| <a name="provider_random"></a> [random](#provider\_random) | 3.9.1 |
| <a name="provider_terraform"></a> [terraform](#provider\_terraform) | n/a |

## Modules

No modules.

## Resources

| Name | Type |
| ---- | ---- |
| [azurerm_application_insights.function](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/application_insights) | resource |
| [azurerm_eventgrid_system_topic.watched](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/eventgrid_system_topic) | resource |
| [azurerm_eventgrid_system_topic_event_subscription.function](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/eventgrid_system_topic_event_subscription) | resource |
| [azurerm_function_app_flex_consumption.remediate](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/function_app_flex_consumption) | resource |
| [azurerm_linux_function_app.remediate](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/linux_function_app) | resource |
| [azurerm_log_analytics_workspace.logs](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/log_analytics_workspace) | resource |
| [azurerm_role_assignment.function](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_assignment) | resource |
| [azurerm_role_definition.function](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/role_definition) | resource |
| [azurerm_service_plan.function](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/service_plan) | resource |
| [azurerm_storage_account.function](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/storage_account) | resource |
| [azurerm_storage_container.package](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/storage_container) | resource |
| [azurerm_user_assigned_identity.function](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/resources/user_assigned_identity) | resource |
| [random_string.suffix](https://registry.terraform.io/providers/hashicorp/random/latest/docs/resources/string) | resource |
| [terraform_data.deploy](https://registry.terraform.io/providers/hashicorp/terraform/latest/docs/resources/data) | resource |
| [archive_file.function](https://registry.terraform.io/providers/hashicorp/archive/latest/docs/data-sources/file) | data source |
| [azurerm_resource_group.watched](https://registry.terraform.io/providers/hashicorp/azurerm/latest/docs/data-sources/resource_group) | data source |

## Inputs

| Name | Description | Type | Default | Required |
| ---- | ----------- | ---- | ------- | :------: |
| <a name="input_assign_roles"></a> [assign\_roles](#input\_assign\_roles) | Give the function's identity a custom role on the resource group: read in notify mode, read and fix in enforce mode. Needs permission to create role definitions and assignments. Without it the function still logs every change it sees, as "could not check". | `bool` | `false` | no |
| <a name="input_deploy_code"></a> [deploy\_code](#input\_deploy\_code) | Deploy the function package with the Azure CLI (az functionapp deployment source config-zip, remote build) during apply. The Event Grid subscription needs the function to exist, so turn this off only if you deploy the code another way first. | `bool` | `true` | no |
| <a name="input_environment"></a> [environment](#input\_environment) | Value of the environment tag. | `string` | `"sandbox"` | no |
| <a name="input_exempt_principal_ids"></a> [exempt\_principal\_ids](#input\_exempt\_principal\_ids) | Object IDs of principals whose changes are never remediated, such as a deploy pipeline's identity. The function's own identity is always exempt. Pass at run time; never commit them. | `list(string)` | `[]` | no |
| <a name="input_hosting_plan"></a> [hosting\_plan](#input\_hosting\_plan) | flex (Flex Consumption, the recommended serverless plan) or consumption (Linux Consumption, for subscriptions where Flex Consumption isn't available; Microsoft retires it in September 2028). | `string` | `"flex"` | no |
| <a name="input_location"></a> [location](#input\_location) | Region for the function and its storage. Null uses the resource group's region. | `string` | `null` | no |
| <a name="input_log_retention_days"></a> [log\_retention\_days](#input\_log\_retention\_days) | Days to keep the function's logs in the Log Analytics workspace. | `number` | `30` | no |
| <a name="input_mode"></a> [mode](#input\_mode) | notify logs only; enforce also fixes. Start with notify, and switch only with the subscription owner's written approval. | `string` | `"notify"` | no |
| <a name="input_name_prefix"></a> [name\_prefix](#input\_name\_prefix) | Prefix for every resource name: lowercase letters and digits, up to 12 characters. | `string` | `"healthcheck"` | no |
| <a name="input_python_version"></a> [python\_version](#input\_python\_version) | Python version of the function. 3.12 runs on both plans. | `string` | `"3.12"` | no |
| <a name="input_resource_group_name"></a> [resource\_group\_name](#input\_resource\_group\_name) | Existing resource group to watch and deploy into. The stack never creates a resource group. | `string` | n/a | yes |
| <a name="input_subscription_id"></a> [subscription\_id](#input\_subscription\_id) | Subscription to deploy to. Null uses ARM\_SUBSCRIPTION\_ID. Pass it at run time; never commit it. | `string` | `null` | no |

## Outputs

| Name | Description |
| ---- | ----------- |
| <a name="output_application_insights_name"></a> [application\_insights\_name](#output\_application\_insights\_name) | Application Insights resource holding the function's logs. |
| <a name="output_function_app_name"></a> [function\_app\_name](#output\_function\_app\_name) | The remediation function app; its log lines are in the Application Insights traces. |
| <a name="output_hosting_plan"></a> [hosting\_plan](#output\_hosting\_plan) | flex or consumption. |
| <a name="output_identity_principal_id"></a> [identity\_principal\_id](#output\_identity\_principal\_id) | Object ID of the function's identity, for granting access where assign\_roles can't be used. |
| <a name="output_mode"></a> [mode](#output\_mode) | notify or enforce. |
<!-- END_TF_DOCS -->
