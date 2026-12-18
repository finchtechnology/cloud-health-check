# Mocked tests: no Azure credentials needed, and apply runs only against the mock provider. The
# archive provider is real, so the package is built from remediation/azure/function. deploy_code is
# off, so no Azure CLI call is made.

mock_provider "azurerm" {
  mock_data "azurerm_resource_group" {
    defaults = {
      id       = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo"
      location = "eastus"
    }
  }

  # Real-looking IDs, since resources validate the IDs they're given.
  mock_resource "azurerm_user_assigned_identity" {
    defaults = {
      id           = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.ManagedIdentity/userAssignedIdentities/healthcheck-remediate"
      principal_id = "00000000-0000-0000-0000-000000000000"
      client_id    = "00000000-0000-0000-0000-000000000000"
    }
  }

  mock_resource "azurerm_log_analytics_workspace" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.OperationalInsights/workspaces/healthcheck-logs"
    }
  }

  mock_resource "azurerm_storage_account" {
    defaults = {
      id                    = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.Storage/storageAccounts/healthcheckfnabc123"
      primary_blob_endpoint = "https://healthcheckfnabc123.blob.core.windows.net/"
    }
  }

  mock_resource "azurerm_service_plan" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.Web/serverFarms/healthcheck-plan"
    }
  }

  mock_resource "azurerm_function_app_flex_consumption" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.Web/sites/healthcheck-remediate-abc123"
    }
  }

  mock_resource "azurerm_linux_function_app" {
    defaults = {
      id = "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.Web/sites/healthcheck-remediate-abc123"
    }
  }

  mock_resource "azurerm_role_definition" {
    defaults = {
      role_definition_resource_id = "/subscriptions/00000000-0000-0000-0000-000000000000/providers/Microsoft.Authorization/roleDefinitions/00000000-0000-0000-0000-000000000000"
    }
  }
}

variables {
  resource_group_name = "rg-demo"
  deploy_code         = false
}

run "notify_on_flex_by_default" {
  command = apply # mocked: the IDs the resources reference need a (fake) apply

  assert {
    condition     = length(azurerm_function_app_flex_consumption.remediate) == 1 && length(azurerm_linux_function_app.remediate) == 0
    error_message = "The function should run on Flex Consumption by default."
  }

  assert {
    condition     = azurerm_service_plan.function.sku_name == "FC1"
    error_message = "Flex Consumption uses the FC1 plan."
  }

  assert {
    condition     = azurerm_function_app_flex_consumption.remediate[0].app_settings.MODE == "notify"
    error_message = "The function should start in notify mode."
  }

  assert {
    condition     = jsondecode(azurerm_function_app_flex_consumption.remediate[0].app_settings.EXEMPT_PRINCIPALS) == ["00000000-0000-0000-0000-000000000000"]
    error_message = "The function's own identity should be exempt, so its fixes don't trigger it again."
  }

  assert {
    condition     = azurerm_function_app_flex_consumption.remediate[0].runtime_name == "python" && azurerm_function_app_flex_consumption.remediate[0].https_only
    error_message = "The function should run Python, HTTPS only."
  }

  assert {
    condition     = length(azurerm_role_definition.function) == 0 && length(azurerm_role_assignment.function) == 0
    error_message = "No role assignment by default: the sandbox can't make one."
  }

  assert {
    condition     = azurerm_eventgrid_system_topic.watched.topic_type == "Microsoft.Resources.ResourceGroups"
    error_message = "The system topic should watch the resource group."
  }

  assert {
    condition     = azurerm_eventgrid_system_topic_event_subscription.function.azure_function_endpoint[0].function_id == "/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg-demo/providers/Microsoft.Web/sites/healthcheck-remediate-abc123/functions/remediate"
    error_message = "Events should go to the remediate function."
  }

  assert {
    condition     = length(azurerm_eventgrid_system_topic_event_subscription.function.advanced_filter[0].string_in[0].values) == 5
    error_message = "Only the five handled write operations should be forwarded."
  }

  assert {
    condition     = azurerm_storage_account.function.allow_nested_items_to_be_public == false && azurerm_storage_account.function.min_tls_version == "TLS1_2"
    error_message = "The function's storage must not allow public containers and must require TLS 1.2."
  }

  assert {
    condition     = alltrue([for k in ["environment", "managed_by", "project"] : contains(keys(azurerm_service_plan.function.tags), k)])
    error_message = "Resources should carry the standard tags."
  }

  assert {
    condition     = length(terraform_data.deploy) == 0
    error_message = "deploy_code = false should skip the Azure CLI deploy."
  }
}

run "linux_consumption_fallback" {
  command = apply

  variables {
    hosting_plan = "consumption"
  }

  assert {
    condition     = length(azurerm_function_app_flex_consumption.remediate) == 0 && length(azurerm_linux_function_app.remediate) == 1
    error_message = "hosting_plan = consumption should use the Linux function app."
  }

  assert {
    condition     = azurerm_service_plan.function.sku_name == "Y1" && azurerm_linux_function_app.remediate[0].site_config[0].application_stack[0].python_version == "3.12"
    error_message = "The Consumption plan is Y1, on Python 3.12."
  }

  assert {
    condition     = length(azurerm_storage_container.package) == 0
    error_message = "Only Flex Consumption needs the package container."
  }
}

run "notify_role_reads_only" {
  command = apply

  variables {
    assign_roles = true
  }

  assert {
    condition     = toset(azurerm_role_definition.function[0].permissions[0].actions) == toset(["Microsoft.Storage/storageAccounts/read", "Microsoft.Network/networkSecurityGroups/read", "Microsoft.Resources/tags/read"])
    error_message = "In notify mode the role should only read."
  }

  assert {
    condition     = azurerm_role_assignment.function[0].principal_id == "00000000-0000-0000-0000-000000000000"
    error_message = "The role should go to the function's identity."
  }
}

run "enforce_role_can_fix" {
  command = apply

  variables {
    mode         = "enforce"
    assign_roles = true
  }

  assert {
    condition     = alltrue([for a in ["Microsoft.Storage/storageAccounts/write", "Microsoft.Network/networkSecurityGroups/securityRules/delete", "Microsoft.Resources/tags/write"] : contains(azurerm_role_definition.function[0].permissions[0].actions, a)])
    error_message = "In enforce mode the role should include the three fix actions."
  }

  assert {
    condition     = azurerm_function_app_flex_consumption.remediate[0].app_settings.MODE == "enforce"
    error_message = "The function should get MODE = enforce."
  }
}

run "rejects_unknown_mode" {
  command = plan

  variables {
    mode = "fix-everything"
  }

  expect_failures = [var.mode]
}
