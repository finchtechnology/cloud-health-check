# Watches one resource group through an Event Grid system topic and runs the remediation function
# on risky writes: storage accounts allowing anonymous access, SSH or RDP open to the internet, and
# untagged new resources. The function signs in as its own user-assigned identity; in notify mode
# it only reads, and enforce mode needs write access too (assign_roles).

data "azurerm_resource_group" "watched" {
  name = var.resource_group_name
}

locals {
  name     = var.name_prefix
  location = coalesce(var.location, data.azurerm_resource_group.watched.location)
  flex     = var.hosting_plan == "flex"

  tags = {
    environment = var.environment
    managed_by  = "Terraform"
    project     = "cloud-health-check"
  }

  # The writes the function handles; remediation/azure/function/remediate.py OPERATIONS must match
  # (a test checks).
  operations = [
    "Microsoft.Storage/storageAccounts/write",
    "Microsoft.Network/networkSecurityGroups/write",
    "Microsoft.Network/networkSecurityGroups/securityRules/write",
    "Microsoft.Compute/virtualMachines/write",
    "Microsoft.Compute/disks/write",
  ]

  read_actions = [
    "Microsoft.Storage/storageAccounts/read",
    "Microsoft.Network/networkSecurityGroups/read",
    "Microsoft.Resources/tags/read",
  ]
  fix_actions = [
    "Microsoft.Storage/storageAccounts/write",
    "Microsoft.Network/networkSecurityGroups/securityRules/delete",
    "Microsoft.Resources/tags/write",
  ]

  app_settings = {
    MODE              = var.mode
    AZURE_CLIENT_ID   = azurerm_user_assigned_identity.function.client_id
    EXEMPT_PRINCIPALS = jsonencode(concat([azurerm_user_assigned_identity.function.principal_id], var.exempt_principal_ids))
  }

  app_id   = local.flex ? azurerm_function_app_flex_consumption.remediate[0].id : azurerm_linux_function_app.remediate[0].id
  app_name = "${local.name}-remediate-${random_string.suffix.result}"
}

# Function app and storage account names are global: a random suffix keeps them unique (never an
# ID).
resource "random_string" "suffix" {
  length  = 6
  special = false
  upper   = false
}

resource "azurerm_user_assigned_identity" "function" {
  name                = "${local.name}-remediate"
  resource_group_name = data.azurerm_resource_group.watched.name
  location            = local.location
  tags                = local.tags
}

# --- Logs: Application Insights on a Log Analytics workspace ---

resource "azurerm_log_analytics_workspace" "logs" {
  name                = "${local.name}-logs"
  resource_group_name = data.azurerm_resource_group.watched.name
  location            = local.location
  sku                 = "PerGB2018"
  retention_in_days   = var.log_retention_days
  tags                = local.tags
}

resource "azurerm_application_insights" "function" {
  name                = "${local.name}-insights"
  resource_group_name = data.azurerm_resource_group.watched.name
  location            = local.location
  workspace_id        = azurerm_log_analytics_workspace.logs.id
  application_type    = "other"
  tags                = local.tags
}

# --- Function host storage ---

# tflint-ignore: azurerm_resources_missing_prevent_destroy # holds only the function package and host state, rebuilt on apply
resource "azurerm_storage_account" "function" {
  #checkov:skip=CKV2_AZURE_40:The function host signs in to its storage with the account key, since the identity can't be given data roles where role assignments are blocked
  #checkov:skip=CKV2_AZURE_33:Private endpoints are out of scope for a serverless demo stack
  #checkov:skip=CKV2_AZURE_1:Microsoft-managed keys; a customer-managed key is an option for real subscriptions
  #checkov:skip=CKV_AZURE_33:Queue logging is not used: the function host doesn't use queues here
  #checkov:skip=CKV_AZURE_59:The function host reaches its storage over the public endpoint (no VNet integration in the demo)
  #checkov:skip=CKV2_AZURE_41:No SAS tokens are issued for this account
  #checkov:skip=CKV_AZURE_206:LRS is enough for a function host's storage
  #checkov:skip=CKV2_AZURE_38:Soft delete adds no value for function host storage
  #checkov:skip=CKV_AZURE_244:Local users are off by default and not used
  name                              = "${local.name}fn${random_string.suffix.result}"
  resource_group_name               = data.azurerm_resource_group.watched.name
  location                          = local.location
  account_tier                      = "Standard"
  account_replication_type          = "LRS"
  min_tls_version                   = "TLS1_2"
  https_traffic_only_enabled        = true
  allow_nested_items_to_be_public   = false
  infrastructure_encryption_enabled = true
  shared_access_key_enabled         = true
  tags                              = local.tags
}

# Flex Consumption reads the deployed package from this container.
# tflint-ignore: azurerm_resources_missing_prevent_destroy # rebuilt on apply
resource "azurerm_storage_container" "package" {
  #checkov:skip=CKV2_AZURE_21:Blob read logging adds cost for a container that only holds the function package
  count                 = local.flex ? 1 : 0
  name                  = "function-package"
  storage_account_id    = azurerm_storage_account.function.id
  container_access_type = "private"
}

# --- Function app ---

resource "azurerm_service_plan" "function" {
  #checkov:skip=CKV_AZURE_225:Serverless plans (FC1, Y1) scale on demand; zone redundancy is out of scope for a demo stack
  #checkov:skip=CKV_AZURE_212:Serverless plans scale from zero; a minimum instance count would add a standing cost
  name                = "${local.name}-plan"
  resource_group_name = data.azurerm_resource_group.watched.name
  location            = local.location
  os_type             = "Linux"
  sku_name            = local.flex ? "FC1" : "Y1"
  tags                = local.tags
}

resource "azurerm_function_app_flex_consumption" "remediate" {
  #checkov:skip=CKV_AZURE_221:Event Grid delivers events over the public endpoint
  count               = local.flex ? 1 : 0
  name                = local.app_name
  resource_group_name = data.azurerm_resource_group.watched.name
  location            = local.location
  service_plan_id     = azurerm_service_plan.function.id

  storage_container_type      = "blobContainer"
  storage_container_endpoint  = "${azurerm_storage_account.function.primary_blob_endpoint}${azurerm_storage_container.package[0].name}"
  storage_authentication_type = "StorageAccountConnectionString"
  storage_access_key          = azurerm_storage_account.function.primary_access_key

  runtime_name           = "python"
  runtime_version        = var.python_version
  maximum_instance_count = 40
  instance_memory_in_mb  = 2048
  https_only             = true

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.function.id]
  }

  app_settings = local.app_settings

  site_config {
    application_insights_connection_string = azurerm_application_insights.function.connection_string
    minimum_tls_version                    = "1.2"
    scm_minimum_tls_version                = "1.2"
  }

  tags = local.tags
}

resource "azurerm_linux_function_app" "remediate" {
  #checkov:skip=CKV_AZURE_221:Event Grid delivers events over the public endpoint
  #checkov:skip=CKV_AZURE_56:No HTTP endpoints, so no App Service authentication
  count                      = local.flex ? 0 : 1
  name                       = local.app_name
  resource_group_name        = data.azurerm_resource_group.watched.name
  location                   = local.location
  service_plan_id            = azurerm_service_plan.function.id
  storage_account_name       = azurerm_storage_account.function.name
  storage_account_access_key = azurerm_storage_account.function.primary_access_key
  https_only                 = true

  identity {
    type         = "UserAssigned"
    identity_ids = [azurerm_user_assigned_identity.function.id]
  }

  app_settings = local.app_settings

  site_config {
    application_insights_connection_string = azurerm_application_insights.function.connection_string
    minimum_tls_version                    = "1.2"
    scm_minimum_tls_version                = "1.2"
    ftps_state                             = "Disabled"
    http2_enabled                          = true

    application_stack {
      python_version = var.python_version
    }
  }

  tags = local.tags
}

# The function package: remediate.py, function_app.py, host.json and requirements.txt. The remote
# build installs requirements.txt on Linux, whatever machine runs the apply.
data "archive_file" "function" {
  type        = "zip"
  source_dir  = "${path.module}/../../azure/function"
  output_path = "${path.module}/.build/function.zip"
  excludes    = ["tests", "tests/test_remediate.py", "pyproject.toml", "__pycache__", "remediate.egg-info", ".pytest_cache", ".ruff_cache"]
}

resource "terraform_data" "deploy" {
  count            = var.deploy_code ? 1 : 0
  triggers_replace = [data.archive_file.function.output_base64sha256, local.app_id]

  provisioner "local-exec" {
    interpreter = ["bash", "-c"]
    command     = "az functionapp deployment source config-zip --resource-group \"$RG\" --name \"$APP\" --src \"$SRC\" --build-remote true $${SUB:+--subscription \"$SUB\"} --output none"
    environment = {
      RG  = data.azurerm_resource_group.watched.name
      APP = local.app_name
      SRC = data.archive_file.function.output_path
      SUB = var.subscription_id == null ? "" : var.subscription_id
    }
  }
}

# --- Optional access for the function's identity ---

resource "azurerm_role_definition" "function" {
  count       = var.assign_roles ? 1 : 0
  name        = "${local.name}-remediate-${random_string.suffix.result}"
  scope       = data.azurerm_resource_group.watched.id
  description = "cloud-health-check remediation (${var.mode} mode)"

  permissions {
    actions = var.mode == "enforce" ? concat(local.read_actions, local.fix_actions) : local.read_actions
  }

  assignable_scopes = [data.azurerm_resource_group.watched.id]
}

resource "azurerm_role_assignment" "function" {
  count              = var.assign_roles ? 1 : 0
  scope              = data.azurerm_resource_group.watched.id
  role_definition_id = azurerm_role_definition.function[0].role_definition_resource_id
  principal_id       = azurerm_user_assigned_identity.function.principal_id
  principal_type     = "ServicePrincipal"
}

# --- Event Grid: resource group writes to the function ---

resource "azurerm_eventgrid_system_topic" "watched" {
  name                = "${local.name}-changes"
  resource_group_name = data.azurerm_resource_group.watched.name
  location            = "global"
  source_resource_id  = data.azurerm_resource_group.watched.id
  topic_type          = "Microsoft.Resources.ResourceGroups"
  tags                = local.tags
}

resource "azurerm_eventgrid_system_topic_event_subscription" "function" {
  name                 = "${local.name}-remediate"
  system_topic         = azurerm_eventgrid_system_topic.watched.name
  resource_group_name  = data.azurerm_resource_group.watched.name
  included_event_types = ["Microsoft.Resources.ResourceWriteSuccess"]

  azure_function_endpoint {
    function_id          = "${local.app_id}/functions/remediate"
    max_events_per_batch = 1
  }

  advanced_filter {
    string_in {
      key    = "data.operationName"
      values = local.operations
    }
  }

  retry_policy {
    max_delivery_attempts = 3
    event_time_to_live    = 60
  }

  # Event Grid checks that the function exists when the subscription is created.
  depends_on = [terraform_data.deploy]
}
