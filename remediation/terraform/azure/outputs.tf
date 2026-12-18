output "function_app_name" {
  description = "The remediation function app; its log lines are in the Application Insights traces."
  value       = local.app_name
}

output "mode" {
  description = "notify or enforce."
  value       = var.mode
}

output "application_insights_name" {
  description = "Application Insights resource holding the function's logs."
  value       = azurerm_application_insights.function.name
}

output "identity_principal_id" {
  description = "Object ID of the function's identity, for granting access where assign_roles can't be used."
  value       = azurerm_user_assigned_identity.function.principal_id
}

output "hosting_plan" {
  description = "flex or consumption."
  value       = var.hosting_plan
}
