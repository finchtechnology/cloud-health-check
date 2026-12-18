variable "subscription_id" {
  description = "Subscription to deploy to. Null uses ARM_SUBSCRIPTION_ID. Pass it at run time; never commit it."
  type        = string
  default     = null
}

variable "resource_group_name" {
  description = "Existing resource group to watch and deploy into. The stack never creates a resource group."
  type        = string
}

variable "location" {
  description = "Region for the function and its storage. Null uses the resource group's region."
  type        = string
  default     = null
}

variable "mode" {
  description = "notify logs only; enforce also fixes. Start with notify, and switch only with the subscription owner's written approval."
  type        = string
  default     = "notify"

  validation {
    condition     = contains(["notify", "enforce"], var.mode)
    error_message = "mode must be notify or enforce."
  }
}

variable "name_prefix" {
  description = "Prefix for every resource name: lowercase letters and digits, up to 12 characters."
  type        = string
  default     = "healthcheck"

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{1,11}$", var.name_prefix))
    error_message = "name_prefix must be 2 to 12 lowercase letters and digits, starting with a letter (it is part of the storage account name)."
  }
}

variable "hosting_plan" {
  description = "flex (Flex Consumption, the recommended serverless plan) or consumption (Linux Consumption, for subscriptions where Flex Consumption isn't available; Microsoft retires it in September 2028)."
  type        = string
  default     = "flex"

  validation {
    condition     = contains(["flex", "consumption"], var.hosting_plan)
    error_message = "hosting_plan must be flex or consumption."
  }
}

variable "python_version" {
  description = "Python version of the function. 3.12 runs on both plans."
  type        = string
  default     = "3.12"
}

variable "assign_roles" {
  description = "Give the function's identity a custom role on the resource group: read in notify mode, read and fix in enforce mode. Needs permission to create role definitions and assignments. Without it the function still logs every change it sees, as \"could not check\"."
  type        = bool
  default     = false
}

variable "exempt_principal_ids" {
  description = "Object IDs of principals whose changes are never remediated, such as a deploy pipeline's identity. The function's own identity is always exempt. Pass at run time; never commit them."
  type        = list(string)
  default     = []
}

variable "deploy_code" {
  description = "Deploy the function package with the Azure CLI (az functionapp deployment source config-zip, remote build) during apply. The Event Grid subscription needs the function to exist, so turn this off only if you deploy the code another way first."
  type        = bool
  default     = true
}

variable "log_retention_days" {
  description = "Days to keep the function's logs in the Log Analytics workspace."
  type        = number
  default     = 30
}

variable "environment" {
  description = "Value of the environment tag."
  type        = string
  default     = "sandbox"
}
