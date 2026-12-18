variable "region" {
  description = "Region to watch. EventBridge rules are regional: deploy the stack once per region."
  type        = string
  default     = "us-east-1"
}

variable "mode" {
  description = "notify logs and alerts only; enforce also fixes. Start with notify, and switch only with the account owner's written approval."
  type        = string
  default     = "notify"

  validation {
    condition     = contains(["notify", "enforce"], var.mode)
    error_message = "mode must be notify or enforce."
  }
}

variable "name_prefix" {
  description = "Prefix for every resource name."
  type        = string
  default     = "healthcheck"
}

variable "alert_email" {
  description = "Email address to subscribe to the alert topic (it must confirm the subscription). Null adds no subscription."
  type        = string
  default     = null
}

variable "exempt_principal_arns" {
  description = "ARN globs of principals whose changes are never remediated, such as the deploy pipeline. The default covers GitHub Actions sessions from aws-actions/configure-aws-credentials, whose resources Terraform tags after creating them."
  type        = list(string)
  default     = ["arn:aws:sts::*:assumed-role/*/GitHubActions"]
}

variable "log_retention_days" {
  description = "Days to keep the function's logs."
  type        = number
  default     = 30
}

variable "trail_retention_days" {
  description = "Days to keep CloudTrail log files in the trail bucket."
  type        = number
  default     = 30
}

variable "force_destroy" {
  description = "Let terraform destroy empty the trail bucket. Leave false outside short-lived sandboxes."
  type        = bool
  default     = false
}

variable "environment" {
  description = "Value of the environment tag."
  type        = string
  default     = "sandbox"
}
