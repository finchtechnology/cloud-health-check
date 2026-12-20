variable "name" {
  description = "Name of the scanner role."
  type        = string
  default     = "healthcheck-scanner"
}

variable "trusted_principal_arns" {
  description = "IAM users or roles allowed to assume the role: the identity that runs the scan, such as an SSO role. Required, and the account root isn't accepted, because the role can read Lambda environment variables and the credential report."
  type        = list(string)

  validation {
    condition     = length(var.trusted_principal_arns) > 0
    error_message = "Give at least one IAM user or role ARN that runs the scan."
  }

  validation {
    condition     = alltrue([for arn in var.trusted_principal_arns : can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(user|role)/", arn))])
    error_message = "Each trusted principal must be an IAM user or role ARN, not an account root or account ID."
  }
}

variable "state_bucket" {
  description = "S3 bucket holding Terraform state to read with --state. Null grants no state access."
  type        = string
  default     = null
}

variable "max_session_hours" {
  description = "Longest session the role allows, in hours (1 to 12)."
  type        = number
  default     = 1

  validation {
    condition     = var.max_session_hours >= 1 && var.max_session_hours <= 12
    error_message = "max_session_hours must be between 1 and 12."
  }
}

variable "tags" {
  description = "Tags for the role."
  type        = map(string)
  default     = {}
}
