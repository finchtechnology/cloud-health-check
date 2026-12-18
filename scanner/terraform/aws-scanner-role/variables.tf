variable "name" {
  description = "Name of the scanner role."
  type        = string
  default     = "healthcheck-scanner"
}

variable "trusted_principal_arns" {
  description = "IAM principals allowed to assume the role, such as the user or SSO role that runs the scan. Empty means any principal in this account that is itself allowed sts:AssumeRole on it."
  type        = list(string)
  default     = []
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
