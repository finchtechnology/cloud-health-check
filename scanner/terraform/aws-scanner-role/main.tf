# A read-only role for the scanner: exactly the actions in docs/policies/aws-scanner.json, plus read
# access to one Terraform state bucket when state_bucket is set. Assume it before running
# `healthcheck scan aws`, so the scan proves it needs nothing more.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  account_root = "arn:${data.aws_partition.current.partition}:iam::${data.aws_caller_identity.current.account_id}:root"
  principals   = length(var.trusted_principal_arns) > 0 ? var.trusted_principal_arns : [local.account_root]
}

resource "aws_iam_role" "scanner" {
  name        = var.name
  description = "Read-only role for cloud-health-check scans"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AssumeForScans"
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = local.principals }
    }]
  })
  max_session_duration = var.max_session_hours * 3600
  tags                 = var.tags
}

resource "aws_iam_role_policy" "read" {
  name   = "cloud-health-check-read"
  role   = aws_iam_role.scanner.id
  policy = file("${path.module}/../../../docs/policies/aws-scanner.json")
}

resource "aws_iam_role_policy" "state" {
  count = var.state_bucket == null ? 0 : 1

  name = "cloud-health-check-state"
  role = aws_iam_role.scanner.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "ReadTerraformStateObjects"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "arn:${data.aws_partition.current.partition}:s3:::${var.state_bucket}/*"
      },
      {
        Sid      = "ListTerraformStatePrefix"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = "arn:${data.aws_partition.current.partition}:s3:::${var.state_bucket}"
      },
    ]
  })
}
