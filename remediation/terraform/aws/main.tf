# Watches API calls through CloudTrail and EventBridge and runs the remediation Lambda on risky
# ones: public buckets, SSH or RDP open to the internet, and untagged new resources. In notify mode
# the function only reads; enforce mode adds the write permissions it needs to fix.

data "aws_caller_identity" "current" {}

data "aws_partition" "current" {}

locals {
  name      = var.name_prefix
  account   = data.aws_caller_identity.current.account_id
  partition = data.aws_partition.current.partition

  tags = {
    environment = var.environment
    managed_by  = "Terraform"
    project     = "cloud-health-check"
  }

  # The events the function handles; it ignores anything else.
  s3_events  = ["CreateBucket", "PutBucketPolicy", "PutBucketAcl", "PutBucketPublicAccessBlock", "DeleteBucketPublicAccessBlock"]
  ec2_events = ["AuthorizeSecurityGroupIngress", "RunInstances", "CreateVolume"]
}

resource "random_id" "suffix" {
  byte_length = 4
}

# --- CloudTrail: EventBridge only sees "AWS API Call via CloudTrail" events while a trail logs ---

# Not the aws/secure-bucket module: it owns the bucket policy (TLS only), and CloudTrail needs its
# own statements in it. The settings match the module's.
resource "aws_s3_bucket" "trail" {
  #checkov:skip=CKV_AWS_144:Cross-region replication is out of scope for a trail bucket in a demo stack
  #checkov:skip=CKV_AWS_145:SSE-S3 (AES-256) is used; a customer managed KMS key is an option for real accounts
  #checkov:skip=CKV2_AWS_62:No event notifications needed on CloudTrail log files
  #checkov:skip=CKV_AWS_18:Access logging for the trail bucket would need a second bucket; left out of the demo
  bucket        = "finch-${local.name}-trail-${random_id.suffix.hex}"
  force_destroy = var.force_destroy
}

resource "aws_s3_bucket_public_access_block" "trail" {
  bucket                  = aws_s3_bucket.trail.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "trail" {
  bucket = aws_s3_bucket.trail.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "trail" {
  bucket = aws_s3_bucket.trail.id

  rule {
    id     = "expire-trail-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = var.trail_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 7
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 1
    }
  }
}

resource "aws_s3_bucket_policy" "trail" {
  bucket = aws_s3_bucket.trail.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.trail.arn, "${aws_s3_bucket.trail.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "CloudTrailAclCheck"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.trail.arn
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
      {
        Sid       = "CloudTrailWrite"
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.trail.arn}/AWSLogs/${local.account}/*"
        Condition = { StringEquals = { "aws:SourceArn" = local.trail_arn } }
      },
    ]
  })

  depends_on = [aws_s3_bucket_public_access_block.trail]
}

locals {
  trail_name = "${local.name}-trail"
  trail_arn  = "arn:${local.partition}:cloudtrail:${var.region}:${local.account}:trail/${local.trail_name}"
}

resource "aws_cloudtrail" "this" {
  #checkov:skip=CKV_AWS_35:Log files use the bucket's SSE-S3 encryption; SSE-KMS is an option for real accounts
  #checkov:skip=CKV_AWS_252:No SNS notification per log file; alerts come from the remediation function
  #checkov:skip=CKV2_AWS_10:Events reach EventBridge directly; CloudWatch Logs delivery isn't needed
  #checkov:skip=CKV_AWS_67:Single region on purpose: EventBridge rules here only see this region's events
  name                          = local.trail_name
  s3_bucket_name                = aws_s3_bucket.trail.id
  is_multi_region_trail         = false
  include_global_service_events = true
  enable_log_file_validation    = true

  depends_on = [aws_s3_bucket_policy.trail]
}

# --- Alerts -------------------------------------------------------------------------------------

resource "aws_sns_topic" "alerts" {
  name              = "${local.name}-alerts"
  kms_master_key_id = "alias/aws/sns"
}

resource "aws_sns_topic_subscription" "email" {
  count = var.alert_email == null ? 0 : 1

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# --- The function -------------------------------------------------------------------------------

data "archive_file" "function" {
  type        = "zip"
  source_file = "${path.module}/../../aws/lambda/remediate.py"
  output_path = "${path.module}/.build/remediate.zip"
}

resource "aws_iam_role" "function" {
  name = "${local.name}-remediate"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

locals {
  read_statements = [
    {
      Sid      = "ReadWhatEventsPointAt"
      Effect   = "Allow"
      Action   = ["s3:GetBucketTagging", "s3:GetBucketPublicAccessBlock"]
      Resource = "arn:${local.partition}:s3:::*"
    },
    {
      Sid      = "DescribeEc2" # Describe calls don't take a resource.
      Effect   = "Allow"
      Action   = ["ec2:DescribeSecurityGroups", "ec2:DescribeSecurityGroupRules", "ec2:DescribeInstances", "ec2:DescribeVolumes"]
      Resource = "*"
    },
    {
      Sid      = "Alert"
      Effect   = "Allow"
      Action   = "sns:Publish"
      Resource = aws_sns_topic.alerts.arn
    },
    {
      Sid      = "Log"
      Effect   = "Allow"
      Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
      Resource = "${aws_cloudwatch_log_group.function.arn}:*"
    },
  ]

  enforce_statements = [
    {
      Sid      = "FixBuckets"
      Effect   = "Allow"
      Action   = ["s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging"]
      Resource = "arn:${local.partition}:s3:::*"
    },
    {
      Sid      = "RevokeOpenRules"
      Effect   = "Allow"
      Action   = "ec2:RevokeSecurityGroupIngress"
      Resource = "arn:${local.partition}:ec2:${var.region}:${local.account}:security-group/*"
    },
    {
      Sid      = "TagNeedsOwnerOnly"
      Effect   = "Allow"
      Action   = "ec2:CreateTags"
      Resource = ["arn:${local.partition}:ec2:${var.region}:${local.account}:instance/*", "arn:${local.partition}:ec2:${var.region}:${local.account}:volume/*"]
      Condition = {
        "ForAllValues:StringEquals" = { "aws:TagKeys" = ["needs-owner"] }
      }
    },
  ]
}

resource "aws_iam_role_policy" "function" {
  name = "remediate"
  role = aws_iam_role.function.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.read_statements, slice(local.enforce_statements, 0, var.mode == "enforce" ? length(local.enforce_statements) : 0))
  })
}

resource "aws_cloudwatch_log_group" "function" {
  #checkov:skip=CKV_AWS_158:Logs use CloudWatch's default encryption; a KMS key is an option for real accounts
  #checkov:skip=CKV_AWS_338:Short retention keeps a demo stack cheap; set log_retention_days for real accounts
  name              = "/aws/lambda/${local.name}-remediate"
  retention_in_days = var.log_retention_days
}

resource "aws_lambda_function" "remediate" {
  #checkov:skip=CKV_AWS_116:EventBridge retries async invocations; failures are logged, a DLQ isn't needed for the demo
  #checkov:skip=CKV_AWS_117:Only calls AWS APIs; no VPC resources to reach
  #checkov:skip=CKV_AWS_115:Reserved concurrency can fail in small accounts whose limit is 10
  #checkov:skip=CKV_AWS_272:Code signing is out of scope for one file deployed by the pipeline
  #checkov:skip=CKV_AWS_173:Environment holds no secrets (mode, topic ARN, exempt principals)
  #checkov:skip=CKV_AWS_50:X-Ray tracing adds cost and permissions without much value for one short call
  function_name    = "${local.name}-remediate"
  description      = "cloud-health-check remediation (${var.mode} mode)"
  role             = aws_iam_role.function.arn
  runtime          = "python3.14"
  handler          = "remediate.handler"
  filename         = data.archive_file.function.output_path
  source_code_hash = data.archive_file.function.output_base64sha256
  architectures    = ["arm64"]
  memory_size      = 128
  timeout          = 30

  environment {
    variables = {
      MODE              = var.mode
      TOPIC_ARN         = aws_sns_topic.alerts.arn
      EXEMPT_PRINCIPALS = jsonencode(var.exempt_principal_arns)
    }
  }

  depends_on = [aws_cloudwatch_log_group.function, aws_iam_role_policy.function]
}

# --- EventBridge rules ----------------------------------------------------------------------------

resource "aws_cloudwatch_event_rule" "s3" {
  name        = "${local.name}-s3-changes"
  description = "Bucket changes that can make a bucket public, and new buckets"
  event_pattern = jsonencode({
    source        = ["aws.s3"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail        = { eventSource = ["s3.amazonaws.com"], eventName = local.s3_events }
  })
}

resource "aws_cloudwatch_event_rule" "ec2" {
  name        = "${local.name}-ec2-changes"
  description = "Security group ingress changes, new instances and new volumes"
  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail        = { eventSource = ["ec2.amazonaws.com"], eventName = local.ec2_events }
  })
}

resource "aws_cloudwatch_event_target" "function" {
  for_each = {
    s3  = aws_cloudwatch_event_rule.s3.name
    ec2 = aws_cloudwatch_event_rule.ec2.name
  }

  rule      = each.value
  target_id = "remediate"
  arn       = aws_lambda_function.remediate.arn
}

resource "aws_lambda_permission" "events" {
  for_each = {
    s3  = aws_cloudwatch_event_rule.s3.arn
    ec2 = aws_cloudwatch_event_rule.ec2.arn
  }

  statement_id  = "AllowEventBridge-${each.key}"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediate.function_name
  principal     = "events.amazonaws.com"
  source_arn    = each.value
}
