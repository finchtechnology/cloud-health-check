# Mocked tests: no AWS credentials needed, and apply runs only against the mock provider. The archive provider is real, so the function package
# is built from remediation/aws/lambda/remediate.py.

mock_provider "aws" {
  mock_data "aws_caller_identity" {
    defaults = {
      account_id = "000000000000"
    }
  }

  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }

  # Real-looking ARNs, since resources validate the ARNs they're given.
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::000000000000:role/healthcheck-remediate"
    }
  }

  mock_resource "aws_sns_topic" {
    defaults = {
      arn = "arn:aws:sns:us-east-1:000000000000:healthcheck-alerts"
    }
  }

  mock_resource "aws_cloudwatch_log_group" {
    defaults = {
      arn = "arn:aws:logs:us-east-1:000000000000:log-group:/aws/lambda/healthcheck-remediate"
    }
  }

  mock_resource "aws_lambda_function" {
    defaults = {
      arn = "arn:aws:lambda:us-east-1:000000000000:function:healthcheck-remediate"
    }
  }

  mock_resource "aws_cloudwatch_event_rule" {
    defaults = {
      arn = "arn:aws:events:us-east-1:000000000000:rule/healthcheck-changes"
    }
  }

  mock_resource "aws_s3_bucket" {
    defaults = {
      arn = "arn:aws:s3:::finch-healthcheck-trail-mock"
    }
  }
}

run "notify_by_default_reads_only" {
  command = apply # mocked: computed ARNs in the policy need a (fake) apply

  assert {
    condition     = aws_lambda_function.remediate.environment[0].variables.MODE == "notify"
    error_message = "The function should start in notify mode."
  }

  assert {
    condition     = length(jsondecode(aws_iam_role_policy.function.policy).Statement) == 4
    error_message = "Notify mode should grant only the four read, alert and log statements."
  }

  assert {
    condition     = alltrue([for a in ["s3:PutBucketPublicAccessBlock", "s3:PutBucketTagging", "ec2:RevokeSecurityGroupIngress", "ec2:CreateTags"] : !strcontains(aws_iam_role_policy.function.policy, a)])
    error_message = "Notify mode must not grant any write to buckets or security groups."
  }

  assert {
    condition     = aws_lambda_function.remediate.runtime == "python3.14" && aws_lambda_function.remediate.handler == "remediate.handler"
    error_message = "The function should run remediate.handler on Python 3.14."
  }

  assert {
    condition     = jsondecode(aws_lambda_function.remediate.environment[0].variables.EXEMPT_PRINCIPALS) == ["arn:aws:sts::*:assumed-role/*/GitHubActions"]
    error_message = "Pipeline sessions should be exempt by default."
  }

  assert {
    condition     = contains(jsondecode(aws_cloudwatch_event_rule.s3.event_pattern).detail.eventName, "PutBucketPolicy") && contains(jsondecode(aws_cloudwatch_event_rule.ec2.event_pattern).detail.eventName, "AuthorizeSecurityGroupIngress")
    error_message = "The rules should match the events the function handles."
  }

  assert {
    condition     = aws_cloudtrail.this.name == "healthcheck-trail" && startswith(aws_s3_bucket.trail.bucket, "finch-healthcheck-trail-")
    error_message = "Names should start with healthcheck- (the trail bucket with finch-healthcheck-)."
  }

  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "No email subscription unless alert_email is set."
  }
}

run "enforce_adds_scoped_writes" {
  command = apply

  variables {
    mode        = "enforce"
    alert_email = "alerts@example.com"
  }

  assert {
    condition     = length(jsondecode(aws_iam_role_policy.function.policy).Statement) == 7
    error_message = "Enforce mode should add the three fix statements."
  }

  assert {
    condition     = one([for s in jsondecode(aws_iam_role_policy.function.policy).Statement : s if s.Sid == "TagNeedsOwnerOnly"]).Condition["ForAllValues:StringEquals"]["aws:TagKeys"] == ["needs-owner"]
    error_message = "The function may only add the needs-owner tag."
  }

  assert {
    condition     = aws_sns_topic_subscription.email[0].endpoint == "alerts@example.com"
    error_message = "alert_email should subscribe to the topic."
  }
}

run "mode_is_validated" {
  command = plan

  variables {
    mode = "fix-everything"
  }

  expect_failures = [var.mode]
}
