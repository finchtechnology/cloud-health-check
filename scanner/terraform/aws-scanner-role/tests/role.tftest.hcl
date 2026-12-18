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
}

run "defaults_read_only_no_state" {
  command = plan

  assert {
    condition     = aws_iam_role.scanner.name == "healthcheck-scanner"
    error_message = "Default role name should be healthcheck-scanner."
  }

  assert {
    condition     = jsondecode(aws_iam_role_policy.read.policy).Statement[0].Resource == "*"
    error_message = "The read policy should come from docs/policies/aws-scanner.json."
  }

  assert {
    condition     = alltrue([for a in jsondecode(aws_iam_role_policy.read.policy).Statement[0].Action : can(regex(":(Describe|List|Get|GenerateCredentialReport)", a))])
    error_message = "The read policy must only read."
  }

  assert {
    condition     = length(aws_iam_role_policy.state) == 0
    error_message = "No state access unless state_bucket is set."
  }

  assert {
    condition     = jsondecode(aws_iam_role.scanner.assume_role_policy).Statement[0].Principal.AWS == ["arn:aws:iam::000000000000:root"]
    error_message = "With no principals given, the role should trust the account."
  }

  assert {
    condition     = aws_iam_role.scanner.max_session_duration == 3600
    error_message = "Sessions should default to one hour."
  }
}

run "state_bucket_adds_read_access" {
  command = plan

  variables {
    state_bucket           = "finch-tfstate-example"
    trusted_principal_arns = ["arn:aws:iam::000000000000:role/scan-runner"]
  }

  assert {
    condition     = jsondecode(aws_iam_role_policy.state[0].policy).Statement[0].Resource == "arn:aws:s3:::finch-tfstate-example/*"
    error_message = "state_bucket should add read access to that bucket's objects."
  }

  assert {
    condition     = jsondecode(aws_iam_role.scanner.assume_role_policy).Statement[0].Principal.AWS == ["arn:aws:iam::000000000000:role/scan-runner"]
    error_message = "The trust policy should name the given principals."
  }
}

run "session_length_is_validated" {
  command = plan

  variables {
    max_session_hours = 24
  }

  expect_failures = [var.max_session_hours]
}
