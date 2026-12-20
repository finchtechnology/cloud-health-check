variables {
  trusted_principal_arns = ["arn:aws:iam::000000000000:role/scan-runner"]
}

mock_provider "aws" {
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
    condition     = jsondecode(aws_iam_role.scanner.assume_role_policy).Statement[0].Principal.AWS == ["arn:aws:iam::000000000000:role/scan-runner"]
    error_message = "The trust policy should name only the given principals."
  }

  assert {
    condition     = aws_iam_role.scanner.max_session_duration == 3600
    error_message = "Sessions should default to one hour."
  }
}

run "state_bucket_adds_read_access" {
  command = plan

  variables {
    state_bucket = "finch-tfstate-example"
  }

  assert {
    condition     = jsondecode(aws_iam_role_policy.state[0].policy).Statement[0].Resource == "arn:aws:s3:::finch-tfstate-example/*"
    error_message = "state_bucket should add read access to that bucket's objects."
  }

}

run "session_length_is_validated" {
  command = plan

  variables {
    max_session_hours = 24
  }

  expect_failures = [var.max_session_hours]
}

run "trusted_principals_cannot_be_empty" {
  command = plan

  variables {
    trusted_principal_arns = []
  }

  expect_failures = [var.trusted_principal_arns]
}

run "account_root_is_rejected" {
  command = plan

  variables {
    trusted_principal_arns = ["arn:aws:iam::000000000000:root"]
  }

  expect_failures = [var.trusted_principal_arns]
}

run "bare_account_id_is_rejected" {
  command = plan

  variables {
    trusted_principal_arns = ["000000000000"]
  }

  expect_failures = [var.trusted_principal_arns]
}

run "sso_role_with_path_is_accepted" {
  command = plan

  variables {
    trusted_principal_arns = [
      "arn:aws:iam::000000000000:role/aws-reserved/sso.amazonaws.com/us-west-2/AWSReservedSSO_ReadOnly_0000000000000000",
      "arn:aws:iam::000000000000:user/scan-user",
    ]
  }

  assert {
    condition     = length(jsondecode(aws_iam_role.scanner.assume_role_policy).Statement[0].Principal.AWS) == 2
    error_message = "IAM user ARNs and role ARNs with a path should be accepted."
  }
}
