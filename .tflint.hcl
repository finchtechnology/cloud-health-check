# Used by the terraform-plan workflow for every stack (tflint --chdir=<stack> --config=<repo>/.tflint.hcl),
# and by checks.yml for the scanner's Terraform.
# terraform-plan.yml carries a copy as its built-in config for callers without one: keep both in step.
config {
  call_module_type = "none"
}

plugin "terraform" {
  enabled = true
  preset  = "recommended"
}

plugin "aws" {
  enabled = true
  version = "0.48.0"
  source  = "github.com/terraform-linters/tflint-ruleset-aws"
}

plugin "azurerm" {
  enabled = true
  version = "0.31.1"
  source  = "github.com/terraform-linters/tflint-ruleset-azurerm"
}
