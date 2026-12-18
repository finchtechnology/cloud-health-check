output "role_arn" {
  description = "ARN of the scanner role, for `aws sts assume-role` or an AWS profile's role_arn."
  value       = aws_iam_role.scanner.arn
}
