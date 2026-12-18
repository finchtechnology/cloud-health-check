output "function_name" {
  description = "The remediation function; its log group is /aws/lambda/<name>."
  value       = aws_lambda_function.remediate.function_name
}

output "mode" {
  description = "notify or enforce."
  value       = var.mode
}

output "alert_topic_arn" {
  description = "SNS topic that receives every finding."
  value       = aws_sns_topic.alerts.arn
}

output "trail_bucket" {
  description = "Bucket holding the CloudTrail log files."
  value       = aws_s3_bucket.trail.id
}
