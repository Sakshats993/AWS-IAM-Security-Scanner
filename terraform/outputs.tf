output "cloudtrail_bucket" {
  description = "CloudTrail S3 bucket name"
  value       = aws_s3_bucket.cloudtrail_bucket.id
}

output "config_bucket" {
  description = "Config S3 bucket name"
  value       = aws_s3_bucket.config_bucket.id
}

output "access_analyzer_arn" {
  description = "IAM Access Analyzer ARN"
  value       = aws_accessanalyzer_analyzer.iam_analyzer.arn
}

output "sns_topic_arn" {
  description = "SNS topic for security alerts"
  value       = aws_sns_topic.iam_security_alerts.arn
}