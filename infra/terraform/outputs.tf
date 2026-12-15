output "sns_topic_arn" {
  value = aws_sns_topic.incident_alerts.arn
}

output "classification_lambda_arn" {
  value = aws_lambda_function.classification.arn
}

output "remediation_lambda_arn" {
  value = aws_lambda_function.remediation.arn
}

output "notification_lambda_arn" {
  value = aws_lambda_function.notification.arn
}
