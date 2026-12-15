resource "aws_cloudwatch_event_rule" "high_critical_findings" {
  name        = "${var.project_name}-high-critical"
  description = "Route HIGH and CRITICAL Security Hub findings to classify, remediate, and notify"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = {
          Label = ["HIGH", "CRITICAL"]
        }
        Workflow = {
          Status = ["NEW"]
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_rule" "medium_findings" {
  name        = "${var.project_name}-medium"
  description = "Route MEDIUM Security Hub findings to classify and notify only"

  event_pattern = jsonencode({
    source      = ["aws.securityhub"]
    detail-type = ["Security Hub Findings - Imported"]
    detail = {
      findings = {
        Severity = {
          Label = ["MEDIUM"]
        }
        Workflow = {
          Status = ["NEW"]
        }
      }
    }
  })
}

resource "aws_cloudwatch_event_target" "high_critical_classify" {
  rule      = aws_cloudwatch_event_rule.high_critical_findings.name
  target_id = "classification-lambda"
  arn       = aws_lambda_function.classification.arn
}

resource "aws_cloudwatch_event_target" "high_critical_remediate" {
  rule      = aws_cloudwatch_event_rule.high_critical_findings.name
  target_id = "remediation-lambda"
  arn       = aws_lambda_function.remediation.arn
}

resource "aws_cloudwatch_event_target" "medium_notify" {
  rule      = aws_cloudwatch_event_rule.medium_findings.name
  target_id = "notification-lambda"
  arn       = aws_lambda_function.notification.arn
}
