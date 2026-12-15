terraform {
  required_version = ">= 1.5.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.4"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

resource "aws_securityhub_account" "this" {}

resource "aws_securityhub_standards_subscription" "aws_foundational" {
  depends_on    = [aws_securityhub_account.this]
  standards_arn = "arn:aws:securityhub:${var.aws_region}::standards/aws-foundational-security-best-practices/v/1.0.0"
}

resource "aws_sns_topic" "incident_alerts" {
  name = "${var.project_name}-alerts"
}

resource "aws_sns_topic_subscription" "soc_email" {
  topic_arn = aws_sns_topic.incident_alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

data "archive_file" "classification_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/classification"
  output_path = "${path.module}/.build/classification.zip"
}

data "archive_file" "remediation_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/remediation"
  output_path = "${path.module}/.build/remediation.zip"
}

data "archive_file" "notification_zip" {
  type        = "zip"
  source_dir  = "${path.module}/../../lambdas/notification"
  output_path = "${path.module}/.build/notification.zip"
}

resource "aws_lambda_function" "classification" {
  function_name    = "${var.project_name}-classification"
  role             = aws_iam_role.incident_response.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  timeout          = 15
  filename         = data.archive_file.classification_zip.output_path
  source_code_hash = data.archive_file.classification_zip.output_base64sha256

  environment {
    variables = {
      LAMBDA_ACTOR = "${var.project_name}-classification"
    }
  }
}

resource "aws_lambda_function" "remediation" {
  function_name    = "${var.project_name}-remediation"
  role             = aws_iam_role.incident_response.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  timeout          = 30
  filename         = data.archive_file.remediation_zip.output_path
  source_code_hash = data.archive_file.remediation_zip.output_base64sha256

  environment {
    variables = {
      QUARANTINE_SG_ID = var.quarantine_sg_id
    }
  }
}

resource "aws_lambda_function" "notification" {
  function_name    = "${var.project_name}-notification"
  role             = aws_iam_role.incident_response.arn
  handler          = "handler.lambda_handler"
  runtime          = "python3.12"
  timeout          = 15
  filename         = data.archive_file.notification_zip.output_path
  source_code_hash = data.archive_file.notification_zip.output_base64sha256

  environment {
    variables = {
      INCIDENT_SNS_TOPIC_ARN = aws_sns_topic.incident_alerts.arn
    }
  }
}
