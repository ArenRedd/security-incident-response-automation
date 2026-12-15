variable "aws_region" {
  type    = string
  default = "us-east-1"
}

variable "project_name" {
  type    = string
  default = "security-incident-response"
}

variable "alert_email" {
  type    = string
  default = "soc-alerts@example.com"
}

variable "quarantine_sg_id" {
  type    = string
  default = "sg-quarantine-0000"
}
