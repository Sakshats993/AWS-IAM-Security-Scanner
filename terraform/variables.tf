variable "aws_region" {
  description = "AWS region"
  type        = string
  default     = "us-east-1"
}

variable "security_email" {
  description = "Email for security notifications"
  type        = string
}

variable "environment" {
  description = "Environment name"
  type        = string
  default     = "production"
}