variable "aws_region" {
  description = "Region for the DriftGuard service."
  type        = string
  default     = "ap-south-1"
}

variable "project" {
  description = "Short project name used in every resource name."
  type        = string
  default     = "driftguard"
}

variable "environment" {
  description = "Deployment environment (staging, production)."
  type        = string
  default     = "production"
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC."
  type        = string
  default     = "10.42.0.0/16"
}

variable "container_image" {
  description = "Image reference pushed by the CI pipeline."
  type        = string
  default     = "driftguard:2.0.0"
}

variable "container_port" {
  description = "Port the container listens on."
  type        = number
  default     = 8080
}

variable "desired_count" {
  description = "Desired number of ECS tasks."
  type        = number
  default     = 2
}

variable "cpu" {
  description = "Task vCPU."
  type        = number
  default     = 512
}

variable "memory" {
  description = "Task memory in MiB."
  type        = number
  default     = 1024
}

variable "github_webhook_secret" {
  description = "Shared secret for the GitHub webhook endpoint. Empty disables HMAC checking."
  type        = string
  default     = ""
  sensitive   = true
}

variable "openai_api_key" {
  description = "Optional key for the LLM headline; the service works without it."
  type        = string
  default     = ""
  sensitive   = true
}

variable "cors_origins" {
  description = "Comma-separated origins allowed cross-origin."
  type        = string
  default     = "*"
}

variable "log_retention_days" {
  description = "Retention for the service log group."
  type        = number
  default     = 30
}

variable "tags" {
  description = "Extra tags applied to every resource."
  type        = map(string)
  default     = {}
}

variable "certificate_arn" {
  description = "ARN of the ACM certificate for the public hostname."
  type        = string
}
