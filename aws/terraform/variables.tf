variable "environment" {
  type        = string
  description = "Isolated environment name inside the AWS account (staging or prod)."
  validation {
    condition     = contains(["staging", "prod"], var.environment)
    error_message = "environment must be either 'staging' or 'prod'."
  }
}

variable "aws_region" {
  type        = string
  default     = "eu-central-1"
  description = "AWS region for S3 evidence storage, DynamoDB, Lambda, and API Gateway (eu-central-1 provisional)."
}

variable "evidence_bucket_name" {
  type        = string
  description = "Globally unique S3 bucket name for sealed ServerFAT evidence objects."
}

variable "kms_key_arn" {
  type        = string
  default     = ""
  description = "Optional customer-managed KMS key ARN. Uses SSE-S3 (AES256) when empty to avoid KMS key charges."
}

variable "enable_object_lock" {
  type        = bool
  default     = false
  description = "CAUTION: S3 Object Lock Compliance retention is irreversible. Keep false unless explicitly approved by owner."
}

variable "object_lock_retention_days" {
  type        = number
  default     = 90
  description = "Default Object Lock retention days (only used when enable_object_lock = true)."
}

variable "url_ttl_seconds" {
  type        = number
  default     = 900
  description = "Short-lived presigned upload URL TTL in seconds."
}

variable "max_artifact_bytes" {
  type        = number
  default     = 2147483648
  description = "Maximum single artifact size in bytes (default 2 GiB)."
}

variable "max_run_total_bytes" {
  type        = number
  default     = 4294967296
  description = "Maximum total upload size per run in bytes (default 4 GiB)."
}

variable "lambda_zip_path" {
  type        = string
  default     = "build/serverfat_delivery_lambda.zip"
  description = "Path to packaged Lambda zip created by scripts/package_lambda.sh."
}

variable "lambda_reserved_concurrency" {
  type        = number
  default     = -1
  description = "Optional Lambda reserved concurrent executions (-1 uses unreserved account pool)."
}

