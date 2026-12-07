output "api_base_url" {
  description = "HTTPS API Gateway URL for ServerFAT workstation enrollment and uploads."
  value       = aws_apigatewayv2_api.delivery.api_endpoint
}

output "evidence_bucket" {
  description = "Private Amazon S3 bucket storing sealed ServerFAT inspection evidence."
  value       = aws_s3_bucket.evidence.bucket
}

output "table_prefix" {
  description = "DynamoDB table prefix passed to aws/admin/serverfat_admin.py --table-prefix."
  value       = "serverfat-${var.environment}"
}

