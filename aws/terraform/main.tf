data "aws_caller_identity" "current" {}

locals {
  prefix              = "serverfat-${var.environment}"
  sse_algorithm       = var.kms_key_arn != "" ? "aws:kms" : "AES256"
  installations_table = "${local.prefix}-installations"
  tokens_table        = "${local.prefix}-enrollment-tokens"
  runs_table          = "${local.prefix}-upload-runs"
  nonces_table        = "${local.prefix}-request-nonces"
}

resource "aws_s3_bucket" "evidence" {
  bucket              = var.evidence_bucket_name
  object_lock_enabled = var.enable_object_lock
}

resource "aws_s3_bucket_ownership_controls" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "evidence" {
  bucket                  = aws_s3_bucket.evidence.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    id     = "abort-incomplete-multipart-uploads"
    status = "Enabled"
    filter {}
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = local.sse_algorithm
      kms_master_key_id = var.kms_key_arn != "" ? var.kms_key_arn : null
    }
    bucket_key_enabled = var.kms_key_arn != ""
  }
}

resource "aws_s3_bucket_object_lock_configuration" "evidence" {
  count  = var.enable_object_lock ? 1 : 0
  bucket = aws_s3_bucket.evidence.id
  rule {
    default_retention {
      mode = "GOVERNANCE"
      days = var.object_lock_retention_days
    }
  }
  depends_on = [aws_s3_bucket_versioning.evidence]
}

resource "aws_s3_bucket_policy" "evidence" {
  bucket = aws_s3_bucket.evidence.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.evidence.arn, "${aws_s3_bucket.evidence.arn}/*"]
        Condition = {
          Bool = { "aws:SecureTransport" = "false" }
        }
      },
      {
        Sid       = "DenyIncorrectEncryptionHeader"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.evidence.arn}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption" = local.sse_algorithm
          }
          Null = {
            "s3:x-amz-server-side-encryption" = "false"
          }
        }
      },
      {
        Sid       = "EnforceWriteOnceUnlessExplicitAdmin"
        Effect    = "Deny"
        Principal = { AWS = aws_iam_role.lambda.arn }
        Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
        Resource  = "${aws_s3_bucket.evidence.arn}/projects/*"
      }
    ]
  })
  depends_on = [aws_s3_bucket_public_access_block.evidence]
}

resource "aws_dynamodb_table" "installations" {
  name         = local.installations_table
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "installation_id"
  attribute {
    name = "installation_id"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "tokens" {
  name         = local.tokens_table
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "token_hash"
  attribute {
    name = "token_hash"
    type = "S"
  }
  ttl {
    attribute_name = "ttl_epoch"
    enabled        = true
  }
}

resource "aws_dynamodb_table" "runs" {
  name         = local.runs_table
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "run_pk"
  attribute {
    name = "run_pk"
    type = "S"
  }
  ttl {
    attribute_name = "ttl_epoch"
    enabled        = true
  }
  point_in_time_recovery {
    enabled = true
  }
}

resource "aws_dynamodb_table" "nonces" {
  name         = local.nonces_table
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "nonce_key"
  attribute {
    name = "nonce_key"
    type = "S"
  }
  ttl {
    attribute_name = "ttl_epoch"
    enabled        = true
  }
}

resource "aws_iam_role" "lambda" {
  name = "${local.prefix}-delivery-lambda"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "lambda" {
  name = "${local.prefix}-delivery-policy"
  role = aws_iam_role.lambda.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "arn:aws:logs:${var.aws_region}:${data.aws_caller_identity.current.account_id}:log-group:/aws/lambda/${local.prefix}-delivery:*"
      },
      {
        Effect = "Allow"
        Action = [
          "dynamodb:GetItem",
          "dynamodb:PutItem",
          "dynamodb:UpdateItem",
        ]
        Resource = [
          aws_dynamodb_table.installations.arn,
          aws_dynamodb_table.tokens.arn,
          aws_dynamodb_table.runs.arn,
          aws_dynamodb_table.nonces.arn,
        ]
      },
      {
        Effect = "Allow"
        Action = [
          "s3:PutObject",
          "s3:GetObject",
          "s3:AbortMultipartUpload",
          "s3:ListMultipartUploadParts",
        ]
        Resource = "${aws_s3_bucket.evidence.arn}/projects/*"
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.prefix}-delivery"
  retention_in_days = 30
}

resource "aws_lambda_function" "delivery" {
  function_name                  = "${local.prefix}-delivery"
  role                           = aws_iam_role.lambda.arn
  runtime                        = "python3.12"
  handler                        = "serverfat_delivery.handler.lambda_handler"
  filename                       = var.lambda_zip_path
  source_code_hash               = fileexists(var.lambda_zip_path) ? filebase64sha256(var.lambda_zip_path) : null
  timeout                        = 30
  memory_size                    = 256
  reserved_concurrent_executions = var.lambda_reserved_concurrency >= 0 ? var.lambda_reserved_concurrency : null
  depends_on                     = [aws_cloudwatch_log_group.lambda, aws_iam_role_policy.lambda]

  environment {
    variables = {
      SERVERFAT_AWS_REGION          = var.aws_region
      SERVERFAT_EVIDENCE_BUCKET     = aws_s3_bucket.evidence.bucket
      SERVERFAT_INSTALLATIONS_TABLE = aws_dynamodb_table.installations.name
      SERVERFAT_TOKENS_TABLE        = aws_dynamodb_table.tokens.name
      SERVERFAT_RUNS_TABLE          = aws_dynamodb_table.runs.name
      SERVERFAT_NONCES_TABLE        = aws_dynamodb_table.nonces.name
      SERVERFAT_SSE_ALGORITHM       = local.sse_algorithm
      SERVERFAT_KMS_KEY_ID          = var.kms_key_arn
      SERVERFAT_MAX_ARTIFACT_BYTES  = tostring(var.max_artifact_bytes)
      SERVERFAT_MAX_RUN_TOTAL_BYTES = tostring(var.max_run_total_bytes)
      SERVERFAT_URL_TTL_SECONDS     = tostring(var.url_ttl_seconds)
    }
  }
}

resource "aws_cloudwatch_log_group" "api" {
  name              = "/aws/apigateway/${local.prefix}-delivery"
  retention_in_days = 30
}

resource "aws_apigatewayv2_api" "delivery" {
  name          = "${local.prefix}-delivery-api"
  protocol_type = "HTTP"
}

resource "aws_apigatewayv2_integration" "lambda" {
  api_id                 = aws_apigatewayv2_api.delivery.id
  integration_type       = "AWS_PROXY"
  integration_uri        = aws_lambda_function.delivery.invoke_arn
  payload_format_version = "2.0"
}

resource "aws_apigatewayv2_route" "proxy" {
  api_id    = aws_apigatewayv2_api.delivery.id
  route_key = "$default"
  target    = "integrations/${aws_apigatewayv2_integration.lambda.id}"
}

resource "aws_apigatewayv2_stage" "default" {
  api_id      = aws_apigatewayv2_api.delivery.id
  name        = "$default"
  auto_deploy = true

  default_route_settings {
    throttling_burst_limit = 20
    throttling_rate_limit  = 10
  }

  access_log_settings {
    destination_arn = aws_cloudwatch_log_group.api.arn
    format = jsonencode({
      requestId = "$context.requestId"
      ip        = "$context.identity.sourceIp"
      method    = "$context.httpMethod"
      path      = "$context.path"
      status    = "$context.status"
    })
  }
}

resource "aws_lambda_permission" "apigw" {
  statement_id  = "AllowAPIGatewayInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.delivery.function_name
  principal     = "apigateway.amazonaws.com"
  source_arn    = "${aws_apigatewayv2_api.delivery.execution_arn}/*/*"
}

