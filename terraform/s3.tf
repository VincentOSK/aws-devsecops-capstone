# -----------------------------------------------------------------------------
# Target bucket: the "crown jewel". Holds SYNTHETIC data only. Read access is
# granted solely to the DatabaseAdmin role (see iam_database_admin.tf) - never
# to the foothold role and never public - so retrieving an object proves the
# privilege-escalation chain succeeded.
# -----------------------------------------------------------------------------

resource "aws_s3_bucket" "target" {
  bucket        = "${var.name_prefix}-${var.corpus_id}-target-${local.suffix}"
  force_destroy = true # ephemeral: let teardown delete objects with the bucket
}

# Keep the bucket private. The point of the scenario is that access is possible
# only via the role chain, not via public exposure.
resource "aws_s3_bucket_public_access_block" "target" {
  bucket                  = aws_s3_bucket.target.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "target" {
  bucket = aws_s3_bucket.target.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# The synthetic object the chain tries to exfiltrate. Its content carries a
# sentinel string the validator looks for to confirm a successful read.
resource "aws_s3_object" "synthetic" {
  bucket       = aws_s3_bucket.target.id
  key          = "customers.json"
  source       = "${path.module}/data/synthetic.json"
  etag         = filemd5("${path.module}/data/synthetic.json")
  content_type = "application/json"
}
