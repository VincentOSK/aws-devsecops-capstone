output "test_bucket_name" {
  description = "Name of the disposable smoke-test bucket."
  value       = aws_s3_bucket.capstone_test.bucket
}