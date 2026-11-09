# Values the validator (and the pipeline) need. No secrets are exported here.

output "test_bucket_name" {
  description = "Target bucket name. Named test_* for pipeline compatibility; this is the crown-jewel bucket the chain targets."
  value       = aws_s3_bucket.target.bucket
}

output "database_admin_role_arn" {
  description = "ARN of the privileged DatabaseAdmin role the chain attempts to borrow (passed to the Lambda)."
  value       = aws_iam_role.database_admin.arn
}

output "database_admin_role_name" {
  description = "Name of the DatabaseAdmin role."
  value       = aws_iam_role.database_admin.name
}

output "ec2_foothold_role_name" {
  description = "Name of the low-privilege EC2 foothold role carried on the instance."
  value       = aws_iam_role.ec2_foothold.name
}

output "ec2_instance_id" {
  description = "Instance ID of the foothold host; SSM target for the validator (execution model A)."
  value       = aws_instance.foothold.id
}

output "region" {
  description = "Region the sandbox is deployed in."
  value       = var.region
}
