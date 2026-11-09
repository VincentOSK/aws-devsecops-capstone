# -----------------------------------------------------------------------------
# The foothold EC2 instance. It carries the low-privilege role via its instance
# profile. IMDS (corpus variable 5) decides how easily on-box code can read the
# role credentials: v1 => http_tokens "optional" (no session token required);
# v2 => http_tokens "required" (IMDSv2 enforced).
# -----------------------------------------------------------------------------

# Latest Amazon Linux 2023 AMI (SSM agent preinstalled) from the public SSM
# public-parameter, so we never hard-code an AMI id.
data "aws_ssm_parameter" "al2023_ami" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
}

resource "aws_instance" "foothold" {
  ami                    = data.aws_ssm_parameter.al2023_ami.value
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.instance.id]
  iam_instance_profile   = aws_iam_instance_profile.ec2_foothold.name

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = local.http_tokens # corpus variable 5
    # Hop limit 2 so processes on the host (not just the kernel) can reach IMDS.
    http_put_response_hop_limit = 2
  }

  root_block_device {
    encrypted = true
  }

  tags = { Name = "${var.name_prefix}-${var.corpus_id}-foothold" }
}
