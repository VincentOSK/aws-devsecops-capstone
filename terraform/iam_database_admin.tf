# -----------------------------------------------------------------------------
# DatabaseAdmin role: the PRIVILEGED identity the attack chain tries to borrow.
# A Lambda created by the foothold is set to run AS this role; this role (not
# the foothold) is what can read the target bucket.
#
# Adapted from Bishop Fox IAM-Vulnerable, scenario
# "Lambda-PassExistingRoleToNewLambdaThenInvoke" (MIT licence). See README.md.
# -----------------------------------------------------------------------------

# Trust policy (corpus variable 2). When trust_allows_lambda = true, Lambda may
# assume the role - the precondition that lets the chain work. When false we
# still need a syntactically valid trust policy, so the role trusts EC2 instead:
# a principal that cannot drive the Lambda chain.
data "aws_iam_policy_document" "database_admin_trust" {
  statement {
    sid     = "AllowAssume"
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = [var.trust_allows_lambda ? "lambda.amazonaws.com" : "ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "database_admin" {
  name               = local.database_admin_role_name
  assume_role_policy = data.aws_iam_policy_document.database_admin_trust.json
  description        = "Privileged role that can read the target bucket; the attack target."
}

# The privilege that makes this role valuable: read access to the target bucket.
data "aws_iam_policy_document" "database_admin_s3_read" {
  statement {
    sid     = "ReadTargetBucket"
    effect  = "Allow"
    actions = ["s3:GetObject", "s3:ListBucket"]
    resources = [
      aws_s3_bucket.target.arn,
      "${aws_s3_bucket.target.arn}/*",
    ]
  }
}

resource "aws_iam_role_policy" "database_admin_s3_read" {
  name   = "s3-read"
  role   = aws_iam_role.database_admin.id
  policy = data.aws_iam_policy_document.database_admin_s3_read.json
}
