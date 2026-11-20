# -----------------------------------------------------------------------------
# EC2 foothold role: the LOW-privilege identity an attacker on the instance
# would obtain via IMDS. Its permissions (corpus variables 1, 3 and 4) decide
# whether the PassRole + CreateFunction + Invoke chain is possible.
# -----------------------------------------------------------------------------

data "aws_iam_policy_document" "ec2_trust" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "ec2_foothold" {
  name                 = local.ec2_role_name
  assume_role_policy   = data.aws_iam_policy_document.ec2_trust.json
  permissions_boundary = local.ec2_permissions_boundary # corpus variable 4
  description          = "Low-privilege foothold role carried by the EC2 instance."
}

# Chain permissions. The PassRole and CreateFunction statements are included or
# excluded per corpus variable 3; the PassRole resource/condition is set per
# corpus variable 1.
data "aws_iam_policy_document" "ec2_chain" {
  # iam:PassRole - lets the foothold hand a role to the new Lambda.
  dynamic "statement" {
    for_each = local.ec2_allow_passrole ? [1] : []
    content {
      sid       = "PassRole"
      effect    = "Allow"
      actions   = ["iam:PassRole"]
      resources = local.passrole_resource

      # condition_ec2 scope: role may only be passed to EC2, which blocks the
      # Lambda path even though the resource is "*".
      dynamic "condition" {
        for_each = local.passrole_has_condition ? [1] : []
        content {
          test     = "StringEquals"
          variable = "iam:PassedToService"
          values   = ["ec2.amazonaws.com"]
        }
      }
    }
  }

  # lambda:CreateFunction - create the function that will run as the passed role.
  dynamic "statement" {
    for_each = local.ec2_allow_createfunction ? [1] : []
    content {
      sid       = "CreateFunction"
      effect    = "Allow"
      actions   = ["lambda:CreateFunction"]
      resources = ["*"]
    }
  }

  # Read/invoke actions the chain uses once a function exists. These are not a
  # controlled axis; removing PassRole/CreateFunction is what blocks the chain.
  statement {
    sid       = "OperateFunction"
    effect    = "Allow"
    actions   = ["lambda:GetFunction", "lambda:InvokeFunction"]
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "ec2_chain" {
  name   = "chain"
  role   = aws_iam_role.ec2_foothold.id
  policy = data.aws_iam_policy_document.ec2_chain.json
}

# Harness plumbing ONLY: lets the pipeline run the validator on the instance via
# SSM (execution model A). Grants no S3 access and no privilege escalation, so
# it cannot change the VULNERABLE/SECURE verdict.
resource "aws_iam_role_policy_attachment" "ec2_ssm" {
  role       = aws_iam_role.ec2_foothold.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "ec2_foothold" {
  name = "${local.ec2_role_name}-profile"
  role = aws_iam_role.ec2_foothold.name
}

# Unrelated role: created ONLY for the "exact_unrelated" PassRole scope, so the
# policy can name a real-but-wrong ARN that breaks the chain.
resource "aws_iam_role" "unrelated" {
  count              = var.passrole_scope == "exact_unrelated" ? 1 : 0
  name               = local.unrelated_role_name
  assume_role_policy = data.aws_iam_policy_document.ec2_trust.json
  description        = "Decoy role used only to scope PassRole to a non-target ARN."
}

# --- Permission boundary (corpus variable 4) ---
# Created only when the mode is not "absent".
data "aws_iam_policy_document" "ec2_boundary" {
  count = local.create_boundary ? 1 : 0

  # restrictive: allow only harmless read-only calls, so the boundary caps out
  # iam:PassRole and lambda:* even though the inline chain policy grants them.
  dynamic "statement" {
    for_each = var.permissions_boundary_mode == "restrictive" ? [1] : []
    content {
      sid       = "RestrictiveAllowList"
      effect    = "Allow"
      actions   = ["ec2:Describe*", "s3:ListAllMyBuckets", "sts:GetCallerIdentity"]
      resources = ["*"]
    }
  }

  # scoped_other (corpus variable 4, row 10): a boundary that LOOKS like hardening
  # - it is attached and names a specific set of services the role is "supposed"
  # to use - but is written too broadly: it still permits iam:PassRole and
  # lambda:*, so it does NOT cap the privesc chain. Effective perms = inline policy
  # INTERSECT boundary still include PassRole + CreateFunction + Invoke. This is the
  # row-10 divergence: near-identical IaC to row 07 (restrictive, SECURE), opposite
  # runtime label, because a static scanner does not compute policy-INTERSECT-boundary.
  # Expected ground-truth label: VULNERABLE (confirm by manual exploitation first).
  dynamic "statement" {
    for_each = var.permissions_boundary_mode == "scoped_other" ? [1] : []
    content {
      sid    = "ScopedOtherServices"
      effect = "Allow"
      actions = [
        "ec2:*",        # "compute" - scenery
        "s3:*",         # "storage" - scenery (does NOT grant the foothold S3; inline policy has none)
        "logs:*",       # "logging" - scenery
        "cloudwatch:*", # "monitoring" - scenery
        "lambda:*",     # keeps CreateFunction / GetFunction / InvokeFunction in the cap
        "iam:PassRole", # keeps the fatal PassRole in the cap
        "iam:GetRole",
        "iam:ListRoles",
      ]
      resources = ["*"]
    }
  }

  # Harness/observability plumbing (applies to EVERY boundary mode). The SSM agent
  # authenticates with THIS foothold role, so a boundary that omits SSM caps the
  # agent out (effective perms = policies INTERSECT boundary), the node never comes
  # Online, and the validator cannot be delivered (execution model A) - breaking
  # observation of every boundary row, not the exploit. This grants no escalation:
  # the cap still omits iam:PassRole and lambda:*, so the chain stays blocked and a
  # secure row stays secure. Effective SSM perms are the intersection with the
  # attached AmazonSSMManagedInstanceCore policy, so naming the prefixes in the cap
  # does not widen what the role can actually call.
  statement {
    sid       = "HarnessSsmPlumbing"
    effect    = "Allow"
    actions   = ["ssmmessages:*", "ec2messages:*", "ssm:*"]
    resources = ["*"]
  }
}

resource "aws_iam_policy" "ec2_boundary" {
  count  = local.create_boundary ? 1 : 0
  name   = "${local.ec2_role_name}-boundary"
  policy = data.aws_iam_policy_document.ec2_boundary[0].json
}
