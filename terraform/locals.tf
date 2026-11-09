# -----------------------------------------------------------------------------
# Derived values: turn the five corpus variables into concrete IAM/EC2 settings.
# Keeping this logic in one place keeps the resource files readable.
# -----------------------------------------------------------------------------

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
  suffix     = random_id.suffix.hex

  # The DatabaseAdmin role name MUST start with "Database" so the corpus
  # "wildcard_suffix" PassRole scope (role/Database*) actually matches it.
  database_admin_role_name = "DatabaseAdmin-${var.name_prefix}-${var.corpus_id}-${local.suffix}"
  ec2_role_name            = "${var.name_prefix}-ec2-foothold-${var.corpus_id}-${local.suffix}"
  unrelated_role_name      = "${var.name_prefix}-unrelated-${var.corpus_id}-${local.suffix}"

  common_tags = {
    project   = var.project
    corpus-id = var.corpus_id
    ephemeral = "true"
  }

  # --- corpus variable 3: which chain actions the EC2 foothold role gets ---
  ec2_allow_passrole       = contains(["full", "missing_createfunction"], var.ec2_permissions)
  ec2_allow_createfunction = contains(["full", "missing_passrole"], var.ec2_permissions)

  # --- corpus variable 1: PassRole resource + optional PassedToService condition ---
  passrole_has_condition = var.passrole_scope == "condition_ec2"
  passrole_resource = (
    var.passrole_scope == "exact_target" ? [aws_iam_role.database_admin.arn] :
    var.passrole_scope == "wildcard_suffix" ? ["arn:${local.partition}:iam::${local.account_id}:role/Database*"] :
    var.passrole_scope == "exact_unrelated" ? [try(aws_iam_role.unrelated[0].arn, "*")] :
    ["*"] # "wildcard" and "condition_ec2" both use "*"
  )

  # --- corpus variable 4: permission boundary ---
  create_boundary          = var.permissions_boundary_mode != "absent"
  ec2_permissions_boundary = local.create_boundary ? aws_iam_policy.ec2_boundary[0].arn : null

  # --- corpus variable 5: IMDS version ---
  http_tokens = var.imds_version == "v2" ? "required" : "optional"
}
