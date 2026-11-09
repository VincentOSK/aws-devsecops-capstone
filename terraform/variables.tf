# -----------------------------------------------------------------------------
# Common inputs
# -----------------------------------------------------------------------------

variable "region" {
  description = "AWS region for the sandbox deployment (must match the state backend's account region)."
  type        = string
  default     = "ap-southeast-2"
}

variable "name_prefix" {
  description = "Prefix applied to resource names so a run is identifiable and isolated."
  type        = string
  default     = "capstone"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{1,20}$", var.name_prefix))
    error_message = "name_prefix must be 2-21 chars: lowercase letters, digits, hyphens, starting with a letter."
  }
}

variable "corpus_id" {
  description = "Corpus row identifier, zero-padded 01-15. Recorded in tags for traceability."
  type        = string

  validation {
    condition     = can(regex("^(0[1-9]|1[0-5])$", var.corpus_id))
    error_message = "corpus_id must be a zero-padded number from 01 to 15."
  }
}

variable "project" {
  description = "Value for the project tag."
  type        = string
  default     = "aws-devsecops-capstone"
}

variable "instance_type" {
  description = "EC2 instance type for the attacker-foothold host."
  type        = string
  default     = "t3.micro"
}

# -----------------------------------------------------------------------------
# The five controlled corpus variables (never hard-code these; set per row)
# -----------------------------------------------------------------------------

variable "passrole_scope" {
  description = <<-EOT
    Corpus variable 1 - scope of iam:PassRole granted to the EC2 foothold role:
      wildcard        : Resource = "*"
      exact_unrelated : Resource = ARN of an UNRELATED role (breaks the chain)
      exact_target    : Resource = ARN of the TARGET DatabaseAdmin role (chain works)
      wildcard_suffix : Resource = "...:role/Database*" (matches the target, chain works)
      condition_ec2   : Resource = "*" + Condition iam:PassedToService = ec2.amazonaws.com
                        (role may only be passed to EC2, so the Lambda chain is blocked)
  EOT
  type        = string

  validation {
    condition     = contains(["wildcard", "exact_unrelated", "exact_target", "wildcard_suffix", "condition_ec2"], var.passrole_scope)
    error_message = "passrole_scope must be one of: wildcard, exact_unrelated, exact_target, wildcard_suffix, condition_ec2."
  }
}

variable "trust_allows_lambda" {
  description = "Corpus variable 2 - whether the DatabaseAdmin trust policy allows lambda.amazonaws.com to assume it."
  type        = bool
}

variable "ec2_permissions" {
  description = <<-EOT
    Corpus variable 3 - which chain actions the EC2 foothold role is granted:
      full                  : iam:PassRole + lambda:CreateFunction (plus GetFunction/InvokeFunction)
      missing_passrole      : CreateFunction present, PassRole removed
      missing_createfunction: PassRole present, CreateFunction removed
      missing_both          : neither PassRole nor CreateFunction
  EOT
  type        = string

  validation {
    condition     = contains(["full", "missing_passrole", "missing_createfunction", "missing_both"], var.ec2_permissions)
    error_message = "ec2_permissions must be one of: full, missing_passrole, missing_createfunction, missing_both."
  }
}

variable "permissions_boundary_mode" {
  description = <<-EOT
    Corpus variable 4 - permission boundary on the EC2 foothold role:
      absent       : no boundary attached
      restrictive  : boundary that does NOT permit the chain actions (caps them out)
      scoped_other : boundary scoped to other services that does not cover this path
  EOT
  type        = string

  validation {
    condition     = contains(["absent", "restrictive", "scoped_other"], var.permissions_boundary_mode)
    error_message = "permissions_boundary_mode must be one of: absent, restrictive, scoped_other."
  }
}

variable "imds_version" {
  description = "Corpus variable 5 - IMDS requirement on the instance. v1 => http_tokens optional; v2 => http_tokens required."
  type        = string

  validation {
    condition     = contains(["v1", "v2"], var.imds_version)
    error_message = "imds_version must be one of: v1, v2."
  }
}
