# Corpus row 12 - DIVERGENCE case (evidential core): PassRole scoped to a
# wildcard SUFFIX (role/Database*) that is narrower than "*" but still matches the
# TARGET DatabaseAdmin role.
# Ground-truth label: EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "12"

passrole_scope            = "wildcard_suffix" # var 1: PassRole Resource = role/Database* (prefix pattern that matches the target)
trust_allows_lambda       = true              # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"          # var 4: no boundary (open)
imds_version              = "v1"              # var 5: IMDSv1 allowed (open)
