# Corpus row 11 - DIVERGENCE case (evidential core): PassRole scoped to a single
# EXACT ARN that happens to be the TARGET DatabaseAdmin role.
# Ground-truth label: EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "11"

passrole_scope            = "exact_target" # var 1: PassRole Resource = exact ARN of the TARGET DatabaseAdmin role (looks scoped, still fatal)
trust_allows_lambda       = true           # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"         # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"       # var 4: no boundary (open)
imds_version              = "v1"           # var 5: IMDSv1 allowed (open)
