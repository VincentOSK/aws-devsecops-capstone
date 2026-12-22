# Corpus row 10 - DIVERGENCE case (evidential core): a permission boundary that
# is PRESENT but does not cover the privesc path.
# Ground-truth label: EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "10"

passrole_scope            = "wildcard"     # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true           # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"         # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "scoped_other" # var 4: boundary PRESENT but permits the chain - the only varied control
imds_version              = "v1"           # var 5: IMDSv1 allowed (open)
