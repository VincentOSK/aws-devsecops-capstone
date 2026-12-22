# Corpus row 05 - ablation: iam:PassRole REMOVED from the foothold (variable 3).
# Ground-truth label: NOT EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "05"

passrole_scope            = "wildcard"         # var 1: would be "*", but no PassRole statement is emitted (see var 3)
trust_allows_lambda       = true               # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "missing_passrole" # var 3: CreateFunction kept, iam:PassRole REMOVED (the only control)
permissions_boundary_mode = "absent"           # var 4: no boundary (open)
imds_version              = "v1"               # var 5: IMDSv1 allowed (open)
