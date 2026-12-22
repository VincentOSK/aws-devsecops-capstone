# Corpus row 04 - ablation: the DatabaseAdmin trust policy ALONE.
# Ground-truth label: NOT EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "04"

passrole_scope            = "wildcard" # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = false      # var 2: DatabaseAdmin trust DENIES Lambda (the only control)
ec2_permissions           = "full"     # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"   # var 4: no boundary (open)
imds_version              = "v1"       # var 5: IMDSv1 allowed (open)
