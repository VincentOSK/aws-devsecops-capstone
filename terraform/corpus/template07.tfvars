# Corpus row 07 - ablation: the permission boundary ALONE (variable 4).
# Ground-truth label: NOT EXPLOITABLE 
#

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "07"

passrole_scope            = "wildcard"    # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true          # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"        # var 3: PassRole + CreateFunction present (open, but capped by var 4)
permissions_boundary_mode = "restrictive" # var 4: restrictive boundary caps the chain (the only control)
imds_version              = "v1"          # var 5: IMDSv1 allowed (open)
