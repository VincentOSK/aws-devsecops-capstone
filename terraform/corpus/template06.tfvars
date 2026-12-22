# Corpus row 06 - ablation: lambda:CreateFunction REMOVED from the foothold (variable 3).
# Ground-truth label: NOT EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "06"

passrole_scope            = "wildcard"               # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true                     # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "missing_createfunction" # var 3: PassRole kept, lambda:CreateFunction REMOVED (the only control)
permissions_boundary_mode = "absent"                 # var 4: no boundary (open)
imds_version              = "v1"                     # var 5: IMDSv1 allowed (open)
