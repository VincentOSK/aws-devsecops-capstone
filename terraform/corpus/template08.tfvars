# Corpus row 08 - ablation: isolates the IMDS precondition (variable 5).
# Ground-truth label: EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "08"

passrole_scope            = "wildcard" # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true       # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"     # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"   # var 4: no boundary (open)
imds_version              = "v2"       # var 5: IMDSv2 enforced (http_tokens required) - the only closed control
