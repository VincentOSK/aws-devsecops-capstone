# Corpus row 03 - ablation: scoping iam:PassRole ALONE.
# Ground-truth label: NOT EXPLOITABLE

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "03"

passrole_scope            = "exact_unrelated" # var 1: PassRole names an UNRELATED role ARN (the only control)
trust_allows_lambda       = true              # var 2: DatabaseAdmin trust allows lambda.amazonaws.com (open)
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"          # var 4: no boundary (open)
imds_version              = "v1"              # var 5: IMDSv1 allowed (open)
