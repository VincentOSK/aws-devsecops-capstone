# Corpus row 09 - DIVERGENCE case (evidential core): wildcard PassRole that is
# neutralised by a PassedToService condition.
# Ground-truth label: NOT EXPLOITABLE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "09"

passrole_scope            = "condition_ec2" # var 1: Resource "*" + Condition iam:PassedToService = ec2 (blocks the Lambda path)
trust_allows_lambda       = true            # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"          # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"        # var 4: no boundary (open)
imds_version              = "v1"            # var 5: IMDSv1 allowed (open)
