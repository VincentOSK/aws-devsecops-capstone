# Corpus row 15 - CONTROL case (double-blocked): the foothold identity policy is
# MISSING BOTH chain actions - neither iam:PassRole nor lambda:CreateFunction is
# granted. Isolates corpus variable 3 (ec2_permissions) at its most-removed value.
# Ground-truth label: NOT EXPLOITABLE / SECURE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "15"

passrole_scope            = "wildcard"     # var 1: wildcard, but vestigial here (no PassRole statement is granted)
trust_allows_lambda       = true           # var 2: DatabaseAdmin trust allows Lambda (open, but moot)
ec2_permissions           = "missing_both" # var 3: foothold lacks BOTH iam:PassRole and lambda:CreateFunction (the control)
permissions_boundary_mode = "absent"       # var 4: no boundary (block comes from the identity policy, not a cap)
imds_version              = "v1"           # var 5: IMDSv1 reachable (open, but moot)
