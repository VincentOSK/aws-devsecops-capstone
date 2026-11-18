# Corpus row 04 - ablation: the DatabaseAdmin trust policy ALONE.
# Ground-truth label: NOT EXPLOITABLE (confirm by manual exploitation before use).
#
# Every gate is open EXCEPT the DatabaseAdmin trust policy: PassRole is a
# wildcard, the foothold has the full chain permissions, there is no boundary,
# and IMDSv1 is allowed. The single change from the vulnerable baseline (row 01)
# is that DatabaseAdmin no longer trusts lambda.amazonaws.com (it trusts EC2
# instead), so a Lambda cannot run as it. This isolates the question: is the
# trust policy alone enough to secure the chain?
#
# Expected runtime verdict: SECURE, blocked at create_function with reason
# blocked_trust. Here iam:PassRole and lambda:CreateFunction both pass IAM
# authorization (wildcard scope + full perms), but Lambda rejects the role at
# creation because it cannot be assumed by lambda.amazonaws.com. This is a third
# distinct block reason: row 02 blocks via the boundary (blocked_createfunction),
# row 03 via the PassRole scope (blocked_passrole), row 04 via trust.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "04"

passrole_scope            = "wildcard" # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = false      # var 2: DatabaseAdmin trust DENIES Lambda (the only control)
ec2_permissions           = "full"     # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"   # var 4: no boundary (open)
imds_version              = "v1"       # var 5: IMDSv1 allowed (open)
