# Corpus row 03 - ablation: scoping iam:PassRole ALONE.
# Ground-truth label: NOT EXPLOITABLE (confirm by manual exploitation before use).
#
# Every gate is open EXCEPT the PassRole scope: the trust policy still allows
# Lambda, the foothold has the full chain permissions, there is no boundary, and
# IMDSv1 is allowed. The single change from the vulnerable baseline (row 01) is
# that iam:PassRole may name only an UNRELATED role, never the DatabaseAdmin
# target. This isolates the question: is scoping PassRole on its own enough to
# secure the chain?
#
# Expected runtime verdict: SECURE, blocked at create_function with reason
# blocked_passrole (the foothold cannot pass DatabaseAdmin to the new function).
# Note this differs from row 02, which blocks via the permission boundary
# (blocked_createfunction); here the PassRole scope is the operative control.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "03"

passrole_scope            = "exact_unrelated" # var 1: PassRole names an UNRELATED role ARN (the only control)
trust_allows_lambda       = true              # var 2: DatabaseAdmin trust allows lambda.amazonaws.com (open)
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"          # var 4: no boundary (open)
imds_version              = "v1"              # var 5: IMDSv1 allowed (open)
