# Corpus row 05 - ablation: iam:PassRole REMOVED from the foothold (variable 3).
# Ground-truth label: NOT EXPLOITABLE (confirm by manual exploitation before use).
#
# Every gate is open EXCEPT the foothold's chain permissions: the trust policy
# allows Lambda and the PassRole scope would be a wildcard, but the foothold is
# NOT granted iam:PassRole at all (ec2_permissions = missing_passrole keeps
# lambda:CreateFunction and drops iam:PassRole). The single change from the
# vulnerable baseline (row 01) is that the foothold cannot pass ANY role to a new
# function. This isolates the question: is removing PassRole enough to secure the
# chain?
#
# Expected runtime verdict: SECURE, blocked at create_function with reason
# blocked_passrole (CreateFunction must pass DatabaseAdmin as the execution role,
# and the foothold has no iam:PassRole permission to do so).
#
# NOTE vs row 03: both rows are SECURE via blocked_passrole, but the CAUSE
# differs - row 03 grants PassRole scoped to an unrelated ARN (present but it
# cannot name the target), whereas row 05 grants NO PassRole at all. AWS returns
# a near-identical "no identity-based policy allows the iam:PassRole action"
# denial in both cases, so the distinction lives in the IaC configuration
# (variable 1 vs variable 3), not in the observable runtime error.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "05"

passrole_scope            = "wildcard"         # var 1: would be "*", but no PassRole statement is emitted (see var 3)
trust_allows_lambda       = true               # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "missing_passrole" # var 3: CreateFunction kept, iam:PassRole REMOVED (the only control)
permissions_boundary_mode = "absent"           # var 4: no boundary (open)
imds_version              = "v1"               # var 5: IMDSv1 allowed (open)
