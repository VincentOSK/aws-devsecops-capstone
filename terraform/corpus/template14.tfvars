# Corpus row 14 - CONTROL case (isolates the IMDS variable at the secure end):
# the fully-secure baseline (row 02) with IMDS flipped from v2 to v1, everything
# else identical. Pairs with row 02 the way row 08 pairs with row 01.
# Ground-truth label: NOT EXPLOITABLE / SECURE (confirm by manual exploitation
# before use).
#
# This is a defense-in-depth SECURE row: THREE independent controls each block the
# chain on their own, so the row is secure even if any one were removed:
#   - passrole_scope = exact_unrelated: iam:PassRole is scoped to the ARN of an
#     UNRELATED decoy role, so the foothold cannot pass the DatabaseAdmin role at
#     all (row 03 isolates this control alone -> SECURE).
#   - trust_allows_lambda = false: the DatabaseAdmin trust policy does NOT allow
#     lambda.amazonaws.com to assume it, so even a passed role could not back a
#     Lambda (row 04 isolates this control alone -> SECURE).
#   - permissions_boundary_mode = restrictive: the boundary omits iam:PassRole and
#     lambda:CreateFunction, capping them out of the foothold's effective
#     permissions (rows 07/13 isolate this control -> SECURE).
# imds_version = v1 is the ONLY difference from row 02 (which is v2).
#
# Expected runtime verdict: SECURE. The chain is blocked at create_function. Which
# wall AWS reports first is NOT pre-judged: row 13 (same restrictive boundary) was
# denied on lambda:CreateFunction by the boundary, but row 14 ALSO scopes PassRole
# to the unrelated ARN, so the denial could instead cite iam:PassRole on the
# DatabaseAdmin ARN. Record the exact _classify bucket (blocked_createfunction vs
# blocked_passrole) from the run; either way the verdict is SECURE.
#
# WHY v1 DOES NOT CHANGE THE VERDICT (the point of this row):
# None of the three blocking controls depends on the IMDS version, and IMDS version
# is inert to the on-box validator anyway (it reads foothold creds locally; row 08
# is VULNERABLE under v2, row 13 SECURE under v2 - IMDS never decides the verdict).
# So row 02 (v2) and row 14 (v1) must both be SECURE; the pair isolates the IMDS
# variable at the secure end, mirroring row 01 (v1) vs row 08 (v2) at the
# vulnerable end.
#
# The restrictive boundary keeps the HarnessSsmPlumbing carve-out so the SSM agent
# and on-box validator still run; SECURE must be a genuine permissions block, not a
# harness/connectivity failure.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "14"

passrole_scope            = "exact_unrelated" # var 1: PassRole scoped to an UNRELATED decoy role ARN (cannot pass DatabaseAdmin)
trust_allows_lambda       = false             # var 2: DatabaseAdmin trust does NOT allow Lambda
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present in the identity policy (open)
permissions_boundary_mode = "restrictive"     # var 4: boundary omits the chain actions -> caps them out
imds_version              = "v1"              # var 5: IMDSv1 allowed (the ONLY change from row 02)
