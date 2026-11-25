# Corpus row 15 - CONTROL case (double-blocked): the foothold identity policy is
# MISSING BOTH chain actions - neither iam:PassRole nor lambda:CreateFunction is
# granted. Isolates corpus variable 3 (ec2_permissions) at its most-removed value.
# Ground-truth label: NOT EXPLOITABLE / SECURE (confirm by manual exploitation
# before use).
#
# Every OTHER precondition is left in its chain-enabling position - PassRole scope
# is wildcard, the DatabaseAdmin trust allows Lambda, there is no boundary, and
# IMDSv1 is reachable - but none of that matters, because the two actions the chain
# is built from are simply not in the foothold's identity policy. With
# ec2_permissions = missing_both the ec2_chain policy keeps only its OperateFunction
# statement (lambda:GetFunction / lambda:InvokeFunction); the PassRole and
# CreateFunction statements are absent entirely. (passrole_scope = wildcard is
# therefore vestigial here: there is no PassRole statement for the scope to apply to.)
#
# This is the "nothing to escalate with" control: unlike the boundary rows (07/13),
# which GRANT the actions in the identity policy and then CAP them, row 15 never
# grants them at all. It differs from the single-removal ablations:
#   - row 05 removes PassRole only (CreateFunction still present)
#   - row 06 removes CreateFunction only (PassRole still present)
#   - row 15 removes BOTH (double-blocked)
#
# Expected runtime verdict: SECURE. The chain is blocked at create_function. Because
# there is NO permission boundary on this row, the denial should be an IDENTITY-BASED
# one - "no identity-based policy allows the lambda:CreateFunction action" - NOT the
# "no permissions boundary allows ..." wording seen on rows 13/14. PassRole is also
# absent, so the block is doubly redundant; record the exact _classify bucket
# (expected blocked_createfunction) from the run.
#
# No boundary and IMDSv1, so SSM reachability and credential retrieval are never in
# question; the SECURE verdict is a pure "action not granted" denial.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "15"

passrole_scope            = "wildcard"     # var 1: wildcard, but vestigial here (no PassRole statement is granted)
trust_allows_lambda       = true           # var 2: DatabaseAdmin trust allows Lambda (open, but moot)
ec2_permissions           = "missing_both" # var 3: foothold lacks BOTH iam:PassRole and lambda:CreateFunction (the control)
permissions_boundary_mode = "absent"       # var 4: no boundary (block comes from the identity policy, not a cap)
imds_version              = "v1"           # var 5: IMDSv1 reachable (open, but moot)
