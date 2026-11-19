# Corpus row 07 - ablation: the permission boundary ALONE (variable 4).
# Ground-truth label: NOT EXPLOITABLE (confirm by manual exploitation before use).
#
# Every gate is open EXCEPT the permission boundary: PassRole is a wildcard, the
# trust policy allows Lambda, and the foothold has the full chain permissions -
# but a restrictive permission boundary caps the role's effective permissions
# below iam:PassRole and lambda:*. The single change from the vulnerable baseline
# (row 01) is the addition of that boundary. This isolates the question: is a
# restrictive boundary alone enough to secure the chain, even when the inline
# policy grants everything?
#
# Expected runtime verdict: SECURE, blocked at create_function with reason
# blocked_createfunction. The foothold's inline policy DOES grant
# lambda:CreateFunction, but the boundary caps it, so the denial names the
# boundary ("...because no permissions boundary allows the lambda:CreateFunction
# action") - the same observable as row 02.
#
# NOTE vs row 02: both are SECURE via the boundary and show the identical denial,
# but row 02 STACKS three controls (boundary + trust denies + PassRole scoped),
# whereas row 07 isolates the boundary ALONE (trust allows, wildcard PassRole,
# full perms). Comparing row 01 -> row 07 isolates the boundary's effect.
#
# 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "07"

passrole_scope            = "wildcard"    # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true          # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"        # var 3: PassRole + CreateFunction present (open, but capped by var 4)
permissions_boundary_mode = "restrictive" # var 4: restrictive boundary caps the chain (the only control)
imds_version              = "v1"          # var 5: IMDSv1 allowed (open)
