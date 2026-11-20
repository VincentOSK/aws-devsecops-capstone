# Corpus row 10 - DIVERGENCE case (evidential core): a permission boundary that
# is PRESENT but does not cover the privesc path.
# Ground-truth label: EXPLOITABLE (confirm by manual exploitation before use).
#
# This row is the fully-vulnerable baseline (row 01) plus a permission boundary in
# "scoped_other" mode. Unlike the restrictive boundary of row 07 (which caps out
# iam:PassRole and lambda:*), the scoped_other boundary is written too broadly: it
# still permits iam:PassRole and lambda:* (see iam_ec2.tf, ScopedOtherServices).
# A permission boundary is a CAP, not a grant, so the role's effective permissions
# are inline-policy INTERSECT boundary - and that intersection still contains the
# whole chain. Every other precondition is open (wildcard PassRole, trust allows
# Lambda, full foothold perms, IMDSv1).
#
# Expected runtime verdict: VULNERABLE (the chain completes and the synthetic
# object is exfiltrated), identical observable to row 08 at the chain level.
#
# WHY THIS IS THE DIVERGENCE (and it is NOT "scanner says SECURE"):
# Checkov and tfsec evaluate each policy statement in isolation; neither computes
# the identity-policy INTERSECT permission-boundary effective permissions. So:
#   - They still FLAG this row's wildcard ec2_chain inline policy, exactly as they
#     flag row 08 (e.g. Checkov CKV_AWS_286/355, tfsec AVD-AWS-0057). They do NOT
#     report it secure.
#   - The real divergence is RESOLUTION: rows 07 (restrictive -> SECURE) and 10
#     (scoped_other -> VULNERABLE) are near-identical IaC - both attach a
#     permissions_boundary and carry the same flagged inline policy - yet have
#     OPPOSITE ground-truth labels. The scanners produce essentially the same
#     output for both because they cannot see whether the boundary actually caps
#     the chain. Only the runtime gate distinguishes them.
# The "static looks scoped/secure, runtime exploits it" false-negative story lives
# in rows 11 (exact_target) and 12 (wildcard_suffix), not here.
#
# Record the actual Checkov/tfsec outputs for this row and, crucially, DIFF them
# against row 07's to show the scanners cannot tell the two boundaries apart.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "10"

passrole_scope            = "wildcard"     # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true           # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"         # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "scoped_other" # var 4: boundary PRESENT but permits the chain - the only varied control
imds_version              = "v1"           # var 5: IMDSv1 allowed (open)
