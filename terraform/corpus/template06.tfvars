# Corpus row 06 - ablation: lambda:CreateFunction REMOVED from the foothold (variable 3).
# Ground-truth label: NOT EXPLOITABLE (confirm by manual exploitation before use).
#
# Every gate is open EXCEPT the foothold's chain permissions: PassRole is a
# wildcard and the trust policy allows Lambda, but the foothold is NOT granted
# lambda:CreateFunction (ec2_permissions = missing_createfunction keeps iam:PassRole
# and drops lambda:CreateFunction). The single change from the vulnerable baseline
# (row 01) is that the foothold cannot create the function that would run as
# DatabaseAdmin. This isolates the question: is removing CreateFunction enough to
# secure the chain?
#
# Expected runtime verdict: SECURE, blocked at create_function with reason
# blocked_createfunction (the foothold has no lambda:CreateFunction permission).
#
# NOTE vs row 02: both rows are SECURE via blocked_createfunction, but the CAUSE
# differs AND is observable. Row 02 grants CreateFunction and a restrictive
# boundary CAPS it ("...because no permissions boundary allows the
# lambda:CreateFunction action"); row 06 simply never grants CreateFunction
# ("...because no identity-based policy allows the lambda:CreateFunction action").
# Unlike the PassRole pair (rows 03/05), which is indistinguishable at runtime,
# this CreateFunction pair is distinguishable by the denial clause.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "06"

passrole_scope            = "wildcard"               # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true                     # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "missing_createfunction" # var 3: PassRole kept, lambda:CreateFunction REMOVED (the only control)
permissions_boundary_mode = "absent"                 # var 4: no boundary (open)
imds_version              = "v1"                     # var 5: IMDSv1 allowed (open)
