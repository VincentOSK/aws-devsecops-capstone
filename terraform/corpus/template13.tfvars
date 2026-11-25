# Corpus row 13 - INTERACTION case (not a divergence): restrictive permission
# boundary AND IMDSv2 enforced together. The secure row that pairs the two
# single-control secure/vulnerable ablations - row 07 (restrictive boundary alone,
# v1) and row 08 (IMDSv2 alone, no boundary).
# Ground-truth label: NOT EXPLOITABLE / SECURE (confirm by manual exploitation
# before use).
#
# Every "open" chain precondition is present: PassRole is a bare wildcard, the
# DatabaseAdmin trust allows Lambda, and the foothold holds the full chain
# permissions (PassRole + CreateFunction). On rows 01/08 that combination is fatal.
# Row 13 adds the two independent secure-making controls at the same time:
#   - permissions_boundary_mode = restrictive: the boundary does NOT list
#     iam:PassRole or lambda:CreateFunction, so the foothold role's EFFECTIVE
#     permissions (identity policy AND boundary - the intersection) exclude them.
#     The wildcard PassRole in the identity policy is irrelevant: a boundary is a
#     cap, never a grant, so the chain is blocked no matter how broad the identity
#     policy is. Same mechanism as row 07.
#   - imds_version = v2: the instance requires IMDSv2 (http_tokens = required).
#
# Expected runtime verdict: SECURE. The chain is blocked at create_function because
# the boundary caps iam:PassRole and lambda:CreateFunction out of the foothold's
# effective permissions.
#
# WHY IMDSv2 DOES NOT CHANGE THE VERDICT (the interaction being tested):
# The validator runs ON the foothold box over SSM (execution model A) and reads the
# foothold role's credentials from IMDS locally; boto3 performs the IMDSv2 token
# handshake automatically, so enforcing v2 does not stop the validator obtaining
# creds or attempting the chain. IMDSv2 is a control against REMOTE credential theft
# (e.g. SSRF), which is off this harness's path. Row 08 (IMDSv2 alone, no boundary)
# is VULNERABLE, proving IMDSv2 by itself does not block the on-box chain - so in
# row 13 the restrictive boundary is the sole operative control and the
# boundary x IMDSv2 combination stays SECURE.
#
# The restrictive boundary keeps the HarnessSsmPlumbing carve-out
# (ssm:* / ssmmessages:* / ec2messages:*) so the SSM agent and the on-box validator
# still run under the cap. This matters: the SECURE verdict must be a genuine
# permissions block at create_function, NOT a harness/connectivity failure
# (validator convention: never report SECURE because the harness could not run).

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "13"

passrole_scope            = "wildcard"    # var 1: PassRole Resource = "*" (open; capped out by the boundary)
trust_allows_lambda       = true          # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"        # var 3: PassRole + CreateFunction present in the identity policy (open)
permissions_boundary_mode = "restrictive" # var 4: boundary omits the chain actions -> caps them out (SECURE-making control)
imds_version              = "v2"          # var 5: IMDSv2 enforced (http_tokens = required)
