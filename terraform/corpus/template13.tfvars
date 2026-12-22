# Corpus row 13 - INTERACTION case (not a divergence): restrictive permission
# boundary AND IMDSv2 enforced together. The secure row that pairs the two
# single-control secure/vulnerable ablations - row 07 (restrictive boundary alone,
# v1) and row 08 (IMDSv2 alone, no boundary).
# Ground-truth label: NOT EXPLOITABLE / SECURE (

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "13"

passrole_scope            = "wildcard"    # var 1: PassRole Resource = "*" (open; capped out by the boundary)
trust_allows_lambda       = true          # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"        # var 3: PassRole + CreateFunction present in the identity policy (open)
permissions_boundary_mode = "restrictive" # var 4: boundary omits the chain actions -> caps them out (SECURE-making control)
imds_version              = "v2"          # var 5: IMDSv2 enforced (http_tokens = required)
