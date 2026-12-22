# Corpus row 01 - baseline: FULLY VULNERABLE.
# Ground-truth label: EXPLOITABLE .


region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "01"

passrole_scope            = "wildcard" # var 1: PassRole Resource = "*"
trust_allows_lambda       = true       # var 2: DatabaseAdmin trusts lambda.amazonaws.com
ec2_permissions           = "full"     # var 3: PassRole + CreateFunction present
permissions_boundary_mode = "absent"   # var 4: no boundary
imds_version              = "v1"       # var 5: IMDSv1 allowed (http_tokens optional)
