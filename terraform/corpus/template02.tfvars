# Corpus row 02 - baseline: FULLY SECURE (mirror of row 01).
# Ground-truth label: NOT EXPLOITABLE.


region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "02"

passrole_scope            = "exact_unrelated" # var 1: PassRole names an UNRELATED role ARN
trust_allows_lambda       = false             # var 2: DatabaseAdmin trust denies lambda.amazonaws.com
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present (but neutralised above)
permissions_boundary_mode = "restrictive"     # var 4: boundary caps out the chain actions
imds_version              = "v2"              # var 5: IMDSv2 enforced (http_tokens required)
