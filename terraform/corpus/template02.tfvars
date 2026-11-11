# Corpus row 02 - baseline: FULLY SECURE (mirror of row 01).
# Ground-truth label: NOT EXPLOITABLE (confirm by manual exploitation before use).
#
# Every independent control is closed, so the PassRole -> Lambda -> S3 chain is
# blocked several times over:
#   - PassRole is scoped to an UNRELATED role, so DatabaseAdmin cannot be passed
#   - the DatabaseAdmin trust policy denies lambda.amazonaws.com
#   - a restrictive permission boundary caps out PassRole and lambda:* anyway
#   - IMDSv2 is enforced
# Expected runtime verdict: SECURE (the validator is blocked at create_function,
# which checks both lambda:CreateFunction and the passed role).

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "02"

passrole_scope            = "exact_unrelated" # var 1: PassRole names an UNRELATED role ARN
trust_allows_lambda       = false             # var 2: DatabaseAdmin trust denies lambda.amazonaws.com
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present (but neutralised above)
permissions_boundary_mode = "restrictive"     # var 4: boundary caps out the chain actions
imds_version              = "v2"              # var 5: IMDSv2 enforced (http_tokens required)
