# Corpus row 14 - CONTROL case (isolates the IMDS variable at the secure end):
# the fully-secure baseline (row 02) with IMDS flipped from v2 to v1, everything
# else identical. Pairs with row 02 the way row 08 pairs with row 01.
# Ground-truth label: NOT EXPLOITABLE / SECURE 

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "14"

passrole_scope            = "exact_unrelated" # var 1: PassRole scoped to an UNRELATED decoy role ARN (cannot pass DatabaseAdmin)
trust_allows_lambda       = false             # var 2: DatabaseAdmin trust does NOT allow Lambda
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present in the identity policy (open)
permissions_boundary_mode = "restrictive"     # var 4: boundary omits the chain actions -> caps them out
imds_version              = "v1"              # var 5: IMDSv1 allowed (the ONLY change from row 02)
