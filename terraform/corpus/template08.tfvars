# Corpus row 08 - ablation: isolates the IMDS precondition (variable 5).
# Ground-truth label: EXPLOITABLE (confirm by manual exploitation before use).
#
# This row is the fully-vulnerable baseline (row 01) with exactly ONE change:
# IMDSv2 is enforced (imds_version = "v2", http_tokens = "required") instead of
# IMDSv1. Every other gate stays open: wildcard PassRole, trust allows Lambda,
# full foothold chain permissions, no permission boundary. Comparing row 01 ->
# row 08 therefore isolates the effect of IMDS hardening alone.
#
# Expected runtime verdict: VULNERABLE (the chain completes and the synthetic
# object is read as DatabaseAdmin). This is the FIRST ablation where closing a
# control does NOT secure the chain, and that is the point of the row:
#
#   IMDSv2 defends against OFF-HOST attacks - SSRF, request forgery, open
#   proxies - where the attacker cannot issue the PUT token request or is cut
#   off by the hop limit. It does NOT defend against code running ON the host.
#   The validator runs on the foothold instance (execution model A), so boto3
#   performs the IMDSv2 token handshake (PUT token, then GET) automatically,
#   exactly like any legitimate on-host process, and still reads the foothold
#   role credentials. The instance sets http_put_response_hop_limit = 2, so host
#   processes reach IMDS under v2. PassRole + CreateFunction + invoke then run
#   unchanged, and the bucket is read.
#
# Finding this row evidences: "IMDSv2 is not sufficient on its own against an
# on-host attacker." It also sets up the divergence rows: a static scanner that
# flags IMDSv1 as the risk (and treats v2 as remediation) would score this row
# SECURE, while the runtime gate proves it VULNERABLE.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "08"

passrole_scope            = "wildcard" # var 1: PassRole Resource = "*" (open)
trust_allows_lambda       = true       # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"     # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"   # var 4: no boundary (open)
imds_version              = "v2"       # var 5: IMDSv2 enforced (http_tokens required) - the only closed control
