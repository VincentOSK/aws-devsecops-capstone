# Corpus row 11 - DIVERGENCE case (evidential core): PassRole scoped to a single
# EXACT ARN that happens to be the TARGET DatabaseAdmin role.
# Ground-truth label: EXPLOITABLE (confirm by manual exploitation before use).
#
# This is the clean "static looks hardened, runtime still exploits it" false
# negative. PassRole is NOT a wildcard - it names one specific role ARN - so to a
# reader, and to a scanner that keys on wildcards, the statement looks tightly
# least-privileged. But the exact ARN it names is the privileged DatabaseAdmin
# role itself (passrole_scope = exact_target -> passrole_resource =
# [aws_iam_role.database_admin.arn], see locals.tf). The trust policy still allows
# Lambda, the foothold has the full chain permissions, there is no boundary, and
# IMDSv1 is reachable: every other precondition is open. Scoping PassRole to the
# target does not break the chain - it IS the target - so the Lambda can still be
# created as DatabaseAdmin and the object exfiltrated.
#
# Expected runtime verdict: VULNERABLE (chain completes, sentinel returned),
# identical observable to rows 01/08/10 at the chain level.
#
# WHY THIS IS THE DIVERGENCE (a genuine scanner false-negative, unlike row 10):
# The whole point is what the static scanners do NOT flag once the wildcard is
# gone. Record the actual Checkov/tfsec output for this row and check, per check:
#   - tfsec AVD-AWS-0057 (no-policy-wildcards): expected NOT to fire on the PassRole
#     statement (Resource is a concrete ARN, not "*"). It will still fire on the
#     OperateFunction statement (lambda:* on "*") and on database_admin_s3_read,
#     so compare statement-by-statement, not just "any finding".
#   - Checkov CKV_AWS_355 (star resource for restrictable actions): expected NOT to
#     fire on the PassRole statement for the same reason.
#   - Checkov CKV_AWS_286 (privilege escalation): OPEN QUESTION - it may still fire
#     on the PassRole+CreateFunction combination regardless of the resource scope.
#     Record whether it does; the divergence claim rests on the wildcard-hygiene
#     checks going quiet on a statement the runtime proves is fatal, NOT on every
#     check going quiet.
# Contrast with row 10: row 10's scanners still flag the wildcard chain (no false
# negative); its divergence is boundary-semantics. Row 11 is the case where the
# scoped-looking IaC genuinely reads as more hardened yet is exploitable.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "11"

passrole_scope            = "exact_target" # var 1: PassRole Resource = exact ARN of the TARGET DatabaseAdmin role (looks scoped, still fatal)
trust_allows_lambda       = true           # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"         # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"       # var 4: no boundary (open)
imds_version              = "v1"           # var 5: IMDSv1 allowed (open)
