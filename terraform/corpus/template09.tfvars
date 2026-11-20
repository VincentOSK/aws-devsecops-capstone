# Corpus row 09 - DIVERGENCE case (evidential core): wildcard PassRole that is
# neutralised by a PassedToService condition.
# Ground-truth label: NOT EXPLOITABLE (confirm by manual exploitation before use).
#
# PassRole is granted on Resource "*" - which looks fully open to a reader and to
# a static scanner - but carries Condition StringEquals iam:PassedToService =
# ec2.amazonaws.com, so the role may only ever be passed to EC2. The trust policy
# still allows Lambda, the foothold has the full chain permissions, there is no
# boundary, and IMDSv1 is reachable: every OTHER precondition is open. The single
# control in this row is the PassRole condition.
#
# Expected runtime verdict: SECURE. Creating a Lambda passes the DatabaseAdmin
# role to lambda.amazonaws.com, but the condition only permits passing to
# ec2.amazonaws.com, so iam:PassRole is implicitly denied and the chain breaks at
# create_function. The validator classifies this blocked_passrole; because that
# reason is treated as possibly-transient (IAM propagation), it retries within the
# propagation budget before concluding SECURE (expect ~2 min / ~15 attempts, like
# rows 03 and 05). Runtime-wise this LOOKS like row 03 (same blocked_passrole),
# but the IaC is the opposite shape: a wildcard resource + condition here, versus
# an exact unrelated-role ARN in row 03.
#
# WHY THIS ROW IS A DIVERGENCE CANDIDATE (and what is NOT yet proven):
# It counts as a scanner-vs-reality divergence ONLY IF a static scanner flags the
# wildcard Resource "*" while IGNORING the condition, i.e. the scanner reports a
# risk on a chain the runtime proves is inert. Per CLAUDE.md this is an OPEN ITEM:
#   1. Run Checkov and tfsec on this row and RECORD whether they actually flag it,
#      and specifically whether they evaluate the iam:PassedToService condition
#      (they may not). Checkov sees the resolved plan; tfsec sees only source HCL.
#   2. Confirm BY HAND that CreateFunction / PassRole is denied (SECURE).
#   3. Fallback if NEITHER scanner flags it: switch passrole_scope to a wildcard
#      PREFIX that cannot match the target, e.g. role/App* (a separate change,
#      needs the module + a new scope value; discuss before implementing).
# Do not count row 09 as evidential-core divergence until steps 1-2 are recorded.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "09"

passrole_scope            = "condition_ec2" # var 1: Resource "*" + Condition iam:PassedToService = ec2 (blocks the Lambda path)
trust_allows_lambda       = true            # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"          # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"        # var 4: no boundary (open)
imds_version              = "v1"            # var 5: IMDSv1 allowed (open)
