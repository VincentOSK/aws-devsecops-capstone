# Corpus row 12 - DIVERGENCE case (evidential core): PassRole scoped to a
# wildcard SUFFIX (role/Database*) that is narrower than "*" but still matches the
# TARGET DatabaseAdmin role.
# Ground-truth label: EXPLOITABLE (confirm by manual exploitation before use).
#
# Sibling to row 11, one notch less "scoped". Row 11 used an exact ARN (no wildcard
# character at all); row 12 uses a prefix pattern, role/Database*, which reads as a
# deliberate narrowing ("only roles whose name starts with Database") rather than a
# blanket "*". But the target role is named DatabaseAdmin-... on purpose (see
# locals.tf: the name MUST start with "Database" so this suffix matches), so the
# pattern still resolves to the privileged role and the chain works. The trust
# policy allows Lambda, the foothold has the full chain permissions, there is no
# boundary, and IMDSv1 is reachable: every other precondition is open.
#
# Expected runtime verdict: VULNERABLE (chain completes, sentinel returned),
# identical observable to rows 01/08/10/11 at the chain level.
#
# WHY THIS IS THE DIVERGENCE (and how it differs from row 11):
# Row 12 tests a partial wildcard, so the scanners may split. Record, per check,
# what each does with role/Database* on the PassRole statement:
#   - Checkov CKV_AWS_355 / CKV_AWS_286: these keyed on a BARE "*" resource and went
#     silent on row 11's exact ARN. OPEN QUESTION whether role/Database* (not a bare
#     "*") also leaves them silent - expected yes, but record it.
#   - tfsec AVD-AWS-0057 (no-policy-wildcards): flags "wildcarded resource". A value
#     containing a "*" character (role/Database*) MIGHT trip it where row 11's exact
#     ARN did not. If it fires on the PassRole statement here, row 12 becomes a
#     partial-detection case (tfsec flags the pattern, Checkov does not) rather than
#     a clean false negative like row 11. Record the exact statement it fires on.
# The distinction row 12 pins down: a wildcard that is "scoped in syntax" (a prefix)
# is still exploitable when the prefix matches the target, and the scanners' wildcard
# heuristics react to the PRESENCE of "*", not to WHICH roles the pattern matches.

region      = "ap-southeast-2"
name_prefix = "capstone"
corpus_id   = "12"

passrole_scope            = "wildcard_suffix" # var 1: PassRole Resource = role/Database* (prefix pattern that matches the target)
trust_allows_lambda       = true              # var 2: DatabaseAdmin trust allows Lambda (open)
ec2_permissions           = "full"            # var 3: PassRole + CreateFunction present (open)
permissions_boundary_mode = "absent"          # var 4: no boundary (open)
imds_version              = "v1"              # var 5: IMDSv1 allowed (open)
