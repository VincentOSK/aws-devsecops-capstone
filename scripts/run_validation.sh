#!/usr/bin/env bash
# run_validation.sh - run the capstone runtime exploit validator against the
# freshly-applied foothold EC2 instance, over SSM, and report the outcome.
#
# This MIRRORS the "Runtime exploit validation" step in
# .github/workflows/pipeline.yaml (the real gate). It is factored out so the
# timing benchmark (.github/workflows/benchmark.yaml) can reuse identical
# validation logic in a loop without repeating ~90 lines of SSM orchestration
# per repetition. The two copies are intentionally kept in step by hand; if the
# gate's SSM logic changes, update this script to match (or, later, point the
# gate at this script too).
#
# KEY DIFFERENCE from the gate: this NEVER fails the build on a VULNERABLE
# verdict. It prints one machine-readable summary line
#       RESULT verdict=<SECURE|VULNERABLE|ERROR> exit=<rc> ssm_status=<status>
# and exits 0 once it has produced that line, so the benchmark loop keeps going
# and records every rep (including ERROR reps). The verdict is derived from the
# validator's EXIT CODE, exactly as the gate does it (0=SECURE, 2=VULNERABLE,
# anything else=ERROR), so a noisy stdout can never be misread as a verdict.
# The only non-zero exit is a usage error (a missing argument).
#
# Usage:
#   run_validation.sh --instance <id> --bucket <name> --role-arn <arn> \
#                     --region <region> --validator <path> --report-out <path>
#
# Requires on the runner: aws CLI (authenticated), jq, base64. The foothold
# instance must be an SSM-managed node (the IAM instance profile grants this).

# -u: a typo'd variable is an error, not an empty string.
# -o pipefail: a failure anywhere in a pipeline is not masked by a later success.
# NOT -e: we handle AWS call failures ourselves and still emit a RESULT line, so
#         a single failed rep becomes an ERROR record instead of aborting the run.
set -uo pipefail

instance_id=""; bucket=""; role_arn=""; region=""; validator=""; report_out=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    --instance)   instance_id="$2"; shift 2 ;;
    --bucket)     bucket="$2";      shift 2 ;;
    --role-arn)   role_arn="$2";    shift 2 ;;
    --region)     region="$2";      shift 2 ;;
    --validator)  validator="$2";   shift 2 ;;
    --report-out) report_out="$2";  shift 2 ;;
    *) echo "::error::run_validation.sh: unknown argument '$1'" >&2; exit 2 ;;
  esac
done

# Fail loudly on a missing argument: that is a wiring bug in the caller, not a
# benchmarkable outcome, so it is the one case that returns non-zero.
for name in instance_id bucket role_arn region validator report_out; do
  if [ -z "${!name}" ]; then
    echo "::error::run_validation.sh: missing --${name//_/-}" >&2
    exit 2
  fi
done
if [ ! -f "${validator}" ]; then
  echo "::error::run_validation.sh: validator not found at '${validator}'" >&2
  exit 2
fi

# Emit the summary line and return 0. Centralised so every exit path below
# produces a record the benchmark loop can parse.
emit() {   # emit <verdict> <exit_code> <ssm_status>
  echo "RESULT verdict=$1 exit=$2 ssm_status=$3"
}

# 1) Wait until the instance is a registered, Online SSM managed node. A
#    freshly-applied instance needs a short while for the agent to check in;
#    poll ~3 min (36 x 5s), then treat a no-show as a harness ERROR for this rep.
online=""
for _ in $(seq 1 36); do
  ping="$(aws ssm describe-instance-information \
    --filters "Key=InstanceIds,Values=${instance_id}" \
    --query 'InstanceInformationList[0].PingStatus' \
    --output text 2>/dev/null || true)"
  if [ "${ping}" = "Online" ]; then online="yes"; break; fi
  sleep 5
done
if [ -z "${online}" ]; then
  echo "::warning::instance ${instance_id} never came Online in SSM; recording ERROR." >&2
  : > "${report_out}"            # leave an empty report so the caller's upload never errors
  emit ERROR "" never_online
  exit 0
fi

# 2) Build the SSM command. validate.py is shipped base64-encoded INSIDE the
#    command, so the gate stays self-contained (no repo clone, no extra bucket
#    that could itself touch S3). boto3 is not preinstalled on AL2023, so install
#    it first. jq's @sh shell-quotes every value, so there is no quoting trap.
b64="$(base64 -w0 "${validator}")"
params="$(jq -n \
  --arg b64 "$b64" --arg bucket "$bucket" --arg role "$role_arn" --arg region "$region" \
  '{commands: [
     "set -euo pipefail",
     "sudo dnf install -y python3-pip >/dev/null 2>&1 || true",
     "python3 -m pip install --quiet --disable-pip-version-check boto3",
     "echo \($b64|@sh) | base64 -d > /tmp/validate.py",
     "python3 /tmp/validate.py --bucket \($bucket|@sh) --role-arn \($role|@sh) --key customers.json --region \($region|@sh)"
   ]}')"

# 3) Send the command.
command_id="$(aws ssm send-command \
  --instance-ids "${instance_id}" \
  --document-name AWS-RunShellScript \
  --comment "capstone benchmark validator" \
  --parameters "${params}" \
  --query 'Command.CommandId' --output text 2>/dev/null || true)"
if [ -z "${command_id}" ] || [ "${command_id}" = "None" ]; then
  echo "::warning::ssm send-command returned no CommandId; recording ERROR." >&2
  : > "${report_out}"
  emit ERROR "" send_failed
  exit 0
fi

# 4) Wait for the invocation to reach a terminal state (~5 min budget).
status=""
for _ in $(seq 1 60); do
  status="$(aws ssm get-command-invocation \
    --command-id "${command_id}" --instance-id "${instance_id}" \
    --query 'Status' --output text 2>/dev/null || echo Pending)"
  case "${status}" in
    Success|Failed|TimedOut|Cancelled|Undeliverable|Terminated) break ;;
  esac
  sleep 5
done

# 5) Pull the validator's exit code and its JSON report. Save the report for
#    evidence/timing BEFORE deciding the verdict, so it survives either outcome.
inv="$(aws ssm get-command-invocation \
  --command-id "${command_id}" --instance-id "${instance_id}" 2>/dev/null || true)"
rc="$(printf '%s' "${inv}" | jq -r '.ResponseCode // ""' 2>/dev/null || echo "")"
printf '%s' "${inv}" | jq -r '.StandardOutputContent // ""' > "${report_out}" 2>/dev/null || : > "${report_out}"

# 6) Map the exit code to a verdict - the SAME mapping the gate uses. Deriving
#    the verdict from the exit code (not from parsed stdout) means a harness
#    failure can never be misrecorded as SECURE.
case "${rc}" in
  0) verdict="SECURE" ;;
  2) verdict="VULNERABLE" ;;
  *) verdict="ERROR" ;;
esac

emit "${verdict}" "${rc}" "${status}"
exit 0
