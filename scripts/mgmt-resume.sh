#!/usr/bin/env bash
# Bring mgmtd back after a restore of its state: mise run mgmt:resume [-- --signers a,b,c] [--wait <seconds>].
#
# A restored mgmtd stays behind: it signs nothing while a component reports a mark above its state. The script runs these steps in
# order, and each step is safe to run again. When mgmtd holds no recovery set (an empty state after reset-state), a keysets restore runs
# before step 1, because the epoch bump needs that set:
#   1. epoch bump       The recovery quorum raises the epoch above every reported epoch. The epoch calls need a report since the
#                       start from envd and from every bound cell, so the script repeats the step until those reports arrive.
#   2. keysets restore  The key sets come back from build/keysets or from a cell, link by link.
#   3. approvers restore The approver directory comes back from build/approvers or from a cell.
#   4. mgmt-key         When the key of mgmtd is outside the held mgmt-keys set, the recovery quorum adds it.
#   5. wait             The script polls mgmt -- status until it shows behind:false, or until the wait ends (default 600 seconds,
#                       or POC_RESUME_WAIT). It prints the marks that are still behind when the wait ends.
# The revocations that envd holds merge into mgmtd at the epoch bump, so a restore never goes back past a revocation.
#
# The three signers are --signers, else POC_RECOVERY_SIGNERS, else 1,2,3. Each seed moves only through pipes in the scripts that
# this script calls, and this script reads no seed.
export CELL=management
source "$(dirname "$0")/lib.sh"
cd "$ROOT"

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; }

fail() { json_fail mgmt-resume "$@"; }

signers=""
wait_s="${POC_RESUME_WAIT:-600}"
poll_s="${POC_RESUME_POLL:-5}"
while (($#)); do
  case "$1" in
    --signers) signers="${2:-}"; shift 2 || fail "--signers needs a value" ;;
    --wait) wait_s="${2:-}"; shift 2 || fail "--wait needs a value" ;;
    help | -h | --help) usage; exit 0 ;;
    *) fail "usage: mgmt-resume.sh [--signers a,b,c] [--wait <seconds>]" ;;
  esac
done
[[ "$wait_s" =~ ^[0-9]+$ && "$poll_s" =~ ^[0-9]+$ ]] || fail "the wait and the poll are whole numbers of seconds"
signer_args=()
[[ -z "$signers" ]] || signer_args=(--signers "$signers")

# step <name> <command...> runs one step and fails with its last output line when it fails.
step() {
  local name="$1" out
  shift
  log "resume: $name"
  out="$("$@")" || fail "the step $name failed: $(printf '%s' "$out" | tail -n 1 | jq -r '.error // .' 2>/dev/null || true). Run it again after the fix: mise run mgmt:resume"
  printf '%s\n' "$out" >&2
}

# bump repeats the epoch bump while mgmtd waits for the first reports. Any other failure ends the step.
bump() {
  local deadline=$((SECONDS + wait_s)) out
  while true; do
    if out="$(mise run epoch -- bump ${signer_args[@]+"${signer_args[@]}"})"; then
      printf '%s\n' "$out"
      return 0
    fi
    if [[ "$out" == *no_report_since_start* ]] && ((SECONDS < deadline)); then
      log "resume: mgmtd waits for the first reports of envd and the cells"
      sleep "$poll_s"
      continue
    fi
    printf '%s\n' "$out"
    return 1
  done
}

held_recovery="$(mise run mgmt -- keysets get)" || fail "mgmtd did not answer the keysets call"
if ! printf '%s' "$held_recovery" | jq -e '(.classes.recovery.envelope // empty) != null' >/dev/null 2>&1; then
  log "resume: mgmtd holds no recovery set, so the key sets come back before the epoch bump"
  step "keysets restore before the epoch bump" mise run keysets -- restore
fi
step "epoch bump" bump
step "keysets restore" mise run keysets -- restore
step "approvers restore" mise run approvers -- restore
step "mgmt-key" mise run keysets -- mgmt-key ${signer_args[@]+"${signer_args[@]}"}

deadline=$((SECONDS + wait_s))
while true; do
  status="$(mise run mgmt -- status)" || fail "mgmtd did not answer the status call"
  if [[ "$(printf '%s' "$status" | jq -r '.behind')" == false ]]; then
    log "mgmtd is not behind"
    jq -nc '{resumed: true, behind: false}'
    exit 0
  fi
  if ((SECONDS >= deadline)); then
    fail "mgmtd is still behind after $wait_s seconds. The marks above its state are in the field marks. Look at: mise run mgmt -- status" \
      "marks:=$(printf '%s' "$status" | jq -c '[.marks[]? | select(.held != .reported)]' 2>/dev/null || echo '[]')"
  fi
  sleep "$poll_s"
done
