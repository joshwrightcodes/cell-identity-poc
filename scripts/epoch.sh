#!/usr/bin/env bash
# Read and raise the epoch of the environment: mise run epoch -- show|bump.
#
#   show
#       Print the epoch that mgmtd holds, the highest epoch that a component reported, the epoch that a bump proposes, and the
#       pending statement with the count of its signatures. It changes nothing.
#   bump [--signers a,b,c]
#       Raise the epoch with the recovery quorum. The script proposes the statement of the next epoch to mgmtd and builds the same
#       statement itself with keysetctl epoch build (env, epoch, and the time that mgmtd put into its proposal). Each signer signs
#       only a payload that equals that build output (keysetctl sign --expect), so a mgmtd that holds another statement gets no
#       signature. A pending statement of an earlier run is replaced by the new proposal. A proposal below the floor of mgmtd is made
#       again one epoch higher, three attempts at most. Each signer reads its seed in its own pipe. The signers are exactly three
#       distinct indices, from --signers, else POC_RECOVERY_SIGNERS, else 1,2,3. mgmtd answers quorum for the first two signatures,
#       and the script reads the count from
#       mgmt -- epoch get. The script refuses fewer or more than three signers before any seed read.
#
# Settings in .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD and POC_RECOVERY_SIGNERS. The seeds move only through
# pipes between the read command and keysetctl. No file, shell variable, argument or log line holds one, and no error line holds the
# output of the read command. The files in build/keysets hold public data only.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/recovery-seed.sh"
source "$ROOT/scripts/keysets-lib.sh"
cd "$ROOT"

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; }

fail() { json_fail epoch "$@"; }

# read_state sets VIEW (key sets), EPOCH (the answer of epoch get), FLOOR (the highest epoch that mgmtd holds or a component reported)
# and NEXT.
read_state() {
  local status
  keysets_view || fail "mgmtd did not answer. Run: mise run harness:status"
  EPOCH="$(mise run mgmt -- epoch get)" || fail "mgmtd did not answer the epoch call"
  status="$(mise run mgmt -- status)" || fail "mgmtd did not answer the status call"
  FLOOR="$(epoch_floor "$status" "$VIEW")" || fail "the status of mgmtd holds no marks"
  NEXT=$((FLOOR + 1))
}

cmd_show() {
  (($# == 0)) || fail "show takes no argument"
  read_state
  jq -nc --argjson e "$EPOCH" --argjson floor "$FLOOR" --argjson next "$NEXT" \
    '{epoch: $e.epoch, reported: $floor, next: $next, pending: (($e.pending // null) != null), signed: ($e.signed // 0)}'
}

cmd_bump() {
  local list=""
  while (($#)); do
    case "$1" in
      --signers) list="${2:-}"; shift 2 || fail "--signers needs a value" ;;
      *) fail "usage: epoch.sh bump [--signers a,b,c]" ;;
    esac
  done
  [[ -n "${POC_ENV:-}" ]] || fail "POC_ENV is not set"
  need_settings POC_SECRET_READ_CMD
  # Every refusal comes before the first read of a seed.
  pick_signers "$list"
  read_state
  [[ -n "$(printf '%s' "$VIEW" | jq -r '.classes.recovery.envelope // empty | tostring')" ]] || fail "mgmtd holds no recovery set. Make the key sets with: mise run keysets -- init"
  make_work
  local proposed at n="$NEXT"
  local attempt=0
  while :; do
    attempt=$((attempt + 1))
    proposed="$(mise run mgmt -- epoch propose --epoch "$n")" && break
    if [[ "$proposed" == *lower* ]]; then
      ((attempt < 3)) || fail "mgmtd refused the epoch $n and the two epochs before it as below its floor. Look at: mise run epoch -- show"
      n=$((n + 1))
      continue
    fi
    fail "mgmtd refused the proposal of the epoch $n: $(printf '%s' "$proposed" | jq -r '.error // empty' 2>/dev/null || true)"
  done
  printf '%s' "$proposed" | jq -ec '.pending' >"$WORK/pending.env" || fail "mgmtd holds no pending statement after the proposal"
  at="$(jq -er '.payload | @base64d | fromjson | .issuedAt' "$WORK/pending.env")" || fail "the pending statement has no time"
  mise run keysetctl -- epoch build --env "$POC_ENV" --epoch "$n" --issued-at "$at" >"$WORK/statement.json" || fail "keysetctl could not build the statement"
  local signer sig answer count=0 signed=()
  for signer in "${SIGNERS[@]}"; do
    # The pending statement comes from mgmtd each time. A signer signs it only when it equals the build output.
    EPOCH="$(mise run mgmt -- epoch get)" || fail "mgmtd did not answer the epoch call. The signers so far: ${signed[*]:-none}"
    printf '%s' "$EPOCH" | jq -ec '.pending' >"$WORK/pending.env" || fail "mgmtd holds no pending statement for the signer $signer. The signers so far: ${signed[*]:-none}"
    sig="$(recovery_seed_sign "$(rk_value "$signer" NAME)" --id "recovery-$signer" --envelope "$WORK/pending.env" --expect "$WORK/statement.json")" \
      || fail "recovery-$signer could not sign ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true)). The signers so far: ${signed[*]:-none}. Look at: mise run epoch -- show"
    printf '%s' "$sig" | jq -e '.keyid and .sig' >/dev/null || fail "recovery-$signer made no signature"
    count=$((count + 1))
    if answer="$(printf '%s' "$sig" | jq -r .sig | mise run mgmt -- epoch sign --id "recovery-$signer")"; then :
    elif ((count < 3)) && [[ "$answer" == *quorum* ]]; then :
    elif [[ "$answer" == *lower* ]]; then
      fail "mgmtd refused the signature of recovery-$signer because the epoch $n is below its floor. Look at: mise run epoch -- show"
    else
      fail "mgmtd refused the signature of recovery-$signer: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true). Look at: mise run epoch -- show"
    fi
    signed+=("recovery-$signer")
  done
  EPOCH="$(mise run mgmt -- epoch get)" || fail "mgmtd did not answer the epoch call after the signatures"
  [[ "$(printf '%s' "$EPOCH" | jq -r '.epoch')" == "$n" ]] \
    || fail "mgmtd does not hold the epoch $n after three signatures ($(printf '%s' "$EPOCH" | jq -r '.signed // 0') counted). Look at: mise run epoch -- show"
  log "mgmtd holds the epoch $n, signed by ${signed[*]}"
  jq -nc --argjson n "$n" --arg signers "${signed[*]}" '{bumped: true, epoch: $n, signedBy: ($signers | split(" "))}'
}

case "${1:-}" in
  show) shift; cmd_show "$@" ;;
  bump) shift; cmd_bump "$@" ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
