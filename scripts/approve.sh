#!/usr/bin/env bash
# Show and approve the signed set that mgmtd holds for a cell: mise run approve -- show|sign|pending.
#
#   show    --target <cell>
#       Print what a person approves: approverctl show on the pending set. The class base is the set that the cell applied last
#       (mgmt -- bundle get). Without an applied set every component counts as changed.
#   sign    --target <cell> [--as <id>] [--yes] [--print-only]
#       Show the pending set, then ask on the terminal for a yes. --yes skips the question, and a call with no terminal needs it. Then
#       the read command of the secret manager pipes the seed of the approver into approverctl sign, and the script posts the
#       signature with mgmt -- bundle approve. The approver is --as, or POC_APPROVER. The script refuses the author of the set.
#       --print-only prints {"keyid","sig"} and posts nothing. For the author it only prints a note on standard error, because the
#       approval then counts for nothing, and the tests use that signature.
#   pending [--target <cell>]...
#       Print one JSON line for each cell: the pending set without its envelope, or pending:false.
#
# Settings in .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD and POC_APPROVER. The seed moves only through pipes
# between the read command and approverctl. No file, shell variable, argument or log line holds it, and no error line holds the
# output of the read command. The files in build/approvers hold public data only.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/approver-seed.sh"
source "$ROOT/scripts/approver-lib.sh"
cd "$ROOT"

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; }

fail() { json_fail approve "$@"; }

# target_valid <cell> fails unless the target is a cluster with role cell, the only role that takes approvals.
target_valid() {
  [[ "$1" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && -f "$ROOT/cells/$1.env" ]] || fail "unknown cluster '$1'"
  [[ "$(bundle_role_of "$1")" == cell ]] || fail "$1 has no approvals. Only a cell takes them"
}

# fetch_pending <cell> sets PENDING to the pending set of mgmtd as JSON, or fails.
fetch_pending() {
  local out
  out="$(mise run mgmt -- bundle pending --target "$1")" \
    || fail "mgmtd has no pending set for $1, or did not answer: $(printf '%s' "$out" | jq -r '.error // empty' 2>/dev/null || true). Publish first: mise run bundle -- publish --target $1"
  printf '%s' "$out" | jq -e '.envelope' >/dev/null 2>&1 || fail "the answer of mgmtd for $1 holds no envelope"
  PENDING="$out"
}

# prepare_files <cell> writes the pending envelope and the class base to $WORK.
prepare_files() {
  local got
  printf '%s' "$PENDING" | jq -c '.envelope' >"$WORK/set.env" || fail "could not write the pending envelope"
  # The base is the last set that the cell applied. A set with another outcome, or no set, gives an empty base.
  if got="$(mise run mgmt -- bundle get --target "$1")"; then
    printf '%s' "$got" | jq -c 'if (.result.outcome // "") == "applied" or (.result.outcome // "") == "already_applied"
      then (.components | map({key: .name, value: .digest}) | from_entries) else {} end' >"$WORK/base.json" || printf '{}\n' >"$WORK/base.json"
  else
    printf '{}\n' >"$WORK/base.json"
  fi
}

cmd_show() {
  local target=""
  while (($#)); do
    case "$1" in
      --target) target="${2:-}"; shift 2 || fail "--target needs a value" ;;
      *) fail "usage: approve.sh show --target <cell>" ;;
    esac
  done
  [[ -n "$target" ]] || fail "show needs --target"
  target_valid "$target"
  fetch_pending "$target"
  make_work
  prepare_files "$target"
  mise run approverctl -- show --envelope "$WORK/set.env" --base "$WORK/base.json" || fail "approverctl could not show the pending set of $target"
}

cmd_sign() {
  local target="" as="" yes=0 print_only=0 id name author answer sig sigb64 reply
  while (($#)); do
    case "$1" in
      --target) target="${2:-}"; shift 2 || fail "--target needs a value" ;;
      --as) as="${2:-}"; shift 2 || fail "--as needs a value" ;;
      --yes) yes=1; shift ;;
      --print-only) print_only=1; shift ;;
      *) fail "usage: approve.sh sign --target <cell> [--as <id>] [--yes] [--print-only]" ;;
    esac
  done
  [[ -n "$target" ]] || fail "sign needs --target"
  target_valid "$target"
  if [[ -z "$as" ]]; then
    load_local_settings POC_APPROVER
    as="${POC_APPROVER:-}"
  fi
  [[ -n "$as" ]] || fail "sign needs --as <id>, or POC_APPROVER in .envrc.local"
  id_valid "$as" || fail "the approver '$as' is not a valid ID"
  id="$as"
  name="$(env_value "$id" NAME)"
  [[ -n "$name" ]] || fail "build/approvers/keys.env holds no key of $id. Create one with: mise run approver:create-key -- --id $id --role <role>"
  need_settings POC_SECRET_READ_CMD
  fetch_pending "$target"
  author="$(printf '%s' "$PENDING" | jq -r '.author // ""')"
  if [[ "$id" == "$author" ]]; then
    if ((print_only)); then
      log "note: $id is the author of the set of $target, so mgmtd and celld refuse this approval. --print-only posts nothing"
    else
      fail "$id is the author of the set of $target, and an author never approves its own set. Approve as another approver: mise run approve -- sign --target $target --as <id>"
    fi
  fi
  make_work
  prepare_files "$target"
  mise run approverctl -- show --envelope "$WORK/set.env" --base "$WORK/base.json" >&2 || fail "approverctl could not show the pending set of $target"
  if ((!yes)); then
    [[ -t 0 ]] || fail "no terminal to ask for a yes, so nothing was signed. Run it again with --yes"
    read -r -p "Approve this set of $target as $id? [y/N] " reply >&2 || reply=""
    [[ "$reply" == y || "$reply" == yes ]] || fail "not approved, so nothing was signed"
  fi
  sig="$(approver_seed_sign "$name" sign --id "$id" --envelope "$WORK/set.env")" \
    || fail "the secret read of the remote key $name and approverctl sign failed ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true))"
  sigb64="$(printf '%s' "$sig" | jq -er '.sig')" || fail "approverctl made no signature"
  if ((print_only)); then
    printf '%s\n' "$sig"
    return 0
  fi
  # The signature goes on standard input as standard base64.
  answer="$(printf '%s' "$sigb64" | mise run mgmt -- bundle approve --target "$target" --id "$id")" \
    || fail "mgmtd refused the approval of $id for $target: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true)"
  printf '%s\n' "$answer"
}

cmd_pending() {
  local targets=() t out
  while (($#)); do
    case "$1" in
      --target) targets+=("${2:-}"); shift 2 || fail "--target needs a value" ;;
      *) fail "usage: approve.sh pending [--target <cell>]..." ;;
    esac
  done
  if ((${#targets[@]} == 0)); then
    for t in $(sed -n 's/^SPIRE_AGENT_CELLS="\(.*\)"$/\1/p' "$ROOT/cells/dev-cp.env"); do targets+=("$t"); done
  fi
  for t in ${targets[@]+"${targets[@]}"}; do
    target_valid "$t"
    if out="$(mise run mgmt -- bundle pending --target "$t")"; then
      printf '%s' "$out" | jq -c 'del(.envelope)'
    elif [[ "$out" == *no_pending* ]]; then
      jq -nc --arg t "$t" '{target: $t, pending: false}'
    else
      fail "mgmtd did not answer for $t: $(printf '%s' "$out" | jq -r '.error // empty' 2>/dev/null || true)"
    fi
  done
}

case "${1:-}" in
  show) shift; cmd_show "$@" ;;
  sign) shift; cmd_sign "$@" ;;
  pending) shift; cmd_pending "$@" ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
