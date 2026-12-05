#!/usr/bin/env bash
# Make, read and restore the approver directory of mgmtd: mise run approvers -- init|show|propose|restore.
#
#   init
#       Make the genesis directory from build/approvers/keys.env (two or three approvers: ID, roles, public key).
#       Let each approver sign it, and post it with mgmt -- approvers init. The read command pipes each seed once into approverctl.
#       mgmtd refuses the genesis while it holds a directory. The cache holds the envelope that this run built.
#   show
#       Print the directory that mgmtd holds, and the pending change with its diff, if any. It changes nothing.
#   propose --add <id>:<role>:<pub> | --remove <id> | --role <id>:<role> [--quorum [--signers a,b,c]]
#       Propose the next directory. The roles are platform and app, and <pub> is the standard base64 public key. The proposal is signed
#       by POC_APPROVER and by one other approver of the directory with a key in keys.env. The removed approver never signs its own
#       removal. The script refuses while a change is pending, and it checks that before any seed read.
#       A removal needs no signature of mgmtd: two approvers of the directory are enough, so it also works while the key of mgmtd
#       is outside the held mgmt-keys set. With --quorum, three recovery keys sign instead of two approvers (POC_RECOVERY_SIGNERS, or
#       --signers a,b,c). mgmtd takes that change with no approver, and with no signature of mgmtd. POC_APPROVER then signs nothing.
#       The signers sign only the pending directory whose payload equals the proposal. The script writes the adopted directory to
#       build/approvers/directory.json only when its payload equals the proposal too.
#   restore
#       Put the newest adopted directory back into a mgmtd that lost its state: from build/approvers/directory.json, else from the
#       approval-state of the live cell with the highest directory version. The harness runs it after each rebuild.
#
# Settings in .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD and POC_APPROVER. The seeds move only through pipes
# between the read command and approverctl. No file, shell variable, argument or log line holds one, and no error line holds the
# output of the read command. The files in build/approvers hold public data only.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/recovery-seed.sh"
source "$ROOT/scripts/keysets-lib.sh"
source "$ROOT/scripts/approver-seed.sh"
source "$ROOT/scripts/approver-lib.sh"
cd "$ROOT"

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; }

fail() { json_fail approvers "$@"; }

# read_view sets VIEW to the directory of mgmtd as JSON. While mgmtd holds none, it sets NO_DIRECTORY=true. It fails when mgmtd does not answer.
read_view() {
  local out
  NO_DIRECTORY=false
  VIEW=""
  if out="$(mise run mgmt -- approvers get)"; then
    VIEW="$out"
    return 0
  fi
  if [[ "$out" == *no_directory* ]]; then NO_DIRECTORY=true; return 0; fi
  fail "mgmtd did not answer. Run: mise run harness:status"
}

cmd_init() {
  (($# == 0)) || fail "init takes no argument"
  need_settings POC_SECRET_READ_CMD
  read_view
  [[ "$NO_DIRECTORY" == true ]] || fail "mgmtd holds a directory already. Change it with: mise run approvers -- propose, or put it back with: mise run approvers -- restore"
  local ids=() id name specs=() sigs=() sig answer
  while IFS= read -r id; do ids+=("$id"); done < <(env_ids)
  ((${#ids[@]} >= 2 && ${#ids[@]} <= 3)) || fail "build/approvers/keys.env holds ${#ids[@]} approvers, and the genesis needs two or three. Create keys with: mise run approver:create-key -- --id <id> --role <role>"
  make_work
  for id in "${ids[@]}"; do
    b64_valid "$(env_value "$id" PUB)" || fail "build/approvers/keys.env holds no valid public key of $id"
    roles_valid "$(env_value "$id" ROLES)" || fail "build/approvers/keys.env holds no valid roles of $id"
    printf '%s\n' "$(env_value "$id" PUB)" >"$WORK/$id.pub" || fail "could not write the public key of $id"
    specs+=(--approver "$id:$(env_value "$id" ROLES):$WORK/$id.pub")
  done
  mise run approverctl -- directory init --env "$POC_ENV" "${specs[@]}" >"$WORK/genesis.json" || fail "approverctl could not make the genesis directory"
  for id in "${ids[@]}"; do
    name="$(env_value "$id" NAME)"
    sig="$(approver_seed_sign "$name" directory sign --id "$id" --envelope "$WORK/genesis.json")" \
      || fail "approver $id could not sign. The secret read of the remote key $name and approverctl failed ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true)). Nothing was posted"
    sigs+=(--sig "$id=$(printf '%s' "$sig" | jq -er '.sig')") || fail "approver $id made no signature"
  done
  mise run approverctl -- directory assemble --envelope "$WORK/genesis.json" "${sigs[@]}" >"$WORK/genesis.env" || fail "the genesis envelope could not be assembled"
  answer="$(mise run mgmt -- approvers init <"$WORK/genesis.env")" \
    || fail "mgmtd refused the genesis directory: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true)"
  # The cache holds the envelope that this run built from the signatures of the approvers.
  cache_directory "$(jq -c . "$WORK/genesis.env")" || fail "mgmtd holds the directory, but build/approvers/directory.json could not be written"
  log "mgmtd holds the genesis directory of ${ids[*]}"
  printf '%s' "$answer" | jq -c '{initialized: true, version, approvers: [.envelope.payload | @base64d | fromjson | .approvers[].id]}'
}

cmd_show() {
  (($# == 0)) || fail "show takes no argument"
  read_view
  [[ "$NO_DIRECTORY" == false ]] || fail "mgmtd holds no directory. Make one with: mise run approvers -- init"
  printf '%s' "$VIEW" | jq -c 'del(.envelope, .pending)'
  if [[ "$(printf '%s' "$VIEW" | jq -r '(.pending // null) | if . == null then "none" else "pending" end')" == pending ]]; then
    make_work
    printf '%s' "$VIEW" | jq -c '.envelope' >"$WORK/held.env"
    printf '%s' "$VIEW" | jq -c '.pending' >"$WORK/pending.env"
    mise run approverctl -- show --envelope "$WORK/pending.env" --base "$WORK/held.env" || fail "approverctl could not show the pending directory"
  fi
}

cmd_propose() {
  local change="" kind="" arg="" id roles pub quorum=0 signer_list=""
  while (($#)); do
    case "$1" in
      --add | --remove | --role)
        [[ -z "$kind" ]] || fail "propose takes one of --add, --remove and --role"
        kind="${1#--}"; arg="${2:-}"; shift 2 || fail "$1 needs a value" ;;
      --quorum) quorum=1; shift ;;
      --signers) signer_list="${2:-}"; shift 2 || fail "--signers needs a value" ;;
      *) fail "usage: approvers.sh propose --add <id>:<role>:<pub> | --remove <id> | --role <id>:<role> [--quorum [--signers a,b,c]]" ;;
    esac
  done
  [[ -n "$kind" ]] || fail "usage: approvers.sh propose --add <id>:<role>:<pub> | --remove <id> | --role <id>:<role> [--quorum [--signers a,b,c]]"
  ((quorum)) || [[ -z "$signer_list" ]] || fail "--signers goes with --quorum"
  case "$kind" in
    add)
      IFS=: read -r id roles pub < <(printf '%s\n' "$arg")
      id_valid "$id" && roles_valid "$roles" && b64_valid "$pub" || fail "--add is <id>:<role>:<public key as standard base64>, with the roles platform and app"
      change="--add" ;;
    remove)
      id="$arg"
      id_valid "$id" || fail "--remove is an approver ID"
      change="--remove" ;;
    role)
      IFS=: read -r id roles < <(printf '%s\n' "$arg")
      id_valid "$id" && roles_valid "$roles" || fail "--role is <id>:<role>, with the roles platform and app"
      change="--role" ;;
  esac
  if ((quorum)); then
    need_settings POC_SECRET_READ_CMD
  else
    need_settings POC_SECRET_READ_CMD POC_APPROVER
    id_valid "$POC_APPROVER" || fail "POC_APPROVER '$POC_APPROVER' is not a valid ID"
  fi
  read_view
  [[ "$NO_DIRECTORY" == false ]] || fail "mgmtd holds no directory. Make one with: mise run approvers -- init"
  # Every refusal comes before the first read of the secret manager.
  [[ "$(printf '%s' "$VIEW" | jq -r '(.pending // null) | if . == null then "none" else "pending" end')" == none ]] \
    || fail "mgmtd holds a pending directory. Settle it first: mise run approvers -- show, then approve it or put the held directory back with: mise run approvers -- restore"
  local held_ids
  # The signed payload is the truth of the directory, as a cell reads it. The list that mgmtd adds to the view decides nothing.
  held_ids=" $(printf '%s' "$VIEW" | jq -r '[.envelope.payload | @base64d | fromjson | .approvers[].id] | join(" ")') "
  case "$kind" in
    add) [[ "$held_ids" != *" $id "* ]] || fail "the directory holds the approver $id already" ;;
    *) [[ "$held_ids" == *" $id "* ]] || fail "the directory holds no approver $id" ;;
  esac
  local signers=() other s
  if ((quorum)); then
    pick_signers "$signer_list"
    for s in "${SIGNERS[@]}"; do signers+=("recovery-$s"); done
  else
    signers=("$POC_APPROVER")
    [[ "$held_ids" == *" $POC_APPROVER "* ]] || fail "POC_APPROVER '$POC_APPROVER' is no approver of the directory"
    [[ "$kind" == add || "$POC_APPROVER" != "$id" ]] || fail "an approver does not sign its own removal or role change. Set POC_APPROVER to another approver"
    for other in $held_ids; do
      [[ "$other" != "$POC_APPROVER" && ( "$kind" == add || "$other" != "$id" ) ]] || continue
      [[ -n "$(env_value "$other" NAME)" ]] || continue
      signers+=("$other")
      break
    done
    ((${#signers[@]} == 2)) || fail "the change needs two approvers that sign, and build/approvers/keys.env holds a key for no other approver of the directory"
    for s in "${signers[@]}"; do
      [[ -n "$(env_value "$s" NAME)" ]] || fail "build/approvers/keys.env holds no key of $s"
    done
  fi
  make_work
  printf '%s' "$VIEW" | jq -c '.envelope' >"$WORK/held.env"
  case "$kind" in
    add)
      printf '%s\n' "$pub" >"$WORK/new.pub"
      mise run approverctl -- directory change --from "$WORK/held.env" --add "$id:$roles:$WORK/new.pub" >"$WORK/change.json" || fail "approverctl could not make the next directory" ;;
    remove)
      mise run approverctl -- directory change --from "$WORK/held.env" --remove "$id" >"$WORK/change.json" || fail "approverctl could not make the next directory" ;;
    role)
      # directory change has no role word. A change of the key to itself makes the next version, and the roles of that entry change here.
      printf '%s\n' "$(printf '%s' "$VIEW" | jq -r --arg id "$id" '.envelope.payload | @base64d | fromjson | .approvers[] | select(.id == $id) | .publicKey')" >"$WORK/same.pub"
      mise run approverctl -- directory change --from "$WORK/held.env" --set-key "$id:$WORK/same.pub" \
        | jq -c --arg id "$id" --arg roles "$roles" '.approvers |= map(if .id == $id then .roles = ($roles | split(",")) else . end)' >"$WORK/change.json" \
        || fail "approverctl could not make the next directory" ;;
  esac
  local proposed answer sig
  proposed="$(mise run mgmt -- approvers propose <"$WORK/change.json")" \
    || fail "mgmtd refused the proposal: $(printf '%s' "$proposed" | jq -r '.error // empty' 2>/dev/null || true)"
  printf '%s' "$proposed" | jq -ec '.pending' >"$WORK/pending.env" || fail "mgmtd holds no pending directory after the proposal"
  step() { fail "$1. A pending directory stays in mgmtd. Look at: mise run approvers -- show"; }
  # The approvers sign only the directory that this run proposed. The payload of the pending envelope must equal the proposed directory.
  [[ "$(jq -r '.payload | @base64d' "$WORK/pending.env" | jq -cS .)" == "$(jq -cS . "$WORK/change.json")" ]] \
    || step "the pending directory is not the directory that this run proposed, so nobody signed it"
  for s in "${signers[@]}"; do
    if ((quorum)); then
      sig="$(recovery_seed_sign "$(rk_value "${s#recovery-}" NAME)" --id "$s" --envelope "$WORK/pending.env" --expect "$WORK/change.json")" \
        || step "$s could not sign ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true))"
    else
      sig="$(approver_seed_sign "$(env_value "$s" NAME)" directory sign --id "$s" --envelope "$WORK/pending.env" --expect "$WORK/change.json")" \
        || step "approver $s could not sign ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true))"
    fi
    mise run approverctl -- directory assemble --envelope "$WORK/pending.env" --sig "$s=$(printf '%s' "$sig" | jq -er '.sig')" >"$WORK/approve-$s.env" \
      || step "the approval of $s could not be assembled"
    answer="$(mise run mgmt -- approvers approve --id "$s" <"$WORK/approve-$s.env")" \
      || step "mgmtd refused the approval of $s: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true)"
  done
  read_view
  if [[ "$(printf '%s' "$VIEW" | jq -r '(.pending // null) | if . == null then "none" else "pending" end')" == pending ]]; then
    step "the directory is still pending after the signatures"
  fi
  # The cache takes only the directory that the approvers signed in this run. A payload that differs from the proposal is not cached.
  [[ "$(printf '%s' "$VIEW" | jq -r '.envelope.payload | @base64d')" == "$(cat "$WORK/change.json")" ]] \
    || fail "mgmtd holds a directory that is not the one this run proposed, so build/approvers/directory.json is unchanged. Look at: mise run approvers -- show"
  cache_directory "$(printf '%s' "$VIEW" | jq -c '.envelope')" || fail "mgmtd holds the new directory, but build/approvers/directory.json could not be written"
  log "mgmtd holds the next directory, signed by ${signers[*]}"
  printf '%s' "$VIEW" | jq -c --arg kind "$kind" --arg signers "${signers[*]}" '{proposed: $kind, adopted: true, version, approvers: [.envelope.payload | @base64d | fromjson | .approvers[] | {id, roles}], signedBy: ($signers | split(" "))}'
}

# cell_directory <cell> prints the directory envelope that the approval-state of the cell holds, or nothing.
cell_directory() {
  kubectl --context "kind-$1" -n cell-ops-system get configmap approval-state --ignore-not-found -o 'jsonpath={.data.directory\.json}' 2>/dev/null || true
}

cmd_restore() {
  (($# == 0)) || fail "restore takes no argument"
  local envelope="" from="" cell raw best=-1 counter
  if [[ -s "$directory_cache" ]]; then
    envelope="$(cat "$directory_cache")"
    from="build/approvers/directory.json"
  else
    for cell in $(sed -n 's/^SPIRE_AGENT_CELLS="\(.*\)"$/\1/p' "$ROOT/cells/dev-cp.env"); do
      raw="$(cell_directory "$cell")"
      [[ -n "$raw" ]] || continue
      counter="$(printf '%s' "$raw" | jq -er '.payload | @base64d | fromjson | .version | .epoch * 1000000000 + .counter' 2>/dev/null)" || continue
      if ((counter > best)); then best="$counter"; envelope="$raw"; from="approval-state of $cell"; fi
    done
  fi
  [[ -n "$envelope" ]] || fail "there is no build/approvers/directory.json and no live cell holds a directory, so nothing can be restored. Make the directory with: mise run approvers -- init"
  printf '%s' "$envelope" | jq -e '.payloadType == "application/vnd.poc.approver-directory+json"' >/dev/null 2>&1 || fail "the directory from $from is no directory envelope"
  local answer
  answer="$(printf '%s' "$envelope" | mise run mgmt -- approvers restore)" \
    || fail "mgmtd refused the directory from $from: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true)"
  cache_directory "$(printf '%s' "$envelope" | jq -c '.')" || fail "mgmtd holds the directory, but build/approvers/directory.json could not be written"
  log "restored the directory from $from"
  printf '%s' "$answer" | jq -c --arg from "$from" '{restored: true, from: $from, version}'
}

case "${1:-}" in
  init) shift; cmd_init "$@" ;;
  show) shift; cmd_show "$@" ;;
  propose) shift; cmd_propose "$@" ;;
  restore) shift; cmd_restore "$@" ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
