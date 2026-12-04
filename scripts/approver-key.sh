#!/usr/bin/env bash
# Create, check and rotate approver keys: mise run approver:create-key -- --id <id> --role <role>, approver:check-key and
# approver:rotate-key -- --id <id> [--emergency].
#
# An approver key is an Ed25519 key that signs a pending bundle set or a pending approver directory. Its seed lives only in the
# secret manager, at the remote key <POC_APPROVER_KEY>/<id>/<UTC time yyyymmddThhmmssZ>. The seed moves only through pipes between
# the read or write command and approverctl. No file, shell variable, argument or log line holds it.
# build/approvers/keys.env holds public data for each approver: the remote key name, the SHA-256 of the public key, the standard
# base64 public key and the roles. For the approver approver-a the lines are APPROVER_APPROVER_A_NAME, _SHA256, _PUB and _ROLES. The
# script never sources the file.
#
# Settings in .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD, POC_SECRET_WRITE_CMD and POC_APPROVER_KEY.
#
# create  --id <id> --role <role>[,<role>]. The roles are platform and app. It refuses an ID that keys.env holds. keygen pipes a
#         new seed into the write command. The read command pipes it back into approverctl pub, and the two public keys must
#         match. Only then does create write keys.env. A failed write or read-back writes no cache. It prints one JSON line.
# check   The read command pipes the seed of each approver in keys.env into approverctl pub. check compares that public key with
#         keys.env and with the directory of mgmtd. It also compares the whole directory with keys.env: an approver that keys.env
#         lacks, and the roles of each approver. It prints one JSON line with match, one entry for each approver and the
#         mismatches. It exits 1 on a mismatch. While mgmtd holds no directory, the field directory is not_applicable.
# rotate  --id <id> [--emergency]. It refuses while mgmtd holds a pending directory, and it checks that before it reads the secret
#         manager. A new seed goes to the secret manager. Then directory change --set-key makes the next directory, mgmtd holds it as
#         pending, and two other approvers sign it through the pipe and post it with approvers approve. Each signature covers the
#         directory that rotate proposed, and nothing else: approverctl directory sign --expect refuses another payload. keys.env and
#         directory.json change when mgmtd holds the new key. Without --emergency, rotate also checks the old seed against keys.env first. --emergency needs no old
#         seed, for a lost or leaked key. The old seed stays in the secret manager. Delete it there by hand.
#
# A failure prints one JSON error line on standard output. No error line holds the output of the read command.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/approver-seed.sh"
cd "$ROOT"

key_dir="$BUILD_ROOT/approvers"
keys_env="$key_dir/keys.env"

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; }

fail() { json_fail approver-key "$@"; }

need_settings() {
  local name
  load_local_settings "$@"
  for name in "$@"; do
    [[ -n "${!name:-}" ]] || fail "$name is not set. Copy it from .envrc.local.example to .envrc.local and complete it. direnv loads .envrc.local after you run direnv allow, and this script reads it when a setting is unset"
  done
}

b64_valid() { [[ "$1" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; }

# sha_of_pub <key> prints the lowercase hex SHA-256 of the 32 bytes of a public key.
sha_of_pub() {
  local decode=-d
  printf 'AA==' | base64 -d >/dev/null 2>&1 || decode=-D
  printf '%s' "$1" | base64 "$decode" | sha256
}

id_valid() { [[ "$1" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ && ${#1} -le 32 && "$1" != mgmtd ]]; }

roles_valid() {
  local r
  [[ -n "$1" ]] || return 1
  for r in ${1//,/ }; do [[ "$r" == platform || "$r" == app ]] || return 1; done
}

# var_of <id> <field> prints the keys.env name of a field of an approver.
var_of() { printf 'APPROVER_%s_%s' "$(printf '%s' "$1" | tr 'a-z-' 'A-Z_')" "$2"; }

# env_value <id> <field> prints one value of keys.env, or nothing. The file holds public data.
env_value() {
  [[ -f "$keys_env" ]] || return 0
  sed -n "s/^$(var_of "$1" "$2")=//p" "$keys_env" | head -n 1
}

# env_ids prints the IDs that keys.env holds, one on each line.
env_ids() {
  [[ -f "$keys_env" ]] || return 0
  sed -n 's/^APPROVER_\(.*\)_NAME=.*/\1/p' "$keys_env" | tr 'A-Z_' 'a-z-'
}

# env_put <id> <name> <sha> <pub> <roles> replaces the lines of the approver in keys.env, through a new file.
env_put() {
  local id="$1"
  mkdir -p "$key_dir" || return 1
  {
    if [[ -f "$keys_env" ]]; then grep -v "^APPROVER_$(printf '%s' "$id" | tr 'a-z-' 'A-Z_')_" "$keys_env" || true; fi
    printf '%s=%s\n%s=%s\n%s=%s\n%s=%s\n' "$(var_of "$id" NAME)" "$2" "$(var_of "$id" SHA256)" "$3" "$(var_of "$id" PUB)" "$4" "$(var_of "$id" ROLES)" "$5"
  } >"$keys_env.new" && mv "$keys_env.new" "$keys_env"
}

key_name_now() { printf '%s/%s/%s\n' "$POC_APPROVER_KEY" "$1" "$(date -u +%Y%m%dT%H%M%SZ)"; }

check_prefix() {
  [[ "$POC_APPROVER_KEY" =~ ^[^[:space:]]*[^[:space:]/]$ ]] || fail "POC_APPROVER_KEY must be one word with no slash at the end"
  approver_key_name_valid "$(key_name_now approver-a)" \
    || fail "POC_APPROVER_KEY must start with a letter, digit, dot, underscore, at sign, colon or plus, and hold no white space or quote, so that every later read accepts the name"
}

# new_key <name> makes a key at the remote key <name>. keygen pipes the seed into the write command and writes the public key to a
# file in build/approvers. Then the read command pipes the seed back into approverctl pub. When both public keys agree, it sets
# NEW_PUB. Otherwise it sets STEP_REASON and returns 1.
new_key() {
  local name="$1" pub_file="$key_dir/new.pub" want got
  NEW_PUB=""
  mkdir -p "$key_dir" || { STEP_REASON="could not create $key_dir"; return 1; }
  rm -f "$pub_file"
  if ! mise run approverctl -- keygen --public-file "$pub_file" | bash -c "$POC_SECRET_WRITE_CMD" _ "$name" >/dev/null; then
    rm -f "$pub_file"
    STEP_REASON="keygen or POC_SECRET_WRITE_CMD failed for the remote key $name. Delete any value there by hand"
    return 1
  fi
  want="$(cat "$pub_file" 2>/dev/null)" || want=""
  rm -f "$pub_file"
  if ! b64_valid "$want"; then
    STEP_REASON="keygen wrote no public key. Delete the value at the remote key $name by hand"
    return 1
  fi
  if ! got="$(approver_seed_pub "$name")"; then
    STEP_REASON="the read back of the remote key $name through POC_SECRET_READ_CMD and approverctl pub failed ($(printf '%s' "$got" | jq -r '.error // empty' 2>/dev/null || true)). Delete the value at $name by hand"
    return 1
  fi
  if [[ "$got" != "$want" ]]; then
    STEP_REASON="the public key of the read back of the remote key $name differs from the key that keygen made. Delete the value at $name by hand"
    return 1
  fi
  NEW_PUB="$want"
}

cmd_create() {
  local id="" roles=""
  while (($#)); do
    case "$1" in
      --id) id="${2:-}"; shift 2 || fail "--id needs a value" ;;
      --role) roles="${2:-}"; shift 2 || fail "--role needs a value" ;;
      *) fail "usage: approver-key.sh create --id <id> --role <platform|app>[,<role>]" ;;
    esac
  done
  id_valid "$id" || fail "create needs --id, a DNS label of at most 32 characters that is not mgmtd"
  roles_valid "$roles" || fail "create needs --role platform, app, or both with a comma"
  need_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_APPROVER_KEY
  check_prefix
  [[ -z "$(env_value "$id" NAME)" ]] \
    || fail "build/approvers/keys.env holds the approver $id, so a key exists. Compare it with: mise run approver:check-key. Replace it with: mise run approver:rotate-key -- --id $id"
  local name sha
  name="$(key_name_now "$id")"
  log "writing a new approver key to the remote key $name"
  new_key "$name" || fail "$STEP_REASON. No pin was written. Run: mise run approver:create-key -- --id $id --role $roles"
  sha="$(sha_of_pub "$NEW_PUB")"
  env_put "$id" "$name" "$sha" "$NEW_PUB" "$roles" || fail "the secret manager holds the new key at $name, but build/approvers/keys.env could not be written. Delete the value at $name by hand"
  log "created the approver key $sha for $id"
  jq -nc --arg id "$id" --arg roles "$roles" --arg name "$name" --arg sha "$sha" '{created: true, id: $id, roles: ($roles | split(",")), keyName: $name, keySHA256: $sha,
    next: ["mise run approver:check-key"]}'
}

# read_directory sets VIEW to the directory of mgmtd as JSON. While mgmtd holds none, it sets NO_DIRECTORY=true. It returns 1 when
# mgmtd does not answer.
read_directory() {
  local out
  NO_DIRECTORY=false
  VIEW=""
  if out="$(mise run mgmt -- approvers get)"; then
    VIEW="$out"
    return 0
  fi
  if [[ "$out" == *no_directory* ]]; then NO_DIRECTORY=true; return 0; fi
  return 1
}

cmd_check() {
  (($# == 0)) || fail "check takes no argument"
  need_settings POC_SECRET_READ_CMD
  local ids id name derived sha want_pub view="" entries='{}' dir_pub
  local -a mismatch=()
  ids="$(env_ids)"
  [[ -n "$ids" ]] || fail "build/approvers/keys.env holds no approver. Create one with: mise run approver:create-key -- --id <id> --role <role>"
  read_directory || fail "mgmtd did not answer. Run: mise run harness:status"
  view="$VIEW"
  if [[ "$NO_DIRECTORY" == false ]]; then
    local dir_id dir_roles
    while IFS=$'\t' read -r dir_id dir_roles; do
      if [[ -z "$(env_value "$dir_id" NAME)" ]]; then
        mismatch+=("$dir_id unknown")
      elif [[ "$(env_value "$dir_id" ROLES)" != "$dir_roles" ]]; then
        mismatch+=("$dir_id roles")
      fi
    done < <(printf '%s' "$view" | jq -r '.envelope.payload | @base64d | fromjson | .approvers[] | [.id, (.roles | join(","))] | @tsv')
  fi
  for id in $ids; do
    name="$(env_value "$id" NAME)"
    want_pub="$(env_value "$id" PUB)"
    derived="$(approver_seed_pub "$name")" \
      || fail "the read of the remote key $name through POC_SECRET_READ_CMD and approverctl pub failed ($(printf '%s' "$derived" | jq -r '.error // empty' 2>/dev/null || true))"
    sha="$(sha_of_pub "$derived")"
    local env_ok=false dir_ok='"not_applicable"'
    [[ "$derived" == "$want_pub" && "$sha" == "$(env_value "$id" SHA256)" ]] && env_ok=true || mismatch+=("$id keys.env")
    if [[ "$NO_DIRECTORY" == false ]]; then
      dir_pub="$(printf '%s' "$view" | jq -r --arg id "$id" '[.envelope.payload | @base64d | fromjson | .approvers[] | select(.id == $id) | .publicKey][0] // ""')"
      if [[ "$dir_pub" == "$derived" ]]; then dir_ok=true; else dir_ok=false; mismatch+=("$id directory"); fi
    fi
    entries="$(printf '%s' "$entries" | jq -c --arg id "$id" --arg name "$name" --arg sha "$sha" --argjson env "$env_ok" --argjson dir "$dir_ok" \
      '.[$id] = {keyName: $name, keySHA256: $sha, keysEnv: $env, directory: $dir}')"
  done
  jq -nc --argjson approvers "$entries" --arg mm "$(printf '%s\n' ${mismatch[@]+"${mismatch[@]}"})" \
    '{match: ($mm == ""), approvers: $approvers, mismatch: ($mm | split("\n") | map(select(length > 0)))}'
  if ((${#mismatch[@]} > 0)); then
    printf 'error: these keys differ from the secret manager: %s\n' "$(printf '%s; ' "${mismatch[@]}" | sed 's/; $//')" >&2
    exit 1
  fi
  log "every approver key matches keys.env and the directory of mgmtd"
}

cmd_rotate() {
  local id="" mode=overlap
  while (($#)); do
    case "$1" in
      --id) id="${2:-}"; shift 2 || fail "--id needs a value" ;;
      --emergency) mode=emergency; shift ;;
      *) fail "usage: approver-key.sh rotate --id <id> [--emergency]" ;;
    esac
  done
  id_valid "$id" || fail "rotate needs --id, a DNS label of at most 32 characters that is not mgmtd"
  need_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_APPROVER_KEY
  check_prefix
  # Every refusal comes before the first read of the secret manager.
  local view
  view="$(mise run mgmt -- approvers get)" || fail "mgmtd did not answer, or holds no directory, so no approver changes. Run: mise run harness:status"
  [[ "$(printf '%s' "$view" | jq -r '(.pending // null) | if . == null then "none" else "pending" end')" == none ]] \
    || fail "mgmtd holds a pending directory. Settle it first: mise run approvers -- show, then mise run approvers -- restore, or approve it"
  printf '%s' "$view" | jq -e --arg id "$id" 'any(.approvers[]; .id == $id)' >/dev/null || fail "the directory of mgmtd holds no approver $id"
  local signers=() other
  for other in $(printf '%s' "$view" | jq -r --arg id "$id" '.approvers[] | select(.id != $id) | .id'); do
    [[ -z "$(env_value "$other" NAME)" ]] || signers+=("$other")
    ((${#signers[@]} < 2)) || break
  done
  ((${#signers[@]} == 2)) || fail "the rotation needs two other approvers with a key in build/approvers/keys.env, and the directory holds ${#signers[@]}"
  local old_name old_pub old_roles
  old_name="$(env_value "$id" NAME)"
  old_pub="$(env_value "$id" PUB)"
  old_roles="$(env_value "$id" ROLES)"
  [[ -n "$old_roles" ]] || old_roles="$(printf '%s' "$view" | jq -r --arg id "$id" '.approvers[] | select(.id == $id) | .roles | join(",")')"
  if [[ "$mode" == overlap ]]; then
    [[ -n "$old_name" ]] || fail "build/approvers/keys.env holds no key of $id. For a lost key, run: mise run approver:rotate-key -- --id $id --emergency"
  fi

  local derived
  if [[ "$mode" == overlap ]]; then
    derived="$(approver_seed_pub "$old_name")" \
      || fail "the read of the remote key $old_name through POC_SECRET_READ_CMD and approverctl pub failed ($(printf '%s' "$derived" | jq -r '.error // empty' 2>/dev/null || true)). Nothing was written. For a lost key, run: mise run approver:rotate-key -- --id $id --emergency"
    [[ "$derived" == "$old_pub" ]] || fail "the key at $old_name differs from build/approvers/keys.env. Nothing was written. Compare with: mise run approver:check-key"
  fi

  local new_name
  new_name="$(key_name_now "$id")"
  if [[ "$new_name" == "$old_name" ]]; then
    sleep 1
    new_name="$(key_name_now "$id")"
  fi
  log "writing the next approver key of $id to the remote key $new_name ($mode rotation)"
  new_key "$new_name" || fail "$STEP_REASON. No directory changed. Run the rotation again"
  local new_sha work="$key_dir/rotate"
  new_sha="$(sha_of_pub "$NEW_PUB")"
  mkdir -p "$work" || fail "could not create $work"
  printf '%s\n' "$NEW_PUB" >"$work/new.pub"
  printf '%s' "$view" | jq -c '.envelope' >"$work/held.env"
  local posted=false
  # step fails the rotation. Before the first approval is posted, the new seed is unused. Afterwards mgmtd can hold the new key
  # already, so the advice is to look, and never to delete the seed.
  step() {
    if [[ "$posted" == true ]]; then
      fail "$1. mgmtd can already hold the new key of $id at the remote key $new_name, so do not delete that value. Look at: mise run approvers -- show, then mise run approver:check-key"
    fi
    fail "$1. The secret manager holds an unused key at $new_name, and keys.env is unchanged. Delete the value at $new_name by hand${2:+. $2}"
  }
  mise run approverctl -- directory change --from "$work/held.env" --set-key "$id:$work/new.pub" >"$work/change.json" || step "directory change failed"
  local proposed pending_env="$work/pending.env" sig sigs=() signer
  proposed="$(mise run mgmt -- approvers propose <"$work/change.json")" || step "mgmtd refused the proposal" "Look at: mise run approvers -- show"
  printf '%s' "$proposed" | jq -e '.pending' >/dev/null 2>&1 || proposed="$(mise run mgmt -- approvers get)" || step "mgmtd did not show the pending directory"
  printf '%s' "$proposed" | jq -c '.pending' >"$pending_env" || step "the pending directory could not be read"
  for signer in "${signers[@]}"; do
    sig="$(approver_seed_sign "$(env_value "$signer" NAME)" directory sign --id "$signer" --envelope "$pending_env" --expect "$work/change.json")" \
      || step "approver $signer could not sign ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true)). mgmtd can hold a pending directory that is not the proposed change, so do not approve it" "A pending directory stays in mgmtd. Look at: mise run approvers -- show"
    printf '%s' "$sig" | jq -e '.keyid and .sig' >/dev/null || step "approver $signer made no signature"
    mise run approverctl -- directory assemble --envelope "$pending_env" --sig "$signer=$(printf '%s' "$sig" | jq -r .sig)" >"$work/approve-$signer.env" \
      || step "the approval of $signer could not be assembled"
    mise run mgmt -- approvers approve --id "$signer" <"$work/approve-$signer.env" >/dev/null || step "mgmtd refused the approval of $signer" "A pending directory stays in mgmtd. Look at: mise run approvers -- show"
    posted=true
    sigs+=("$signer")
  done
  view="$(mise run mgmt -- approvers get)" || step "mgmtd did not answer after the approvals"
  [[ "$(printf '%s' "$view" | jq -r --arg id "$id" '[.approvers[] | select(.id == $id) | .publicKey][0] // ""')" == "$NEW_PUB" ]] \
    || step "mgmtd does not hold the new key of $id after the approvals" "A pending directory stays in mgmtd. Look at: mise run approvers -- show"
  printf '%s\n' "$(printf '%s' "$view" | jq -c '.envelope')" >"$key_dir/directory.json.new" && mv "$key_dir/directory.json.new" "$key_dir/directory.json" \
    || fail "mgmtd holds the new key of $id, but build/approvers/directory.json could not be written. Write it with: mise run approvers -- show"
  rm -rf "$work"
  env_put "$id" "$new_name" "$new_sha" "$NEW_PUB" "$old_roles" \
    || fail "mgmtd holds the new key of $id, but build/approvers/keys.env could not be written. Write it by hand from the remote key $new_name"
  log "rotated the approver key of $id to $new_sha. Delete the old seed at the remote key ${old_name:-of that key} by hand"
  jq -nc --arg id "$id" --arg mode "$mode" --arg oldName "$old_name" --arg newName "$new_name" --arg new "$new_sha" --arg signers "${sigs[*]}" \
    '{rotated: true, id: $id, mode: $mode, oldKeyName: $oldName, newKeyName: $newName, newKeySHA256: $new, signedBy: ($signers | split(" "))}'
}

case "${1:-}" in
  create) shift; cmd_create "$@" ;;
  check) shift; cmd_check "$@" ;;
  rotate) shift; cmd_rotate "$@" ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
