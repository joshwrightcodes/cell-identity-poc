#!/usr/bin/env bash
# Create, restore, check and rotate recovery keys: mise run recovery:create-key -- --index <n>, recovery:restore-key,
# recovery:check-key and recovery:rotate-key -- --index <n>.
#
# A recovery key is an Ed25519 key. Five of them, with the indices 1 to 5, make the recovery set of key sets, and three of them
# sign a quorum change. Each seed lives only in the secret manager, at the remote key <POC_RECOVERY_ITEM>/recovery-<n>/<UTC time
# yyyymmddThhmmssZ>. A write always uses a new time, so it never replaces a seed. The seed moves only through pipes between the read
# or write command and keysetctl. No file, shell variable, argument or log line holds it, and a process reads one seed.
# build/recovery/keys.env holds public data for each index: the remote key name, the SHA-256 of the public key and the standard
# base64 public key. For the index 1 the lines are RECOVERY_1_NAME, RECOVERY_1_SHA256 and RECOVERY_1_PUB. The script never sources it.
#
# Settings in .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD, POC_SECRET_WRITE_CMD and POC_RECOVERY_ITEM. Rotation
# also reads POC_RECOVERY_SIGNERS, a comma list of indices that sign without the owner. It defaults to 1,2,3.
#
# create  --index <n>. It refuses an index that keys.env holds. keygen pipes a new seed into the write command. The read command pipes
#         it back into keysetctl pub, and the two public keys must match. Only then does create write keys.env. A failed write or
#         read back writes no cache. It prints one JSON line.
# restore The read command pipes the seed of each index in keys.env into keysetctl pub. restore compares that public key with
#         keys.env. Use it on a Mac with a keys.env and a secret manager that agree. It prints one JSON line and exits 1 on a mismatch.
# check   Like restore, and it also compares each public key with the recovery set that mgmtd holds. While mgmtd holds no recovery
#         set, the field keyset is not_applicable. The line holds match, one entry for each index and the mismatches.
# rotate  --index <n>. It reads no seed of the index n. It refuses while mgmtd holds a pending recovery change. A new seed goes to the
#         secret manager. keysetctl build makes the next recovery set with the new key, and mgmtd holds it as pending. Three other
#         indices sign it, each in its own pipe, and the new key signs as recovery-<n>. Each signs only a payload that equals the
#         build output (sign --expect). The three come from POC_RECOVERY_SIGNERS
#         without n, and then from the other indices of keys.env. keys.env changes when mgmtd holds the new key. The old seed stays in
#         the secret manager. Delete it there by hand. After keys.env changes, rotate waits until ConfigMap mgmt-system/keysets carries the
#         new set (RECOVERY_KEY_PUBLISH_WAIT seconds, default 60), and then runs hostsvc:serve -- sync, so that the host service holds it.
#
# A failure prints one JSON error line on standard output. No error line holds the output of the read command.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/recovery-seed.sh"
source "$ROOT/components/lib/keysets.sh"
cd "$ROOT"

key_dir="$BUILD_ROOT/recovery"
keys_env="$key_dir/keys.env"

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; }

fail() { json_fail recovery-key "$@"; }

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

index_valid() { [[ "$1" =~ ^[1-5]$ ]]; }

# env_value <index> <field> prints one value of keys.env, or nothing. The file holds public data.
env_value() {
  [[ -f "$keys_env" ]] || return 0
  sed -n "s/^RECOVERY_$1_$2=//p" "$keys_env" | head -n 1
}

# env_indices prints the indices that keys.env holds, one on each line.
env_indices() {
  [[ -f "$keys_env" ]] || return 0
  sed -n 's/^RECOVERY_\([1-5]\)_NAME=.*/\1/p' "$keys_env" | sort -u
}

# env_put <index> <name> <sha> <pub> replaces the lines of the index in keys.env, through a new file.
env_put() {
  mkdir -p "$key_dir" || return 1
  {
    if [[ -f "$keys_env" ]]; then grep -v "^RECOVERY_$1_" "$keys_env" || true; fi
    printf 'RECOVERY_%s_NAME=%s\nRECOVERY_%s_SHA256=%s\nRECOVERY_%s_PUB=%s\n' "$1" "$2" "$1" "$3" "$1" "$4"
  } >"$keys_env.new" && mv "$keys_env.new" "$keys_env"
}

# key_name_now <index> prints the remote key of a new seed. A part with a slash or white space stops the script.
key_name_now() { secret_name "$POC_RECOVERY_ITEM" "recovery-$1" "$(date -u +%Y%m%dT%H%M%SZ)"; }

# pick_name <index> [<old name>] sets NAME to a remote key that differs from the name in $2, so that a write never replaces a seed.
pick_name() {
  NAME="$(key_name_now "$1")" || fail "POC_RECOVERY_ITEM must be one word with no slash, so that every part of the remote key is valid"
  if [[ -n "${2:-}" && "$NAME" == "$2" ]]; then
    sleep 1
    NAME="$(key_name_now "$1")" || fail "POC_RECOVERY_ITEM must be one word with no slash, so that every part of the remote key is valid"
  fi
  recovery_key_name_valid "$NAME" \
    || fail "POC_RECOVERY_ITEM must start with a letter, digit, dot, underscore, at sign, colon or plus, and hold no white space or quote, so that every later read accepts the name"
}

# new_key <name> <index> makes a key at the remote key <name>. keygen pipes the seed into the write command and writes the public key
# to a file in build/recovery. Then the read command pipes the seed back into keysetctl pub. When both public keys agree, it sets
# NEW_PUB. Otherwise it sets STEP_REASON and returns 1.
new_key() {
  local name="$1" pub_file="$key_dir/new-$2.pub" want got
  NEW_PUB=""
  mkdir -p "$key_dir" || { STEP_REASON="could not create $key_dir"; return 1; }
  rm -f "$pub_file"
  if ! mise run keysetctl -- keygen --public-file "$pub_file" | bash -c "$POC_SECRET_WRITE_CMD" _ "$name" >/dev/null; then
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
  if ! got="$(recovery_seed_pub "$name")"; then
    STEP_REASON="the read back of the remote key $name through POC_SECRET_READ_CMD and keysetctl pub failed ($(printf '%s' "$got" | jq -r '.error // empty' 2>/dev/null || true)). Delete the value at $name by hand"
    return 1
  fi
  if [[ "$got" != "$want" ]]; then
    STEP_REASON="the public key of the read back of the remote key $name differs from the key that keygen made. Delete the value at $name by hand"
    return 1
  fi
  NEW_PUB="$want"
}

cmd_create() {
  local index=""
  while (($#)); do
    case "$1" in
      --index) index="${2:-}"; shift 2 || fail "--index needs a value" ;;
      *) fail "usage: recovery-key.sh create --index <1 to 5>" ;;
    esac
  done
  index_valid "$index" || fail "create needs --index, a whole number from 1 to 5"
  need_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_RECOVERY_ITEM
  [[ -z "$(env_value "$index" NAME)" ]] \
    || fail "build/recovery/keys.env holds the index $index, so a key exists. Compare it with: mise run recovery:check-key. Replace it with: mise run recovery:rotate-key -- --index $index"
  pick_name "$index"
  local name="$NAME" sha
  log "writing a new recovery key to the remote key $name"
  new_key "$name" "$index" || fail "$STEP_REASON. No pin was written. Run: mise run recovery:create-key -- --index $index"
  sha="$(sha_of_pub "$NEW_PUB")"
  env_put "$index" "$name" "$sha" "$NEW_PUB" || fail "the secret manager holds the new key at $name, but build/recovery/keys.env could not be written. Delete the value at $name by hand"
  log "created the recovery key $sha for the index $index"
  jq -nc --argjson index "$index" --arg name "$name" --arg sha "$sha" '{created: true, index: $index, keyName: $name, keySHA256: $sha, next: ["mise run recovery:check-key"]}'
}

# held_pub <index> prints the public key that the recovery set in $VIEW holds for the index, or nothing.
held_pub() {
  printf '%s' "$VIEW" | jq -r --arg id "recovery-$1" '[.classes.recovery.envelope.payload // empty | @base64d | fromjson | .keys[] | select(.id == $id) | .data][0] // ""'
}

# compare_all <with_set> compares the seed of each index in keys.env with keys.env and, with true, with the recovery set in $VIEW.
# It prints one JSON line and exits 1 on a mismatch.
compare_all() {
  local with_set="$1" idx name derived sha entries='{}' env_ok set_held=false
  local -a mismatch=()
  local indices
  indices="$(env_indices)"
  [[ -n "$indices" ]] || fail "build/recovery/keys.env holds no index. Create one with: mise run recovery:create-key -- --index <1 to 5>"
  if [[ "$with_set" == true && -n "$(printf '%s' "$VIEW" | jq -r '.classes.recovery.envelope.payload // empty')" ]]; then set_held=true; fi
  for idx in $indices; do
    name="$(env_value "$idx" NAME)"
    derived="$(recovery_seed_pub "$name")" \
      || fail "the read of the remote key $name through POC_SECRET_READ_CMD and keysetctl pub failed ($(printf '%s' "$derived" | jq -r '.error // empty' 2>/dev/null || true))"
    sha="$(sha_of_pub "$derived")"
    env_ok=false
    if [[ "$derived" == "$(env_value "$idx" PUB)" && "$sha" == "$(env_value "$idx" SHA256)" ]]; then env_ok=true; else mismatch+=("recovery-$idx keys.env"); fi
    local entry
    entry="$(jq -nc --arg name "$name" --arg sha "$sha" --argjson env "$env_ok" '{keyName: $name, keySHA256: $sha, keysEnv: $env}')"
    if [[ "$with_set" == true ]]; then
      local keyset_ok='"not_applicable"'
      if [[ "$set_held" == true ]]; then
        if [[ "$(held_pub "$idx")" == "$derived" ]]; then keyset_ok=true; else keyset_ok=false; mismatch+=("recovery-$idx keyset"); fi
      fi
      entry="$(printf '%s' "$entry" | jq -c --argjson k "$keyset_ok" '.keyset = $k')"
    fi
    entries="$(printf '%s' "$entries" | jq -c --arg idx "$idx" --argjson e "$entry" '.[$idx] = $e')"
  done
  if [[ "$set_held" == true ]]; then
    local held_id
    for held_id in $(printf '%s' "$VIEW" | jq -r '.classes.recovery.envelope.payload | @base64d | fromjson | .keys[].id'); do
      [[ -n "$(env_value "${held_id#recovery-}" NAME)" ]] || mismatch+=("$held_id unknown")
    done
  fi
  jq -nc --argjson recovery "$entries" --arg mm "$(printf '%s\n' ${mismatch[@]+"${mismatch[@]}"})" \
    '{match: ($mm == ""), recovery: $recovery, mismatch: ($mm | split("\n") | map(select(length > 0)))}'
  if ((${#mismatch[@]} > 0)); then
    printf 'error: these keys differ from the secret manager: %s\n' "$(printf '%s; ' "${mismatch[@]}" | sed 's/; $//')" >&2
    exit 1
  fi
  if [[ "$with_set" == true ]]; then log "every recovery key matches keys.env and the recovery set of mgmtd"; else log "every recovery key matches keys.env"; fi
}

cmd_restore() {
  (($# == 0)) || fail "restore takes no argument"
  need_settings POC_SECRET_READ_CMD
  compare_all false
}

# read_view sets VIEW to the key sets of mgmtd as JSON.
read_view() {
  VIEW="$(mise run mgmt -- keysets get)" || { VIEW=""; return 1; }
  printf '%s' "$VIEW" | jq -e 'type == "object"' >/dev/null 2>&1
}

# wait_published waits until ConfigMap mgmt-system/keysets carries the version of the recovery set that mgmtd holds, up to RECOVERY_KEY_PUBLISH_WAIT seconds.
wait_published() {
  local want got end=$((SECONDS + ${RECOVERY_KEY_PUBLISH_WAIT:-60}))
  want="$(printf '%s' "$VIEW" | jq -c '.classes.recovery.envelope.payload | @base64d | fromjson | .version')" || return 1
  while :; do
    if mgmt_keysets_load 2>/dev/null; then
      got="$(printf '%s' "$MGMT_KEYSETS_CM" | jq -c '(.data["recovery.json"] // "") | fromjson | .payload | @base64d | fromjson | .version' 2>/dev/null)" || got=""
      [[ "$got" != "$want" ]] || return 0
    fi
    ((SECONDS < end)) || return 1
    sleep "${RECOVERY_KEY_POLL:-2}"
  done
}

cmd_check() {
  (($# == 0)) || fail "check takes no argument"
  need_settings POC_SECRET_READ_CMD
  read_view || fail "mgmtd did not answer. Run: mise run harness:status"
  compare_all true
}

cmd_rotate() {
  local index=""
  while (($#)); do
    case "$1" in
      --index) index="${2:-}"; shift 2 || fail "--index needs a value" ;;
      *) fail "usage: recovery-key.sh rotate --index <1 to 5>" ;;
    esac
  done
  index_valid "$index" || fail "rotate needs --index, a whole number from 1 to 5"
  need_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_RECOVERY_ITEM
  # Every refusal comes before the first read of the secret manager.
  read_view || fail "mgmtd did not answer, or holds no key sets. Run: mise run harness:status"
  [[ -n "$(held_pub "$index")" ]] || fail "the recovery set of mgmtd holds no key recovery-$index. Run: mise run keysets -- init"
  [[ -z "$(printf '%s' "$VIEW" | jq -r '.pending.recovery // empty | tostring')" ]] \
    || fail "mgmtd holds a pending recovery change. Settle it first: mise run keysets -- show"
  local signers=() candidate list parts=()
  [[ "${POC_RECOVERY_SIGNERS:-1,2,3}" =~ ^[0-9]+(,[0-9]+)*$ ]] || fail "POC_RECOVERY_SIGNERS is a comma list of indices from 1 to 5, with digits and commas only"
  list="${POC_RECOVERY_SIGNERS:-1,2,3},$(env_indices | paste -sd, -)"
  IFS=, read -ra parts < <(printf '%s\n' "$list")
  for candidate in "${parts[@]}"; do
    [[ -n "$candidate" ]] || continue
    index_valid "$candidate" || fail "POC_RECOVERY_SIGNERS holds an index that is not a whole number from 1 to 5"
    [[ "$candidate" != "$index" && -n "$(env_value "$candidate" NAME)" && " ${signers[*]:-} " != *" $candidate "* ]] || continue
    signers+=("$candidate")
    ((${#signers[@]} < 3)) || break
  done
  ((${#signers[@]} == 3)) || fail "the rotation needs three other indices with a key in build/recovery/keys.env, and it found ${#signers[@]}"
  local signer
  for signer in "${signers[@]}"; do
    recovery_key_name_valid "$(env_value "$signer" NAME)" || fail "build/recovery/keys.env holds no valid name for the index $signer"
  done

  local old_name
  old_name="$(env_value "$index" NAME)"
  pick_name "$index" "$old_name"
  local new_name="$NAME" work="$key_dir/rotate" new_sha
  log "writing the next recovery key of the index $index to the remote key $new_name"
  new_key "$new_name" "$index" || fail "$STEP_REASON. No recovery change was proposed. Run the rotation again"
  new_sha="$(sha_of_pub "$NEW_PUB")"
  mkdir -p "$work" || fail "could not create $work"
  printf '%s' "$VIEW" | jq -c '.classes.recovery.envelope' >"$work/held.env"
  local posted=false
  # step fails the rotation. Before the first signature is posted, the new seed is unused. Afterwards mgmtd can hold the new key
  # already, so the advice is to look, and never to delete the seed.
  step() {
    if [[ "$posted" == true ]]; then
      fail "$1. mgmtd can already hold the new key of the index $index at the remote key $new_name, so do not delete that value. Look at: mise run keysets -- show, then mise run recovery:check-key"
    fi
    fail "$1. The secret manager holds an unused key at $new_name, and keys.env is unchanged. Delete the value at $new_name by hand${2:+. $2}"
  }
  mise run keysetctl -- build --class recovery --from "$work/held.env" --replace "recovery-$index=$NEW_PUB" >"$work/change.json" || step "keysetctl build failed"
  local proposed pending_env="$work/pending.env" sig sigs=() holder
  proposed="$(mise run mgmt -- keysets propose --class recovery <"$work/change.json")" || step "mgmtd refused the proposal" "Look at: mise run keysets -- show"
  printf '%s' "$proposed" | jq -e '.pending.recovery' >/dev/null 2>&1 || proposed="$(mise run mgmt -- keysets get)" || step "mgmtd did not show the pending recovery set"
  printf '%s' "$proposed" | jq -c '.pending.recovery' >"$pending_env" || step "the pending recovery set could not be read"
  [[ "$(jq -r '.payload' "$pending_env")" != null ]] || step "mgmtd holds no pending recovery set"
  for holder in "${signers[@]}" "$index"; do
    local from
    from="$(env_value "$holder" NAME)"
    [[ "$holder" != "$index" ]] || from="$new_name"
    sig="$(recovery_seed_sign "$from" --id "recovery-$holder" --envelope "$pending_env" --expect "$work/change.json")" \
      || step "recovery-$holder could not sign ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true)). mgmtd can hold a pending recovery set, so look at it before you run the rotation again" "A pending recovery set stays in mgmtd. Look at: mise run keysets -- show"
    printf '%s' "$sig" | jq -e '.keyid and .sig' >/dev/null || step "recovery-$holder made no signature"
    printf '%s' "$sig" | jq -r .sig | mise run mgmt -- keysets sign --class recovery --id "recovery-$holder" >/dev/null \
      || step "mgmtd refused the signature of recovery-$holder" "A pending recovery set stays in mgmtd. Look at: mise run keysets -- show"
    posted=true
    sigs+=("recovery-$holder")
  done
  read_view || step "mgmtd did not answer after the signatures"
  [[ "$(held_pub "$index")" == "$NEW_PUB" ]] || step "mgmtd does not hold the new key of the index $index after the signatures" "A pending recovery set stays in mgmtd. Look at: mise run keysets -- show"
  if keyset_chain_record recovery "$(printf '%s' "$VIEW" | jq -c '.classes.recovery.envelope')"; then
    mkdir -p "$BUILD_ROOT/keysets" && printf '%s\n' "$(printf '%s' "$VIEW" | jq -c '.classes.recovery.envelope')" >"$BUILD_ROOT/keysets/recovery.json.$$.new" \
      && chmod 644 "$BUILD_ROOT/keysets/recovery.json.$$.new" && mv "$BUILD_ROOT/keysets/recovery.json.$$.new" "$BUILD_ROOT/keysets/recovery.json"
  else
    log "warning: build/keysets/recovery.chain.json could not record the adopted recovery set, so build/keysets/recovery.json stays as it was"
  fi \
    || fail "mgmtd holds the new key of the index $index, but build/keysets/recovery.json could not be written. Write it with: mise run keysets -- show --write"
  rm -rf "$work"
  env_put "$index" "$new_name" "$new_sha" "$NEW_PUB" \
    || fail "mgmtd holds the new key of the index $index, but build/recovery/keys.env could not be written. Write it by hand from the remote key $new_name"
  log "rotated the recovery key of the index $index to $new_sha. Delete the old seed at the remote key ${old_name:-of that key} by hand"
  wait_published || fail "mgmtd holds the new key of the index $index, and the rotation is done, but ConfigMap mgmt-system/keysets does not carry the new recovery set after ${RECOVERY_KEY_PUBLISH_WAIT:-60}s, so the host service cannot take it. Run: mise run hostsvc:serve -- sync"
  mise run hostsvc:serve -- sync >&2 || log "warning: the host service did not take the new recovery set. Run: mise run hostsvc:serve -- sync"
  jq -nc --argjson index "$index" --arg oldName "$old_name" --arg newName "$new_name" --arg new "$new_sha" --arg signers "${sigs[*]}" \
    '{rotated: true, index: $index, oldKeyName: $oldName, newKeyName: $newName, newKeySHA256: $new, signedBy: ($signers | split(" "))}'
}

case "${1:-}" in
  create) shift; cmd_create "$@" ;;
  restore) shift; cmd_restore "$@" ;;
  check) shift; cmd_check "$@" ;;
  rotate) shift; cmd_rotate "$@" ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
