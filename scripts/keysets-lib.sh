# Shared helpers of scripts/keysets.sh, scripts/epoch.sh, scripts/approvers.sh and scripts/mgmt-resume.sh. Source this file after
# scripts/lib.sh and scripts/recovery-seed.sh, and run from the repository root. It holds public data only: build/recovery/keys.env,
# the cache build/keysets and the work directory of one run. No helper reads or holds a seed. Every seed read goes through
# scripts/recovery-seed.sh. The caller defines fail <message>, which prints one JSON error line and exits.

rk_keys_env="$BUILD_ROOT/recovery/keys.env"
ks_cache="$BUILD_ROOT/keysets"

b64_valid() { [[ "$1" =~ ^[A-Za-z0-9+/]{42}[AEIMQUYcgkosw048]=$ ]]; }

# need_settings <name>... reads .envrc.local when a setting is unset, then fails when one stays unset.
need_settings() {
  local name
  load_local_settings "$@"
  for name in "$@"; do
    [[ -n "${!name:-}" ]] || fail "$name is not set. Copy it from .envrc.local.example to .envrc.local and complete it. direnv loads .envrc.local after you run direnv allow, and this script reads it when a setting is unset"
  done
}

# rk_value <index> <field> prints one value of build/recovery/keys.env, or nothing. The file holds public data.
rk_value() {
  [[ -f "$rk_keys_env" ]] || return 0
  sed -n "s/^RECOVERY_$1_$2=//p" "$rk_keys_env" | head -n 1
}

# rk_indices prints the indices that keys.env holds, one on each line.
rk_indices() {
  [[ -f "$rk_keys_env" ]] || return 0
  sed -n 's/^RECOVERY_\([1-5]\)_NAME=.*/\1/p' "$rk_keys_env" | sort -u
}

# pick_signers [<list>] sets SIGNERS to exactly three distinct recovery indices with a key in keys.env. The list is a comma list of
# indices, and without it the setting POC_RECOVERY_SIGNERS or 1,2,3. It checks every name before any seed read.
pick_signers() {
  local list="${1:-${POC_RECOVERY_SIGNERS:-1,2,3}}" part
  SIGNERS=()
  [[ "$list" =~ ^[1-5](,[1-5])*$ ]] || fail "the signers are a comma list of indices from 1 to 5, with digits and commas only"
  IFS=, read -ra parts < <(printf '%s\n' "$list")
  for part in "${parts[@]}"; do
    [[ " ${SIGNERS[*]:-} " != *" $part "* ]] || fail "the signer $part is listed twice, and three distinct signers are needed"
    SIGNERS+=("$part")
  done
  ((${#SIGNERS[@]} == 3)) || fail "a quorum needs three distinct signers, and the list holds ${#SIGNERS[@]}. Nothing was signed"
  for part in "${SIGNERS[@]}"; do
    recovery_key_name_valid "$(rk_value "$part" NAME)" || fail "build/recovery/keys.env holds no valid key for the index $part. Check it with: mise run recovery:restore-key"
  done
}

# keysets_view sets VIEW to the key sets of mgmtd as JSON, or fails.
keysets_view() {
  VIEW="$(mise run mgmt -- keysets get)" || { VIEW=""; return 1; }
  printf '%s' "$VIEW" | jq -e 'type == "object"' >/dev/null 2>&1
}

# rank_of <envelope as JSON> prints epoch * 1000000000 + counter of the version in the payload.
rank_of() {
  printf '%s' "$1" | jq -er '.payload | @base64d | fromjson | .version | .epoch * 1000000000 + .counter'
}

# class_of <envelope as JSON> prints the class in the payload.
class_of() {
  printf '%s' "$1" | jq -er '.payload | @base64d | fromjson | .class'
}

# cache_put <class> <envelope as JSON> keeps the newest adopted envelope in build/keysets/<class>.json and appends it to the chain
# build/keysets/<class>.chain.json, one array with the oldest link first. An envelope at or below the cached version changes nothing.
# Both files hold public data. A restore of a lagging mgmtd takes its links from the chain.
cache_put() {
  local class="$1" env="$2" rank have=0 chain="[]"
  rank="$(rank_of "$env")" || return 1
  mkdir -p "$ks_cache" || return 1
  if [[ -s "$ks_cache/$class.json" ]]; then have="$(rank_of "$(cat "$ks_cache/$class.json")")" || have=0; fi
  ((rank > have)) || return 0
  [[ ! -s "$ks_cache/$class.chain.json" ]] || chain="$(cat "$ks_cache/$class.chain.json")"
  printf '%s\n' "$env" >"$ks_cache/$class.json.new" && mv "$ks_cache/$class.json.new" "$ks_cache/$class.json" || return 1
  printf '%s' "$chain" | jq -c --argjson e "$env" '(. + [$e]) | sort_by(.payload | @base64d | fromjson | .version | .epoch * 1000000000 + .counter) | .[-16:]' \
    >"$ks_cache/$class.chain.json.new" && mv "$ks_cache/$class.chain.json.new" "$ks_cache/$class.chain.json"
}

# make_work sets WORK to a new directory under build/keysets and removes it when the script ends. It holds public data only.
make_work() {
  mkdir -p "$ks_cache" || fail "could not create $ks_cache"
  WORK="$ks_cache/work.$$"
  rm -rf "$WORK"
  mkdir "$WORK" || fail "could not create $WORK"
  trap 'rm -rf "$WORK"' EXIT
}

# epoch_floor <status json> <keysets json> prints the highest epoch that mgmtd holds or that a component reported: the epoch of the
# held statement, the epoch of envd and the epoch of each bound cell.
epoch_floor() {
  jq -nr --argjson s "$1" --argjson k "$2" \
    '[($k.epoch // 0), ($s.marks // [] | .[] | select(.name == "envd_epoch" or (.name | startswith("epoch/"))) | (.reported | tonumber? // 0))] | max'
}
