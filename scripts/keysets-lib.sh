# Shared helpers of scripts/keysets.sh, scripts/epoch.sh, scripts/approvers.sh and scripts/mgmt-resume.sh. Source this file after
# scripts/lib.sh and scripts/recovery-seed.sh, and run from the repository root. It holds public data only: build/recovery/keys.env,
# the cache build/keysets and the work directory of one run. No helper reads or holds a seed. Every seed read goes through
# scripts/recovery-seed.sh. The caller defines fail <message>, which prints one JSON error line and exits.

source "$ROOT/scripts/script-lib.sh"
source "$ROOT/components/lib/keysets.sh"

rk_keys_env="$BUILD_ROOT/recovery/keys.env"
ks_cache="$BUILD_ROOT/keysets"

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
  local class="$1" env="$2" rank have=0 chain="[]" tmp
  rank="$(rank_of "$env")" || return 1
  mkdir -p "$ks_cache" || return 1
  if [[ -s "$ks_cache/$class.json" ]]; then have="$(rank_of "$(cat "$ks_cache/$class.json")")" || have=0; fi
  ((rank > have)) || return 0
  [[ ! -s "$ks_cache/$class.chain.json" ]] || chain="$(cat "$ks_cache/$class.chain.json")"
  if printf '%s' "$chain" | jq -e --arg p "$(printf '%s' "$env" | jq -r .payload)" 'any(.[]?; .payload == $p)' >/dev/null 2>&1; then
    write_cache_file "$ks_cache/$class.json" "$env"
    return
  fi
  tmp="$ks_cache/$class.chain.json.$$.new"
  printf '%s' "$chain" | jq -c --argjson e "$env" '(. + [$e]) | def rank: .payload | @base64d | fromjson | .version | .epoch * 1000000000 + .counter;
      sort_by(rank) | (map(select(rank == 1000000001)) + (map(select(rank != 1000000001)) | .[-16:]))' \
    >"$tmp" && chmod 644 "$tmp" && mv "$tmp" "$ks_cache/$class.chain.json" || { rm -f "$tmp"; return 1; }
  write_cache_file "$ks_cache/$class.json" "$env"
}

# write_cache_file <file> <text> replaces the file with the text and a newline, through a temporary file of this process, with mode 0644.
write_cache_file() {
  local tmp="$1.$$.new"
  { printf '%s\n' "$2" >"$tmp" && chmod 644 "$tmp" && mv "$tmp" "$1"; } || { rm -f "$tmp"; return 1; }
}

# cache_adopted_view <class>... records the set that mgmtd holds for each class, taken from VIEW, in build/keysets/<class>.chain.json and refreshes
# build/keysets/<class>.json. A set that does not chain from the last entry joins the file as a break, with a warning (keyset_chain_record). Without a
# chain file it records nothing, and the checks of the pins stay strict. cache_adopted reads the key sets first.
cache_adopted_view() {
  local class env
  for class in "$@"; do
    env="$(printf '%s' "$VIEW" | jq -c --arg c "$class" '.classes[$c].envelope // empty')"
    [[ -n "$env" && -s "$ks_cache/$class.chain.json" ]] || continue
    keyset_chain_record "$class" "$env" || { echo "warning: build/keysets/$class.chain.json could not record the adopted $class set" >&2; continue; }
    write_cache_file "$ks_cache/$class.json" "$env" || return 1
  done
}

cache_adopted() {
  keysets_view || { echo "warning: mgmtd did not answer, so build/keysets was not updated. Run: mise run keysets -- show --write" >&2; return 0; }
  cache_adopted_view "$@"
}

# epoch_floor <status json> <keysets json> prints the highest epoch that mgmtd holds or that a component reported: the epoch of the
# held statement and the epoch part of every held and reported mark (revision, bundle, directory, key set and epoch marks).
epoch_floor() {
  jq -nr --argjson s "$1" --argjson k "$2" \
    '[($k.epoch // 0), ($s.marks // [] | .[] | (.held, .reported) | tostring | split(".")[0] | tonumber? // 0)] | max'
}

# mgmt_key_history prints what build/keysets/mgmt-keys.chain.json says about the keys that left the mgmt-keys set, one line for each key:
# "planned<TAB><key>" for a key that a planned link dropped (previousSHA256 equals the SHA-256 of the entry before, and the signatures include mgmtd and
# no recovery key), and "removed<TAB><key><TAB><version>" for every other key that left. A pair of entries that does not chain is a break: the keys that
# were present before it and are absent after it count as removed (version unknown), so a gap never retires a key. A removed key is never planned.
# The helper reads the links as the other helpers of this file do, with no check of a signature. Without the file it prints nothing. It fails when
# the file is no chain.
mgmt_key_history() {
  local chain="$ks_cache/mgmt-keys.chain.json" annotated
  [[ -s "$chain" ]] || return 0
  annotated="$(keyset_chain_annotate <"$chain")" || return 1
  printf '%s' "$annotated" | jq -r 'def body: .payload | @base64d | fromjson;
    def planned: .linked and (([.signatures[]?.keyid] | index("mgmtd")) != null) and ([.signatures[]?.keyid | select(startswith("recovery-"))] | length == 0);
    . as $c
    | reduce range(1; length) as $i ({planned: [], removed: []};
        ($c[$i - 1] | body | [.keys[].data]) as $before
        | ($c[$i] | body) as $now
        | ($before - [$now.keys[].data]) as $drop
        | if ($c[$i] | planned) then .planned += $drop
          else .removed += [$drop[] | {key: ., version: (if $c[$i].linked then ($now.version | "\(.epoch).\(.counter)") else "unknown" end)}] end)
    | (.removed | map(.key)) as $gone
    | (.planned | unique | map(select(. as $k | $gone | index($k) | not))[] | "planned\t\(.)"),
      (.removed[] | "removed\t\(.key)\t\(.version)")'
}
