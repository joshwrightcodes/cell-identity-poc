# Key sets in the renders. Source this file from a render script that runs on this Mac.
#
# mgmt_keysets_load reads ConfigMap mgmt-system/keysets in management, which mgmtd writes with one key <class>.json for each held
# class. mgmt_keyset_pin <class> <env> sets KEYSET_PIN to the exact bytes of one key, or to nothing while the key is absent. The
# helper fails when the value is not one JSON object that holds the key set of that class and env.
# For class recovery, mgmt_keyset_pin also checks the ed25519 keys of the key set against RECOVERY_<n>_PUB, n = 1 to 5, of
# $POC_BUILD_ROOT/recovery/keys.env, in order, and fails with the index that differs. While keys.env is absent, KEYSET_PIN stays empty and
# KEYSET_SKIP holds the reason.
# held_env_roots_pem <cell> <trust domain> sets HELD_ENV_ROOTS_PEM to the PEM of the env-roots set that keyset-state of the cell
# holds, in the order of the set and with the bytes that celld writes into the trust bundle ConfigMaps, or to nothing while the
# cell holds no set. pkigen checks each root first.
# mgmt_recovery_genesis <env> sets RECOVERY_GENESIS to the version 1.1 recovery set of env: key recovery.json of ConfigMap keysets while
# it holds that version, else the 1.1 link of the cache build/keysets/recovery.chain.json on this Mac when the chain also holds the set of
# that key, else nothing.
# cell_trust_bundle <cell> <server cluster> <trust domain> sets CELL_TRUST_BUNDLE to the held set, else to the live bundle without the
# roots that $POC_BUILD_ROOT/pki/retired-roots.env lists, because the server bundle keeps a retired root and the env-roots pin of the
# retire set does not hold it. Both end with one line break, like the PEM that celld writes, so the checksums of the renders and of celld agree.
# trust_bundle_role <configmap> <deployment> <namespace> prints Role and RoleBinding celld-trust-bundle.

KEYSETS_LIB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$KEYSETS_LIB_ROOT/components/lib/peer-root.sh"

MGMT_KEYSETS_CM=""
KEYSET_SKIP=""

recovery_keys_env() { printf '%s/recovery/keys.env' "${POC_BUILD_ROOT:-$KEYSETS_LIB_ROOT/build}"; }

# recovery_anchor <envelope> returns 0 when the keys equal keys.env, 2 when keys.env is absent, and 1 with the index on standard error.
recovery_anchor() {
  local file want got i n=0 w g
  file="$(recovery_keys_env)"
  [[ -f "$file" ]] || return 2
  want=() got=()
  for i in 1 2 3 4 5; do
    w="$(sed -n "s/^RECOVERY_${i}_PUB=//p" "$file" | head -n 1)"
    [[ -z "$w" ]] || want+=("$w")
  done
  while IFS= read -r g; do
    [[ -z "$g" ]] || got+=("$g")
  done < <(jq -r '.payload | @base64d | fromjson | .keys[] | select(.kind == "ed25519") | .data' <<<"$1" 2>/dev/null)
  while ((n < ${#want[@]} || n < ${#got[@]})); do
    if [[ "${want[n]:-}" != "${got[n]:-}" ]]; then
      printf 'error: the recovery key set of mgmt-system/keysets differs from %s at index %s (set: %s, keys.env: %s)\n' \
        "$file" "$((n + 1))" "${got[n]:-none}" "${want[n]:-none}" >&2
      return 1
    fi
    n=$((n + 1))
  done
}

# pem_root_sums prints the sorted SHA-256 of the DER of each certificate in the PEM on standard input.
pem_root_sums() {
  awk '/-----BEGIN CERTIFICATE-----/ { body = ""; next } /-----END CERTIFICATE-----/ { print body; next } { gsub(/[ \t\r]/, ""); body = body $0 }' \
    | while IFS= read -r b; do printf '%s' "$b" | base64 -d | shasum -a 256 | cut -d' ' -f1; done | sort
}

# drop_retired_roots prints the PEM on standard input without the certificates whose SHA-256 of the DER build/pki/retired-roots.env lists.
drop_retired_roots() {
  local file line block="" sum
  file="${POC_BUILD_ROOT:-$KEYSETS_LIB_ROOT/build}/pki/retired-roots.env"
  if [[ ! -f "$file" ]]; then cat; return 0; fi
  while IFS= read -r line; do
    case "$line" in
      "-----BEGIN CERTIFICATE-----") block="$line"$'\n' ;;
      "-----END CERTIFICATE-----")
        block+="$line"$'\n'
        sum="$(sed -e '/-----/d' <<<"$block" | base64 -d | shasum -a 256 | cut -d' ' -f1)"
        grep -q "^ROOT_SHA256=$sum " "$file" || printf '%s' "$block"
        block="" ;;
      *) [[ -z "$block" ]] || block+="$line"$'\n' ;;
    esac
  done
}

# env_roots_match_bundle <env-roots envelope> <bundle PEM> fails with both root sets when they differ as sets.
env_roots_match_bundle() {
  local pin bundle
  pin="$(jq -r '.payload | @base64d | fromjson | .keys[] | select(.kind == "x509") | .data' <<<"$1" | while IFS= read -r d; do
    printf '%s' "$d" | base64 -d | shasum -a 256 | cut -d' ' -f1; done | sort)"
  bundle="$(pem_root_sums <<<"$2")"
  if [[ "$pin" != "$bundle" ]]; then
    printf 'error: the env-roots set of mgmt-system/keysets holds the roots [%s], and the live bundle holds [%s], so celld would refuse the pin and hold no env-roots set. Run: mise run keysets -- show, and re-render after the sets agree\n' \
      "$(tr '\n' ' ' <<<"$pin" | sed 's/ $//')" "$(tr '\n' ' ' <<<"$bundle" | sed 's/ $//')" >&2
    return 1
  fi
}

# keyset_chain_annotate prints the chain on standard input (one JSON array of envelopes, oldest first) with the field linked on each entry: true
# when previousSHA256 of the entry equals the SHA-256 of the payload of the entry before it. The first entry, and an entry after a gap or after a
# trim, is a break (linked false). A reader treats a break as no link at all.
keyset_chain_annotate() {
  local chain shas="" p sha
  chain="$(cat)"
  while IFS= read -r p; do
    sha="$(printf '%s' "$p" | base64 -d | shasum -a 256 | cut -d' ' -f1)" || return 1
    shas="$shas\"$sha\","
  done < <(printf '%s' "$chain" | jq -r '.[].payload')
  printf '%s' "$chain" | jq -c --argjson shas "[${shas%,}]" '. as $c | [range(0; length) as $i | $c[$i] + {linked: ($i > 0 and (($c[$i].payload | @base64d | fromjson).previousSHA256 // "") == $shas[$i - 1])}]'
}

# keyset_chain_record <class> <envelope> appends the envelope to the cache build/keysets/<class>.chain.json when that file exists and does not hold
# the set yet, in the order of the versions, and keeps the genesis and the newest 16 links. A set that does not chain from the entry before it (a
# missed append) is appended as a break and gives a warning on standard error: a reader counts no link across a break. Without the file it writes
# nothing. The file holds what a caller reads from mgmtd or from the ConfigMap of the render, with no signature check.
keyset_chain_record() {
  local class="$1" env="$2" file="${POC_BUILD_ROOT:-$KEYSETS_LIB_ROOT/build}/keysets/$1.chain.json" payload last prev tmp
  [[ -s "$file" ]] || return 0
  payload="$(jq -r '.payload // empty' <<<"$env" 2>/dev/null)" || return 1
  [[ -n "$payload" ]] || { echo "error: the $class envelope has no payload" >&2; return 1; }
  if jq -e --arg p "$payload" 'any(.[]?; .payload == $p)' "$file" >/dev/null 2>&1; then return 0; fi
  last="$(jq -j '.[-1].payload | @base64d' "$file" | shasum -a 256 | cut -d' ' -f1)" || return 1
  prev="$(jq -r '.payload | @base64d | fromjson | .previousSHA256 // ""' <<<"$env" 2>/dev/null)" || return 1
  if [[ "$prev" != "$last" ]]; then
    echo "warning: the $class set does not chain from the last link of build/keysets/$class.chain.json, so the file records a break" >&2
  fi
  tmp="$(mktemp "$file.XXXXXX")" || return 1
  if jq -c --argjson e "$env" 'def rank: .payload | @base64d | fromjson | .version | .epoch * 1000000000 + .counter;
    (. + [$e]) | sort_by(rank) | (map(select(rank == 1000000001)) + (map(select(rank != 1000000001)) | .[-16:]))' "$file" >"$tmp"; then
    chmod 644 "$tmp" && mv "$tmp" "$file" || { rm -f "$tmp"; return 1; }
  else
    rm -f "$tmp"
    return 1
  fi
}

mgmt_keysets_load() {
  MGMT_KEYSETS_CM=""
  if ! MGMT_KEYSETS_CM="$(kubectl --context kind-management -n mgmt-system get configmap keysets --ignore-not-found -o json 2>/dev/null)"; then
    printf 'error: ConfigMap mgmt-system/keysets could not be read. Run: mise run harness:status\n' >&2
    return 1
  fi
}

mgmt_keyset_pin() {
  local class="$1" env="$2" pin
  KEYSET_PIN="" KEYSET_SKIP=""
  [[ -n "$MGMT_KEYSETS_CM" ]] || return 0
  pin="$(jq -j --arg k "$class.json" '.data[$k] // ""' <<<"$MGMT_KEYSETS_CM"; printf x)"
  pin="${pin%x}"
  [[ -n "$pin" ]] || return 0
  if ! jq -se --arg c "$class" --arg e "$env" 'length == 1 and (.[0] | type == "object") and
    ((.[0].payload | @base64d | fromjson) as $p | $p.class == $c and $p.env == $e)' >/dev/null 2>&1 <<<"$pin"; then
    printf 'error: key %s.json of mgmt-system/keysets is not one JSON object that holds the %s key set of env %s\n' "$class" "$class" "$env" >&2
    return 1
  fi
  if [[ "$class" == recovery ]]; then
    local rc=0
    recovery_anchor "$pin" || rc=$?
    case "$rc" in
      0) ;;
      2) KEYSET_SKIP="$(recovery_keys_env) is absent"; return 0 ;;
      *) return 1 ;;
    esac
  fi
  KEYSET_PIN="$pin"
}

is_recovery_genesis() {
  jq -se --arg e "$1" 'length == 1 and ((.[0].payload | @base64d | fromjson) as $p
    | $p.class == "recovery" and $p.env == $e and $p.version == {epoch: 1, counter: 1} and ($p.previousSHA256 // "") == "")' >/dev/null 2>&1
}

mgmt_recovery_genesis() {
  local env="$1" chain link payload
  RECOVERY_GENESIS=""
  mgmt_keyset_pin recovery "$env" || return 1
  [[ -n "$KEYSET_PIN" ]] || return 0
  if is_recovery_genesis "$env" <<<"$KEYSET_PIN"; then
    RECOVERY_GENESIS="$KEYSET_PIN"
    return 0
  fi
  chain="${POC_BUILD_ROOT:-$KEYSETS_LIB_ROOT/build}/keysets/recovery.chain.json"
  [[ -s "$chain" ]] || return 0
  payload="$(jq -r '.payload' <<<"$KEYSET_PIN")"
  jq -e --arg p "$payload" 'any(.[]?; .payload == $p)' "$chain" >/dev/null 2>&1 || return 0
  while IFS= read -r link; do
    if is_recovery_genesis "$env" <<<"$link"; then
      RECOVERY_GENESIS="$link"
      return 0
    fi
  done < <(jq -c '.[]?' "$chain" 2>/dev/null)
  return 0
}

held_env_roots_pem() {
  local cell="$1" td="$2" out raw env der pem=""
  HELD_ENV_ROOTS_PEM=""
  if ! out="$(kubectl --context "kind-$cell" -n cell-ops-system get configmap keyset-state --ignore-not-found -o json 2>/dev/null)"; then
    printf 'error: ConfigMap cell-ops-system/keyset-state in %s could not be read. Run: CELL=%s mise run cell:up\n' "$cell" "$cell" >&2
    return 1
  fi
  [[ -n "$out" ]] || return 0
  raw="$(jq -r '.data["keysets.json"] // ""' <<<"$out")"
  [[ -n "$raw" ]] || return 0
  env="$(jq -c '.["env-roots"] // empty' <<<"$raw" 2>/dev/null)" || env=""
  [[ -n "$env" ]] || return 0
  if ! raw="$(jq -er '.payload | @base64d | fromjson | .keys | map(select(.kind == "x509") | .data)[]' <<<"$env" 2>/dev/null)" || [[ -z "$raw" ]]; then
    printf 'error: the env-roots set in cell-ops-system/keyset-state of %s holds no certificate\n' "$cell" >&2
    return 1
  fi
  while IFS= read -r der; do
    pem+="-----BEGIN CERTIFICATE-----"$'\n'"$(printf '%s' "$der" | fold -w 64)"$'\n'"-----END CERTIFICATE-----"$'\n'
  done <<<"$raw"
  if ! (cd "$KEYSETS_LIB_ROOT" && mise run pki -- trust-bundle --trust-domain "$td" <<<"$pem" >/dev/null 2>&1); then
    printf 'error: the env-roots set in cell-ops-system/keyset-state of %s failed the root check for %s\n' "$cell" "$td" >&2
    return 1
  fi
  HELD_ENV_ROOTS_PEM="$pem"
}

cell_trust_bundle() {
  held_env_roots_pem "$1" "$3" || return 1
  if [[ -n "$HELD_ENV_ROOTS_PEM" ]]; then
    CELL_TRUST_BUNDLE="$HELD_ENV_ROOTS_PEM"
    return 0
  fi
  CELL_TRUST_BUNDLE="$(peer_root_pem "$2" "$3")" || return 1
  CELL_TRUST_BUNDLE="$(drop_retired_roots <<<"$CELL_TRUST_BUNDLE")" || return 1
  CELL_TRUST_BUNDLE+=$'\n'
}

trust_bundle_role() {
  CM="$1" OWNER="$2" NS="$3" yq -n '
    [{"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role", "metadata": {"name": "celld-trust-bundle", "namespace": strenv(NS)},
      "rules": [
        {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": [strenv(CM)], "verbs": ["get", "update"]},
        {"apiGroups": ["apps"], "resources": ["deployments"], "resourceNames": [strenv(OWNER)], "verbs": ["patch"]}]},
     {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding", "metadata": {"name": "celld-trust-bundle", "namespace": strenv(NS)},
      "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": "celld-trust-bundle"},
      "subjects": [{"kind": "ServiceAccount", "name": "celld", "namespace": "cell-identity-system"}]}]
    | .[] | split_doc'
}
