# Key sets in the renders. Source this file from a render script that runs on this Mac.
#
# mgmt_keysets_load reads ConfigMap mgmt-system/keysets in management, which mgmtd writes with one key <class>.json for each held
# class. mgmt_keyset_pin <class> <env> sets KEYSET_PIN to the exact bytes of one key, or to nothing while the key is absent. The
# helper fails when the value is not one JSON object that holds the key set of that class and env.
# held_env_roots_pem <cell> <trust domain> sets HELD_ENV_ROOTS_PEM to the PEM of the env-roots set that keyset-state of the cell
# holds, in the order of the set and with the bytes that celld writes into the trust bundle ConfigMaps, or to nothing while the
# cell holds no set. pkigen checks each root first.
# mgmt_recovery_genesis <env> sets RECOVERY_GENESIS to the version 1.1 recovery set of env: key recovery.json of ConfigMap keysets while
# it holds that version, else the 1.1 link of the cache build/keysets/recovery.chain.json on this Mac, else nothing.
# cell_trust_bundle <cell> <server cluster> <trust domain> sets CELL_TRUST_BUNDLE to the held set, else to the live bundle.
# trust_bundle_role <configmap> <deployment> <namespace> prints Role and RoleBinding celld-trust-bundle.

KEYSETS_LIB_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
source "$KEYSETS_LIB_ROOT/components/lib/peer-root.sh"

MGMT_KEYSETS_CM=""

mgmt_keysets_load() {
  MGMT_KEYSETS_CM=""
  if ! MGMT_KEYSETS_CM="$(kubectl --context kind-management -n mgmt-system get configmap keysets --ignore-not-found -o json 2>/dev/null)"; then
    printf 'error: ConfigMap mgmt-system/keysets could not be read. Run: mise run harness:status\n' >&2
    return 1
  fi
}

mgmt_keyset_pin() {
  local class="$1" env="$2" pin
  KEYSET_PIN=""
  [[ -n "$MGMT_KEYSETS_CM" ]] || return 0
  pin="$(jq -j --arg k "$class.json" '.data[$k] // ""' <<<"$MGMT_KEYSETS_CM"; printf x)"
  pin="${pin%x}"
  [[ -n "$pin" ]] || return 0
  if ! jq -se --arg c "$class" --arg e "$env" 'length == 1 and (.[0] | type == "object") and
    ((.[0].payload | @base64d | fromjson) as $p | $p.class == $c and $p.env == $e)' >/dev/null 2>&1 <<<"$pin"; then
    printf 'error: key %s.json of mgmt-system/keysets is not one JSON object that holds the %s key set of env %s\n' "$class" "$class" "$env" >&2
    return 1
  fi
  KEYSET_PIN="$pin"
}

is_recovery_genesis() {
  jq -se --arg e "$1" 'length == 1 and ((.[0].payload | @base64d | fromjson) as $p
    | $p.class == "recovery" and $p.env == $e and $p.version == {epoch: 1, counter: 1} and ($p.previousSHA256 // "") == "")' >/dev/null 2>&1
}

mgmt_recovery_genesis() {
  local env="$1" chain link
  RECOVERY_GENESIS=""
  mgmt_keyset_pin recovery "$env" || return 1
  if [[ -n "$KEYSET_PIN" ]] && is_recovery_genesis "$env" <<<"$KEYSET_PIN"; then
    RECOVERY_GENESIS="$KEYSET_PIN"
    return 0
  fi
  chain="${POC_BUILD_ROOT:-$KEYSETS_LIB_ROOT/build}/keysets/recovery.chain.json"
  [[ -s "$chain" ]] || return 0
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
