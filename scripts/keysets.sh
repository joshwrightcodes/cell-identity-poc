#!/usr/bin/env bash
# Make, read, restore and serve the key sets of mgmtd: mise run keysets -- init|show|restore|serve.
#
#   init [--root-cert <remote key>]
#       Make the genesis of the three classes and post it with mgmt -- keysets init. The recovery set takes the five public keys of
#       build/recovery/keys.env. The mgmt-keys set takes the public key of mgmtd. The env-roots set takes the certificates that the
#       remote key holds, by default <control plane>/spire-server/root-cert (public data). The script reads each recovery seed once,
#       in its own pipe: the seed proves possession, and the signers of POC_RECOVERY_SIGNERS (three indices, default 1,2,3) also sign
#       the genesis of mgmt-keys and env-roots. The recovery quorum signs both, because mgmtd checks a genesis of those classes
#       against the recovery set. Nothing waits for a person. mgmtd refuses the genesis while it holds a key set, and the script checks
#       that before any seed read. The cache build/keysets holds the adopted envelopes.
#   show [--write]
#       Print the versions, the acknowledgements and the pending classes that mgmtd holds. With --write it also puts each held
#       envelope into the cache build/keysets, when it is newer than the cached one. It changes nothing in mgmtd.
#   restore
#       Put the held envelopes back into a mgmtd that lost state. For each class, oldest link first, it takes the chain of
#       build/keysets, else the envelope of build/keysets, else the envelope of keyset-state of the live cell with the highest version.
#       It posts one link at a time, because mgmtd refuses a jump of a held class. Links at or below the held version are skipped.
#   mgmt-key [--signers a,b,c]
#       Make sure that the public key of mgmtd is in the held mgmt-keys set. A key that is in the set changes nothing. Otherwise the
#       recovery quorum signs an emergency change: it adds the key, and it first removes the first key of a set that holds two. Each
#       signer signs only the set that keysetctl build made (sign --expect), in its own pipe. mise run mgmt:resume uses it.
#   approve [--as <id>] [--yes] [--expect <file>]
#       Sign the pending mgmt-keys set as a platform approver, for a planned change. It shows the pending set (keysetctl show), asks for
#       a yes on the terminal unless --yes, fetches the pending set again and refuses a set that differs from the one it showed. Then
#       the read command pipes the seed into approverctl keyset sign, which signs only the payload that was shown. The approver is
#       --as, or POC_APPROVER. With --expect, approverctl signs only a payload that equals the file, so a caller that checked a payload
#       gets a signature for exactly that payload. A planned change needs two platform approvers and the signature of mgmtd.
#   serve --class <c> --envelope <file>
#       Tell mgmtd to put an envelope into every record with no check (mgmt -- keysets serve --force). It models a compromised mgmtd
#       for the gate. Each cell checks the envelope itself.
#
# Settings in .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD (init) and POC_RECOVERY_SIGNERS. The seeds move only
# through pipes between the read command and keysetctl. No file, shell variable, argument or log line holds one, and no error line
# holds the output of the read command. The files in build/keysets hold public data only.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/recovery-seed.sh"
source "$ROOT/scripts/keysets-lib.sh"
source "$ROOT/scripts/approver-seed.sh"
source "$ROOT/scripts/approver-lib.sh"
cd "$ROOT"

classes=(recovery mgmt-keys env-roots)

usage() { awk 'NR > 1 && !/^#/ { exit } NR > 1 { sub(/^# ?/, ""); print }' "$0"; }

fail() { json_fail keysets "$@"; }

# pem_to_b64 reads PEM text on standard input and prints the standard base64 of each certificate on its own line.
pem_to_b64() {
  awk '/-----BEGIN CERTIFICATE-----/ { body = ""; next } /-----END CERTIFICATE-----/ { print body; next } { gsub(/[ \t\r]/, ""); body = body $0 }'
}

cmd_init() {
  local root_name=""
  while (($#)); do
    case "$1" in
      --root-cert) root_name="${2:-}"; shift 2 || fail "--root-cert needs a value" ;;
      *) fail "usage: keysets.sh init [--root-cert <remote key>]" ;;
    esac
  done
  need_settings POC_SECRET_READ_CMD
  [[ -n "${POC_ENV:-}" ]] || fail "POC_ENV is not set"
  if [[ -z "$root_name" ]]; then
    root_name="$(secret_name "${POC_ROOT_CERT_CELL:-dev-cp}" spire-server root-cert)" || fail "the remote key of the root certificates is not valid"
  fi
  # Every refusal comes before the first read of a seed.
  if keysets_view; then
    [[ "$(printf '%s' "$VIEW" | jq -r '[(.classes // {}) | to_entries[] | select(.value.envelope != null)] | length')" == 0 ]] \
      || fail "mgmtd holds key sets already. Put them back with: mise run keysets -- restore. Change them with: mise run recovery:rotate-key"
  else
    fail "mgmtd did not answer. Run: mise run harness:status"
  fi
  local i pub=() name
  for i in 1 2 3 4 5; do
    name="$(rk_value "$i" NAME)"
    recovery_key_name_valid "$name" && b64_valid "$(rk_value "$i" PUB)" \
      || fail "build/recovery/keys.env holds no valid key for the index $i. Create it with: mise run recovery:create-key -- --index $i"
    pub+=("$(rk_value "$i" PUB)")
  done
  pick_signers
  local mgmt_pub
  mgmt_pub="$(mise run mgmt -- pubkey | jq -er '.["spec.pub"]')" || fail "mgmtd gave no public key"
  b64_valid "$mgmt_pub" || fail "the public key of mgmtd is not a standard base64 Ed25519 key"
  make_work
  local args=(--class recovery --env "$POC_ENV" --genesis) k
  for k in "${pub[@]}"; do args+=(--add "$k"); done
  mise run keysetctl -- build "${args[@]}" >"$WORK/recovery.json" || fail "keysetctl could not build the recovery genesis"
  mise run keysetctl -- build --class mgmt-keys --env "$POC_ENV" --genesis --add "$mgmt_pub" >"$WORK/mgmt-keys.json" \
    || fail "keysetctl could not build the mgmt-keys genesis"
  bash -c "$POC_SECRET_READ_CMD" _ "$root_name" | pem_to_b64 >"$WORK/roots.b64" || fail "the read of the remote key $root_name failed"
  [[ -s "$WORK/roots.b64" ]] || fail "the remote key $root_name holds no certificate"
  args=(--class env-roots --env "$POC_ENV" --genesis)
  while IFS= read -r k; do args+=(--add "$k"); done <"$WORK/roots.b64"
  mise run keysetctl -- build "${args[@]}" >"$WORK/env-roots.json" || fail "keysetctl could not build the env-roots genesis"
  local out
  for i in 1 2 3 4 5; do
    args=(--id "recovery-$i" --recovery "$WORK/recovery.json" --pop)
    if [[ " ${SIGNERS[*]} " == *" $i "* ]]; then args+=(--sign "$WORK/mgmt-keys.json" --sign "$WORK/env-roots.json"); fi
    out="$(recovery_seed_genesis "$(rk_value "$i" NAME)" "${args[@]}")" \
      || fail "recovery-$i could not sign ($(printf '%s' "$out" | jq -r '.error // empty' 2>/dev/null || true)). Nothing was posted"
    printf '%s\n' "$out" >"$WORK/genesis-$i.json"
    jq -e '.pop' "$WORK/genesis-$i.json" >/dev/null || fail "recovery-$i gave no proof of possession"
  done
  local class sigs
  for class in mgmt-keys env-roots; do
    sigs=()
    for i in "${SIGNERS[@]}"; do
      sigs+=(--sig "recovery-$i=$(jq -er --arg c "$class" '.sigs[] | select(.class == $c) | .sig' "$WORK/genesis-$i.json")") || fail "recovery-$i made no signature for $class"
    done
    mise run keysetctl -- assemble --set "$WORK/$class.json" "${sigs[@]}" >"$WORK/$class.env" || fail "the $class genesis could not be assembled"
  done
  jq -nc --slurpfile rec "$WORK/genesis-1.json" --slurpfile m "$WORK/mgmt-keys.env" --slurpfile r "$WORK/env-roots.env" \
    --slurpfile p1 "$WORK/genesis-1.json" --slurpfile p2 "$WORK/genesis-2.json" --slurpfile p3 "$WORK/genesis-3.json" \
    --slurpfile p4 "$WORK/genesis-4.json" --slurpfile p5 "$WORK/genesis-5.json" \
    '{genesis: {recovery: $rec[0].pop, "mgmt-keys": $m[0], "env-roots": $r[0]}, pop: [$p1[0].pop, $p2[0].pop, $p3[0].pop, $p4[0].pop, $p5[0].pop]}' \
    >"$WORK/init.json" || fail "the genesis request could not be built"
  out="$(mise run mgmt -- keysets init <"$WORK/init.json")" \
    || fail "mgmtd refused the genesis: $(printf '%s' "$out" | jq -r '.error // empty' 2>/dev/null || true). Nothing is held"
  keysets_view || fail "mgmtd holds the genesis, but did not answer afterwards. Write the cache with: mise run keysets -- show --write"
  for class in "${classes[@]}"; do
    cache_put "$class" "$(printf '%s' "$VIEW" | jq -c --arg c "$class" '.classes[$c].envelope')" \
      || fail "mgmtd holds the genesis, but build/keysets could not be written. Write it with: mise run keysets -- show --write"
  done
  log "mgmtd holds the genesis of the recovery, mgmt-keys and env-roots sets"
  printf '%s' "$VIEW" | jq -c '{initialized: true, epoch, classes: (.classes | map_values(.version))}'
}

cmd_show() {
  local write=false
  while (($#)); do
    case "$1" in
      --write) write=true; shift ;;
      *) fail "usage: keysets.sh show [--write]" ;;
    esac
  done
  keysets_view || fail "mgmtd did not answer. Run: mise run harness:status"
  local class env
  if [[ "$write" == true ]]; then
    for class in $(printf '%s' "$VIEW" | jq -r '(.classes // {}) | keys[]'); do
      env="$(printf '%s' "$VIEW" | jq -c --arg c "$class" '.classes[$c].envelope // empty')"
      [[ -n "$env" ]] || continue
      cache_put "$class" "$env" || fail "build/keysets could not be written"
    done
  fi
  printf '%s' "$VIEW" | jq -c '{epoch, classes: ((.classes // {}) | map_values({version, keys, acked, unacked})), pending: ((.pending // {}) | keys)}'
}

# cell_keysets <cell> prints the keysets.json of the keyset-state of the cell, or nothing.
cell_keysets() {
  kubectl --context "kind-$1" -n cell-ops-system get configmap keyset-state --ignore-not-found -o 'jsonpath={.data.keysets\.json}' 2>/dev/null || true
}

# collect_links <class> <held rank> writes the envelopes to post to $WORK/links.<class>, one JSON line each, oldest first, and sets
# FROM to the source. An envelope at or below the held rank is left out.
collect_links() {
  local class="$1" held="$2" link cell raw env best=0 rank
  local file="$WORK/links.$class"
  : >"$file"
  FROM=""
  if [[ -s "$ks_cache/$class.chain.json" ]]; then
    jq -c '.[]' "$ks_cache/$class.chain.json" >"$WORK/all.$class" && FROM="build/keysets/$class.chain.json"
  elif [[ -s "$ks_cache/$class.json" ]]; then
    jq -c . "$ks_cache/$class.json" >"$WORK/all.$class" && FROM="build/keysets/$class.json"
  else
    : >"$WORK/all.$class"
    for cell in $(sed -n 's/^SPIRE_AGENT_CELLS="\(.*\)"$/\1/p' "$ROOT/cells/dev-cp.env"); do
      raw="$(cell_keysets "$cell")"
      [[ -n "$raw" ]] || continue
      env="$(printf '%s' "$raw" | jq -c --arg c "$class" '.[$c] // empty | if type == "string" then fromjson else . end' 2>/dev/null)" || continue
      [[ -n "$env" ]] || continue
      rank="$(rank_of "$env")" || continue
      if ((rank > best)); then best="$rank"; printf '%s\n' "$env" >"$WORK/all.$class"; FROM="keyset-state of $cell"; fi
    done
  fi
  while IFS= read -r link; do
    [[ -n "$link" ]] || continue
    [[ "$(class_of "$link")" == "$class" ]] || fail "a link of $FROM is not a $class set"
    rank="$(rank_of "$link")" || fail "a link of $FROM has no version"
    ((rank > held)) && printf '%s\n' "$link" >>"$file" || true
  done <"$WORK/all.$class"
}

cmd_restore() {
  (($# == 0)) || fail "restore takes no argument"
  keysets_view || fail "mgmtd did not answer. Run: mise run harness:status"
  make_work
  local class held restored='[]' missing="" from_all="" link answer
  for class in "${classes[@]}"; do
    held="$(printf '%s' "$VIEW" | jq -r --arg c "$class" '(.classes[$c].version // null) | if . == null then 0 else .epoch * 1000000000 + .counter end')"
    collect_links "$class" "$held"
    if [[ -n "$FROM" ]]; then from_all="${from_all:+$from_all, }$FROM"; elif ((held == 0)); then missing="${missing:+$missing, }$class"; fi
    while IFS= read -r link; do
      [[ -n "$link" ]] || continue
      answer="$(printf '[%s]' "$link" | mise run mgmt -- keysets restore)" \
        || fail "mgmtd refused a $class link from $FROM: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true). The links before it are restored. Look at: mise run keysets -- show"
      restored="$(printf '%s' "$restored" | jq -c --arg c "$class" --argjson v "$(printf '%s' "$link" | jq -c '.payload | @base64d | fromjson | .version')" '. + [{class: $c, version: $v}]')"
      cache_put "$class" "$link" || fail "mgmtd holds the $class link, but build/keysets could not be written"
    done <"$WORK/links.$class"
  done
  [[ -z "$missing" ]] || fail "mgmtd holds no $missing set, there is no build/keysets for it, and no live cell holds one, so nothing can be restored. Make the sets with: mise run keysets -- init"
  log "restored the key sets from $from_all"
  jq -nc --argjson restored "$restored" --arg from "$from_all" '{restored: $restored, from: $from}'
}

cmd_serve() {
  local class="" file=""
  while (($#)); do
    case "$1" in
      --class) class="${2:-}"; shift 2 || fail "--class needs a value" ;;
      --envelope) file="${2:-}"; shift 2 || fail "--envelope needs a value" ;;
      *) fail "usage: keysets.sh serve --class <c> --envelope <file>" ;;
    esac
  done
  [[ " ${classes[*]} " == *" $class "* ]] || fail "serve needs --class recovery, mgmt-keys or env-roots"
  [[ -s "$file" ]] || fail "serve needs --envelope, the file of an envelope"
  jq -e '.payloadType' "$file" >/dev/null 2>&1 || fail "the file $file is no envelope"
  local answer
  answer="$(mise run mgmt -- keysets serve --class "$class" --force <"$file")" \
    || fail "mgmtd refused the envelope: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true)"
  jq -nc --arg class "$class" '{served: $class}'
}

# mgmt_key_in <pub> succeeds when the held mgmt-keys set in $VIEW holds the public key.
mgmt_key_in() {
  printf '%s' "$VIEW" | jq -e --arg pub "$1" '[.classes["mgmt-keys"].envelope.payload // empty | @base64d | fromjson | .keys[].data] | index($pub) != null' >/dev/null
}

cmd_mgmt_key() {
  local list=""
  while (($#)); do
    case "$1" in
      --signers) list="${2:-}"; shift 2 || fail "--signers needs a value" ;;
      *) fail "usage: keysets.sh mgmt-key [--signers a,b,c]" ;;
    esac
  done
  need_settings POC_SECRET_READ_CMD
  local mgmt_pub
  mgmt_pub="$(mise run mgmt -- pubkey | jq -er '.["spec.pub"]')" || fail "mgmtd gave no public key"
  b64_valid "$mgmt_pub" || fail "the public key of mgmtd is not a standard base64 Ed25519 key"
  keysets_view || fail "mgmtd did not answer. Run: mise run harness:status"
  [[ -n "$(printf '%s' "$VIEW" | jq -r '.classes["mgmt-keys"].envelope // empty | tostring')" ]] || fail "mgmtd holds no mgmt-keys set. Put it back with: mise run keysets -- restore"
  if mgmt_key_in "$mgmt_pub"; then
    jq -nc '{included: true, changed: false}'
    return 0
  fi
  pick_signers "$list"
  make_work
  local step change count signer sig answer pending
  for step in 1 2; do
    printf '%s' "$VIEW" | jq -c '.classes["mgmt-keys"].envelope' >"$WORK/held.env"
    count="$(printf '%s' "$VIEW" | jq -r '.classes["mgmt-keys"].envelope.payload | @base64d | fromjson | .keys | length')"
    if ((count >= 2)); then
      change=(--remove "$(printf '%s' "$VIEW" | jq -r '.classes["mgmt-keys"].envelope.payload | @base64d | fromjson | .keys[0].id')")
    else
      change=(--add "$mgmt_pub")
    fi
    mise run keysetctl -- build --class mgmt-keys --from "$WORK/held.env" "${change[@]}" >"$WORK/change.json" || fail "keysetctl could not build the mgmt-keys change"
    answer="$(mise run mgmt -- keysets propose --class mgmt-keys --emergency <"$WORK/change.json")" \
      || fail "mgmtd refused the mgmt-keys proposal: $(printf '%s' "$answer" | jq -r '.error // empty' 2>/dev/null || true)"
    for signer in "${SIGNERS[@]}"; do
      keysets_view || fail "mgmtd did not answer. A pending mgmt-keys set can stay. Look at: mise run keysets -- show"
      pending="$(printf '%s' "$VIEW" | jq -c '.pending["mgmt-keys"] // empty')"
      [[ -n "$pending" ]] || break
      printf '%s\n' "$pending" >"$WORK/pending.env"
      sig="$(recovery_seed_sign "$(rk_value "$signer" NAME)" --id "recovery-$signer" --envelope "$WORK/pending.env" --expect "$WORK/change.json")" \
        || fail "recovery-$signer could not sign ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true)). A pending mgmt-keys set can stay. Look at: mise run keysets -- show"
      printf '%s' "$sig" | jq -r .sig | mise run mgmt -- keysets sign --class mgmt-keys --id "recovery-$signer" >/dev/null \
        || fail "mgmtd refused the signature of recovery-$signer. A pending mgmt-keys set can stay. Look at: mise run keysets -- show"
    done
    keysets_view || fail "mgmtd did not answer after the signatures. Look at: mise run keysets -- show"
    cache_adopted_view mgmt-keys
    if mgmt_key_in "$mgmt_pub"; then
      cache_put mgmt-keys "$(printf '%s' "$VIEW" | jq -c '.classes["mgmt-keys"].envelope')" || fail "mgmtd holds the key, but build/keysets could not be written"
      jq -nc --argjson v "$(printf '%s' "$VIEW" | jq -c '.classes["mgmt-keys"].version')" '{included: true, changed: true, version: $v}'
      return 0
    fi
  done
  fail "the mgmt-keys set of mgmtd does not hold the key of mgmtd after two changes. Look at: mise run keysets -- show"
}

cmd_approve() {
  local as="" yes=0 expect_arg="" expect_file name before after reply sig
  while (($#)); do
    case "$1" in
      --as) as="${2:-}"; shift 2 || fail "--as needs a value" ;;
      --yes) yes=1; shift ;;
      --expect) expect_arg="${2:-}"; [[ -n "$expect_arg" ]] || fail "--expect needs a file"; shift 2 ;;
      *) fail "usage: keysets.sh approve [--as <id>] [--yes] [--expect <file>]" ;;
    esac
  done
  load_local_settings POC_APPROVER
  [[ -n "$as" ]] || as="${POC_APPROVER:-}"
  [[ -n "$as" ]] || fail "approve needs --as <id>, or POC_APPROVER in .envrc.local"
  id_valid "$as" || fail "the approver '$as' is not a valid ID"
  need_settings POC_SECRET_READ_CMD
  name="$(env_value "$as" NAME)"
  [[ -n "$name" ]] || fail "build/approvers/keys.env holds no key of $as"
  keysets_view || fail "mgmtd did not answer. Run: mise run harness:status"
  before="$(printf '%s' "$VIEW" | jq -c '.pending["mgmt-keys"] // empty')"
  [[ -n "$before" ]] || fail "mgmtd holds no pending mgmt-keys set"
  [[ "$(printf '%s' "$VIEW" | jq -r '.quorumOnly["mgmt-keys"] // false')" != true ]] \
    || fail "the pending mgmt-keys set is an emergency change that only three recovery signatures adopt, so an approver signature counts for nothing. Nothing was signed"
  make_work
  printf '%s\n' "$before" >"$WORK/shown.env"
  printf '%s' "$VIEW" | jq -c '.classes["mgmt-keys"].envelope' >"$WORK/held.env"
  echo "mode:      planned (two platform approvers and mgmtd)" >&2
  mise run keysetctl -- show --envelope "$WORK/shown.env" --held "$WORK/held.env" >&2 || fail "keysetctl could not show the pending set"
  if ((!yes)); then
    [[ -t 0 ]] || fail "no terminal to ask for a yes, so nothing was signed. Run it again with --yes"
    read -r -p "Approve this mgmt-keys set as $as? [y/N] " reply >&2 || reply=""
    [[ "$reply" == y || "$reply" == yes ]] || fail "not approved, so nothing was signed"
  fi
  keysets_view || fail "mgmtd did not answer. Nothing was signed"
  after="$(printf '%s' "$VIEW" | jq -c '.pending["mgmt-keys"] // empty')"
  [[ "$after" == "$before" ]] || fail "the pending set changed after it was shown, so nothing was signed. Run the command again"
  expect_file="$WORK/expect.json"
  if [[ -n "$expect_arg" ]]; then
    expect_file="$expect_arg"
  else
    jq -r '.payload | @base64d' "$WORK/shown.env" >"$expect_file" || fail "the pending set has no payload"
  fi
  sig="$(approver_seed_sign "$name" keyset sign --id "$as" --envelope "$WORK/shown.env" --expect "$expect_file")" \
    || fail "$as could not sign ($(printf '%s' "$sig" | jq -r '.error // empty' 2>/dev/null || true))"
  printf '%s' "$sig" | jq -er .sig | mise run mgmt -- keysets sign --class mgmt-keys --id "$as" \
    || fail "mgmtd refused the approval of $as"
  cache_adopted mgmt-keys
}

case "${1:-}" in
  approve) shift; cmd_approve "$@" ;;
  init) shift; cmd_init "$@" ;;
  mgmt-key) shift; cmd_mgmt_key "$@" ;;
  show) shift; cmd_show "$@" ;;
  restore) shift; cmd_restore "$@" ;;
  serve) shift; cmd_serve "$@" ;;
  help | -h | --help) usage ;;
  *) usage >&2; exit 2 ;;
esac
