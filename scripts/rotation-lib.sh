# Helpers that scripts/pki-rotate-intermediate.sh, scripts/pki-rotate-root.sh and scripts/mgmt-rotate-key.sh share. Source it after
# scripts/lib.sh. Scripts that sign key sets also source scripts/recovery-seed.sh and scripts/keysets-lib.sh first, and define
# fail <message>. It holds public data only: key sets, certificates, digests and signatures. No helper reads or holds a seed or a key.

# der_sha256 <standard base64 of a DER certificate> prints the SHA-256 of the DER as lowercase hex.
der_sha256() { printf '%s' "$1" | base64 -d | shasum -a 256 | cut -d' ' -f1; }

# pem_bodies prints the base64 body of each certificate on standard input, one line for each.
pem_bodies() {
  awk '/-----BEGIN CERTIFICATE-----/ { on = 1; body = ""; next } /-----END CERTIFICATE-----/ { on = 0; print body; next } on { gsub(/[[:space:]]/, ""); body = body $0 }'
}

# b64_to_pem <standard base64 of a DER certificate> prints the PEM text of the certificate.
b64_to_pem() {
  printf '%s\n' '-----BEGIN CERTIFICATE-----'
  printf '%s' "$1" | fold -w 64
  printf '\n%s\n' '-----END CERTIFICATE-----'
}

# held_roots <key set view as JSON> prints the standard base64 DER of each root in the held env-roots set, one on each line. It prints
# nothing when mgmtd holds no env-roots set.
held_roots() {
  printf '%s' "$1" | jq -r '.classes["env-roots"].envelope.payload // empty | @base64d | fromjson | .keys[].data'
}

# retired_root <hex SHA-256> succeeds when build/pki/retired-roots.env names the root.
retired_root() {
  [[ -f "$BUILD_ROOT/pki/retired-roots.env" ]] && grep -q "^ROOT_SHA256=$1 " "$BUILD_ROOT/pki/retired-roots.env"
}

# env_field <file> <name> prints the value of NAME in an env file of build/pki, or nothing. The file holds public data and is never sourced.
env_field() {
  [[ -f "$1" ]] || return 0
  sed -n "s/^$2=//p" "$1" | head -n 1
}

# set_version <class> prints epoch.counter of the held set of the class in $VIEW, or nothing.
set_version() {
  printf '%s' "$VIEW" | jq -r --arg c "$1" '.classes[$c].version // empty | "\(.epoch).\(.counter)"'
}

# error_of <output of a ctl call> prints the error text of an error line, or nothing.
error_of() { printf '%s' "$1" | jq -r '.error // empty' 2>/dev/null || true; }

# quorum_sign <class> <expect file> signs the pending set of the class with each signer of SIGNERS, in its own seed pipe, and gives each
# signature to mgmtd. A signer signs only a payload that equals the expect file. It stops early when mgmtd adopts the set. The caller
# picked SIGNERS with pick_signers, so no refusal comes after a seed read for a reason that it could have checked first.
quorum_sign() {
  local class="$1" expect="$2" signer pending sig
  for signer in "${SIGNERS[@]}"; do
    keysets_view || fail "mgmtd did not answer. A pending $class set can stay. Look at: mise run keysets -- show"
    pending="$(printf '%s' "$VIEW" | jq -c --arg c "$class" '.pending[$c] // empty')"
    [[ -n "$pending" ]] || break
    printf '%s\n' "$pending" >"$WORK/pending.env"
    sig="$(recovery_seed_sign "$(rk_value "$signer" NAME)" --id "recovery-$signer" --envelope "$WORK/pending.env" --expect "$expect")" \
      || fail "recovery-$signer could not sign ($(error_of "$sig")). A pending $class set can stay. Look at: mise run keysets -- show"
    printf '%s' "$sig" | jq -r .sig | mise run mgmt -- keysets sign --class "$class" --id "recovery-$signer" >/dev/null \
      || fail "mgmtd refused the signature of recovery-$signer. A pending $class set can stay. Look at: mise run keysets -- show"
  done
  keysets_view || fail "mgmtd did not answer after the signatures. Look at: mise run keysets -- show"
  cache_adopted_view "$class"
}

# wait_acks <class> <epoch.counter> <seconds> waits until mgmtd holds the class at that version or higher, and each cell of the ack set
# acknowledged it. It sets WAIT_REASON and fails after the time.
wait_acks() {
  local class="$1" want="$2" end=$((SECONDS + $3)) got unacked
  while :; do
    if keysets_view; then
      got="$(printf '%s' "$VIEW" | jq -r --arg c "$class" '.classes[$c].version // empty | .epoch * 1000000000 + .counter')"
      unacked="$(printf '%s' "$VIEW" | jq -r --arg c "$class" '(.classes[$c].unacked // []) | join(",")')"
      if [[ -n "$got" ]] && ((got >= ${want%%.*} * 1000000000 + ${want#*.})) && [[ -z "$unacked" ]]; then return 0; fi
    else
      got="" unacked="mgmtd did not answer"
    fi
    if ((SECONDS >= end)); then
      WAIT_REASON="after $3 s mgmtd holds $class at ${got:-no version}, and the cells that did not acknowledge it are: ${unacked:-none}"
      return 1
    fi
    sleep "${ROTATE_POLL:-3}"
  done
}
