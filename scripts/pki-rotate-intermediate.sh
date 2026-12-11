#!/usr/bin/env bash
# Replace the intermediate CA of the SPIRE server in the cluster $CELL with a new one.
# The owner starts this script, because it reads the root CA key. No unattended script or gate runs it.
#   1. Read the certificate of the root CA from the secret manager, and refuse a root that is not one of the certificates in
#      <cluster>/spire-server/root-cert, a root that build/pki/retired-roots.env names, and a root that is not in the env-roots key set
#      that mgmtd holds. A cluster whose mgmtd holds no env-roots set has no such check.
#   2. Read the key and the certificate of the root CA, and let pkigen sign a new intermediate. The root key goes through pipes only.
#   3. Write build/pki/intermediate-rotating, then the new key and certificate to the remote keys
#      <cluster>/spire-server/intermediate-key and <cluster>/spire-server/intermediate-cert.
#   4. Run secrets:connect, which syncs Secret spire-upstream now, and check that the Secret holds
#      the new certificate.
#   5. Restart the SPIRE server, so that it signs a new CA through the new intermediate.
#   6. Check that the active X.509 authority of the server names the new intermediate as its
#      upstream authority.
#   7. Remove build/pki/intermediate-rotating and build/gate/m15-intermediate-rotated, the marker of older gate runs. A failure after the
#      first write keeps both markers, so that a later run knows that a rotation did not end.
#   8. Restart the harness Deployments, so that each SPIRE agent attests again. This restart reads build/<cluster>/bundles, which only
#      the worktree that rendered the harness holds. A failure here exits with status 1 after the rotation ended, and names the command
#      that finishes the restart.
# Every remote key has three parts, <item>/<section>/<field>, and the script builds each one with secret_name.
# Three settings come from .envrc.local, next to the two of secrets:connect:
#   POC_SECRET_READ_CMD   a command that prints the value of the remote key "$1"
#   POC_SECRET_WRITE_CMD  a command that stores standard input at the remote key "$1"
#   POC_ROOT_CA           the <item>/<section> of the root CA, with the fields key and cert
# build/pki/root.env names the active root with ROOT_CA. When that file exists, POC_ROOT_CA is not needed.
# PKI_INTERMEDIATE_DAYS sets the validity of the new intermediate. The default is 30.
# PKI_ROTATE_CHECK_WAIT bounds the last check in seconds. The default is 120.
# The root key stays in pipes. The new intermediate key stays in a shell variable and a pipe. No step prints a key or writes one to disk.
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/rotation-lib.sh"

runs_spire_server=0
for entry in "${COMPONENTS[@]}"; do
  [[ "${entry%%:*}" == spire-server ]] && runs_spire_server=1
done
((runs_spire_server)) || die "cluster $CELL_NAME runs no SPIRE server in harness/topology.yaml. Run: CELL=dev-cp mise run pki:rotate-intermediate"
[[ "${SPIRE_UPSTREAM:-}" == disk ]] || die "the SPIRE server of $CELL_NAME has no upstream authority, so it has no intermediate CA. Run: CELL=dev-cp mise run pki:rotate-intermediate"

load_local_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_ROOT_CA
# POC_ROOT_CA is required only while build/pki/root.env is absent, and pki_active_root decides that.
for name in POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD; do
  [[ -n "${!name:-}" ]] || die "$name is not set. Copy it from .envrc.local.example to .envrc.local and complete it. direnv loads .envrc.local after you run direnv allow, and this script reads it when a setting is unset"
done
days="${PKI_INTERMEDIATE_DAYS:-30}"
[[ "$days" =~ ^[1-9][0-9]*$ ]] || die "PKI_INTERMEDIATE_DAYS '$days' is not a whole number of days"

# pki <args...> runs pkigen with standard input. A failure prints one JSON error line, which
# carries no key material.
pki() { (cd "$ROOT" && mise run pki -- "$@"); }

root="$(pki_active_root)" || die "no active root CA. Set POC_ROOT_CA to <item>/<section> in .envrc.local"
log "the active root CA is $root"
trusted_name="$(secret_name "$CELL_NAME" spire-server root-cert)"
root_cert_name="$(secret_name "${root%%/*}" "${root#*/}" cert)"
key_name="$(secret_name "$CELL_NAME" spire-server intermediate-key)"
cert_name="$(secret_name "$CELL_NAME" spire-server intermediate-cert)"
marker="$BUILD_ROOT/pki/intermediate-rotating"
legacy_marker="$BUILD_ROOT/gate/m15-intermediate-rotated"

# These two reads hold certificates only. The root key is not in them.
trusted="$(bash -c "$POC_SECRET_READ_CMD" _ "$trusted_name" | pem_bodies)" || die "POC_SECRET_READ_CMD failed for $trusted_name"
[[ -n "$trusted" ]] || die "$trusted_name holds no certificate"
have="$(bash -c "$POC_SECRET_READ_CMD" _ "$root_cert_name" | pem_bodies)" || die "POC_SECRET_READ_CMD failed for the root CA certificate $root_cert_name"
[[ -n "$have" ]] || die "$root_cert_name holds no certificate"
grep -qxF "$have" <<<"$trusted" || die "the certificate at $root_cert_name is not one of the certificates in $trusted_name, so the server would not trust the new intermediate"
have_sha="$(der_sha256 "$have")"
! retired_root "$have_sha" || die "the root CA $root is retired, because build/pki/retired-roots.env names the digest $have_sha. Set POC_ROOT_CA to the active root"
view="$(cd "$ROOT" && mise run mgmt -- keysets get)" || die "mgmtd did not answer the read of its key sets, so the root CA $root cannot be checked against the env-roots set. Run: mise run harness:status"
held="$(held_roots "$view")" || die "mgmtd answered a key set view that this script cannot read"
if [[ -n "$held" ]]; then
  grep -qxF "$have" <<<"$held" || die "the root CA $root (digest $have_sha) is not in the env-roots set that mgmtd holds, so the cells would not trust the new intermediate. Run: mise run keysets -- show"
fi

inter="$(pki_root_bundle "$root" | pki intermediate --days "$days")" || die "could not read the root CA $root, or pkigen could not sign an intermediate"
key="$(printf '%s\n' "$inter" | pki key)" || die "pkigen could not print the key"
cert="$(printf '%s\n' "$inter" | pki cert)" || die "pkigen could not print the certificate"
unset inter
info="$(printf '%s\n' "$cert" | pki info)" || die "pkigen could not read the new certificate"
want_ski="$(jq -r '.subject_key_id' <<<"$info")"
log "signed a new intermediate with subject key ID $want_ski, valid until $(jq -r '.not_after' <<<"$info")"

# The certificate goes second, so a reader of the pair never sees a new certificate with an old key.
mkdir -p "$(dirname "$marker")"
date -u '+%Y-%m-%dT%H:%M:%SZ' >"$marker"
printf '%s\n' "$key" | bash -c "$POC_SECRET_WRITE_CMD" _ "$key_name" \
  || die "POC_SECRET_WRITE_CMD failed for $key_name. The marker $marker stays. Run: CELL=$CELL_NAME mise run pki:rotate-intermediate again"
unset key
printf '%s\n' "$cert" | bash -c "$POC_SECRET_WRITE_CMD" _ "$cert_name" \
  || die "POC_SECRET_WRITE_CMD failed for $cert_name. The key is new and the certificate is old, and the marker $marker stays. Run: CELL=$CELL_NAME mise run pki:rotate-intermediate again"
log "wrote the new intermediate to $key_name and $cert_name"

"$ROOT/scripts/secrets-connect.sh" || die "secrets:connect failed. Fix the cause, then run: CELL=$CELL_NAME mise run secrets:connect, and then CELL=$CELL_NAME mise run cell:restart"
# secrets:connect waits for a refresh of the ExternalSecret after its force sync. The Secret must
# also hold the new certificate before the restart, or the new server signs with the old one.
secret_ski() {
  k -n spire-system get secret spire-upstream -o jsonpath='{.data.intermediate-cert}' | base64 -d | pki info | jq -r '.subject_key_id'
}
end=$((SECONDS + ${PKI_ROTATE_CHECK_WAIT:-120}))
until got="$(secret_ski 2>/dev/null)" && [[ "$got" == "$want_ski" ]]; do
  if ((SECONDS >= end)); then
    die "Secret spire-system/spire-upstream does not hold the new intermediate $want_ski, so the restart would keep the old one. Run: CELL=$CELL_NAME mise run secrets:connect, then CELL=$CELL_NAME mise run cell:restart"
  fi
  sleep 5
done
log "Secret spire-system/spire-upstream holds the new intermediate"

RESTART_SCOPE=server "$ROOT/scripts/restart.sh" || die "the restart of the SPIRE server failed. Run: CELL=$CELL_NAME mise run cell:restart"

# active_upstream prints the subject key ID of the upstream authority of the active X.509 authority.
active_upstream() {
  k -n spire-system exec spire-server-0 -c spire-server -- /opt/spire/bin/spire-server localauthority x509 show \
    -socketPath /run/spire/sockets/api.sock -output json | jq -r '.active.upstream_authority_subject_key_id // ""'
}
end=$((SECONDS + ${PKI_ROTATE_CHECK_WAIT:-120}))
until got="$(active_upstream 2>/dev/null)" && [[ "$got" == "$want_ski" ]]; do
  if ((SECONDS >= end)); then
    die "the active X.509 authority of the SPIRE server has the upstream authority '${got:-unknown}', and the new intermediate is $want_ski. Read the server log: mise x -- kubectl --context kind-$CELL_NAME -n spire-system logs spire-server-0 -c spire-server"
  fi
  sleep 5
done
log "the active X.509 authority of the SPIRE server chains to the new intermediate $want_ski"
rm -f "$marker" "$legacy_marker"

RESTART_SCOPE=harness "$ROOT/scripts/restart.sh" \
  || die "the intermediate rotated and the SPIRE server chains to it, but the restart of the harness Deployments failed. Run it in the worktree that rendered the harness, because it reads build/$CELL_NAME/bundles: CELL=$CELL_NAME mise run cell:restart"
