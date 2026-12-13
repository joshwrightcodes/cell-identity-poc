#!/usr/bin/env bash
# Replace the intermediate CA of each SPIRE server in the cluster $CELL with a new one: pki-rotate-intermediate.sh [--server <n> | --all].
# The owner starts this script, because it reads the root CA key. No unattended script or gate runs it.
# Each server pod spire-server-<n> has its own intermediate CA. --server <n> rotates the one of ordinal n, and --all (the default) rotates
# the one of each ordinal of SPIRE_SERVER_REPLICAS. The first run of --all in a cluster makes the pairs of the ordinals.
#   1. Read the certificate of the root CA from the secret manager, and refuse a root that is not one of the certificates in
#      <cluster>/spire-server/root-cert, a root that build/pki/retired-roots.env names, and a root that is not in the env-roots key set
#      that mgmtd holds. A cluster whose mgmtd holds no env-roots set has no such check.
#   2. For each chosen ordinal, read the key and the certificate of the root CA, and let pkigen sign a new intermediate. The root key goes
#      through pipes only.
#   3. Write build/pki/intermediate-rotating, then the new key and certificate of each ordinal n to the remote keys
#      <cluster>/spire-server-<n>/intermediate-key and <cluster>/spire-server-<n>/intermediate-cert.
#   4. Run secrets:connect, which syncs Secret spire-upstream now, and check that the Secret holds the new certificate of each ordinal
#      in its key intermediate-cert-<n>.
#   5. Restart the chosen server pods one at a time, so that each signs a new CA through its new intermediate. Each pod is Ready
#      before the next one stops, and the other servers keep serving.
#   6. After the restart of each pod, check that its active X.509 authority names its new intermediate as the upstream authority.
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
# PKI_ROTATE_CHECK_WAIT bounds each check in seconds. The default is 120.
# The root key stays in pipes. Each new intermediate key stays in a shell variable and a pipe. No step prints a key or writes one to disk.
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/rotation-lib.sh"

usage="usage: pki-rotate-intermediate.sh [--server <n> | --all]"
choice=all
while (($#)); do
  case "$1" in
    --all) choice=all; shift ;;
    --server)
      [[ "${2:-}" =~ ^[0-9]$ ]] || die "--server takes the ordinal of a server pod, such as 0. $usage"
      choice="$2"
      shift 2 ;;
    *) die "$usage" ;;
  esac
done

runs_spire_server=0
for entry in "${COMPONENTS[@]}"; do
  [[ "${entry%%:*}" == spire-server ]] && runs_spire_server=1
done
((runs_spire_server)) || die "cluster $CELL_NAME runs no SPIRE server in harness/topology.yaml. Run: CELL=dev-cp mise run pki:rotate-intermediate"
[[ "${SPIRE_UPSTREAM:-}" == disk ]] || die "the SPIRE server of $CELL_NAME has no upstream authority, so it has no intermediate CA. Run: CELL=dev-cp mise run pki:rotate-intermediate"
server_pods="$(spire_server_pods)" || exit 1
replicas="$(printf '%s\n' "$server_pods" | wc -l | tr -d ' ')"
if [[ "$choice" == all ]]; then
  ordinals="$(seq 0 $((replicas - 1)))"
else
  ((choice < replicas)) || die "--server $choice names no server of $CELL_NAME, which runs $replicas (spire-server-0 to spire-server-$((replicas - 1)))"
  ordinals="$choice"
fi

load_local_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_ROOT_CA
# POC_ROOT_CA is required only while build/pki/root.env is absent, and pki_active_root decides that.
for name in POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD; do
  [[ -n "${!name:-}" ]] || die "$name is not set. Copy it from .envrc.local.example to .envrc.local and complete it. direnv loads .envrc.local after you run direnv allow, and this script reads it when a setting is unset"
done
days="${PKI_INTERMEDIATE_DAYS:-30}"
[[ "$days" =~ ^[1-9][0-9]*$ ]] || die "PKI_INTERMEDIATE_DAYS '$days' is not a whole number of days"
check_wait="${PKI_ROTATE_CHECK_WAIT:-120}"

# pki <args...> runs pkigen with standard input. A failure prints one JSON error line, which
# carries no key material.
pki() { (cd "$ROOT" && mise run pki -- "$@"); }

root="$(pki_active_root)" || die "no active root CA. Set POC_ROOT_CA to <item>/<section> in .envrc.local"
log "the active root CA is $root"
trusted_name="$(secret_name "$CELL_NAME" spire-server root-cert)"
root_cert_name="$(secret_name "${root%%/*}" "${root#*/}" cert)"
marker="$BUILD_ROOT/pki/intermediate-rotating"
legacy_marker="$BUILD_ROOT/gate/m15-intermediate-rotated"
again="CELL=$CELL_NAME mise run pki:rotate-intermediate -- $([[ "$choice" == all ]] && echo --all || echo "--server $choice")"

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

# want_ski[n] is the subject key ID of the new intermediate of ordinal n.
want_ski=()
mkdir -p "$(dirname "$marker")"
for n in $ordinals; do
  key_name="$(secret_name "$CELL_NAME" "spire-server-$n" intermediate-key)"
  cert_name="$(secret_name "$CELL_NAME" "spire-server-$n" intermediate-cert)"
  inter="$(pki_root_bundle "$root" | pki intermediate --days "$days")" || die "could not read the root CA $root, or pkigen could not sign an intermediate"
  key="$(printf '%s\n' "$inter" | pki key)" || die "pkigen could not print the key"
  cert="$(printf '%s\n' "$inter" | pki cert)" || die "pkigen could not print the certificate"
  unset inter
  info="$(printf '%s\n' "$cert" | pki info)" || die "pkigen could not read the new certificate"
  want_ski[n]="$(jq -r '.subject_key_id' <<<"$info")"
  log "signed a new intermediate for spire-server-$n with subject key ID ${want_ski[n]}, valid until $(jq -r '.not_after' <<<"$info")"

  # The certificate goes second, so a reader of the pair never sees a new certificate with an old key.
  [[ -e "$marker" ]] || date -u '+%Y-%m-%dT%H:%M:%SZ' >"$marker"
  printf '%s\n' "$key" | bash -c "$POC_SECRET_WRITE_CMD" _ "$key_name" \
    || die "POC_SECRET_WRITE_CMD failed for $key_name. The marker $marker stays. Run: $again again"
  unset key
  printf '%s\n' "$cert" | bash -c "$POC_SECRET_WRITE_CMD" _ "$cert_name" \
    || die "POC_SECRET_WRITE_CMD failed for $cert_name. The key is new and the certificate is old, and the marker $marker stays. Run: $again again"
  log "wrote the new intermediate of spire-server-$n to $key_name and $cert_name"
done

"$ROOT/scripts/secrets-connect.sh" || die "secrets:connect failed. Fix the cause, then run: CELL=$CELL_NAME mise run secrets:connect, and then $again"
# secrets:connect waits for a refresh of the ExternalSecret after its force sync. The Secret must
# also hold each new certificate before the restart, or the new server signs with the old one.
secret_ski() {
  k -n spire-system get secret spire-upstream -o "jsonpath={.data.intermediate-cert-$1}" | base64 -d | pki info | jq -r '.subject_key_id'
}
for n in $ordinals; do
  end=$((SECONDS + check_wait))
  until got="$(secret_ski "$n" 2>/dev/null)" && [[ "$got" == "${want_ski[n]}" ]]; do
    if ((SECONDS >= end)); then
      die "Secret spire-system/spire-upstream does not hold the new intermediate ${want_ski[n]} in intermediate-cert-$n, so the restart would keep the old one. Run: CELL=$CELL_NAME mise run secrets:connect, then $again"
    fi
    sleep 5
  done
done
log "Secret spire-system/spire-upstream holds the new intermediates"

# active_upstream <pod> prints the subject key ID of the upstream authority of the active X.509 authority of the server pod.
active_upstream() {
  k -n spire-system exec "$1" -c spire-server -- /opt/spire/bin/spire-server localauthority x509 show \
    -socketPath /run/spire/sockets/api.sock -output json | jq -r '.active.upstream_authority_subject_key_id // ""'
}
for n in $ordinals; do
  pod="spire-server-$n"
  if ! err="$(spire_server_restart_pod "$pod" 2>&1)"; then
    die "the restart of the SPIRE server $pod failed: $err. Run: $again"
  fi
  end=$((SECONDS + check_wait))
  until got="$(active_upstream "$pod" 2>/dev/null)" && [[ "$got" == "${want_ski[n]}" ]]; do
    if ((SECONDS >= end)); then
      die "the active X.509 authority of the SPIRE server $pod has the upstream authority '${got:-unknown}', and its new intermediate is ${want_ski[n]}. Read the server log: mise x -- kubectl --context kind-$CELL_NAME -n spire-system logs $pod -c spire-server"
    fi
    sleep 5
  done
  log "the active X.509 authority of the SPIRE server $pod chains to the new intermediate ${want_ski[n]}"
done
rm -f "$marker" "$legacy_marker"

RESTART_SCOPE=harness "$ROOT/scripts/restart.sh" \
  || die "the intermediate rotated and each SPIRE server chains to it, but the restart of the harness Deployments failed. Run it in the worktree that rendered the harness, because it reads build/$CELL_NAME/bundles: CELL=$CELL_NAME mise run cell:restart"
