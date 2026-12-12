#!/usr/bin/env bash
# Rotate the password of the role spire of the SPIRE datastore in the cluster $CELL: spire-datastore-rotate.sh [--check | --init].
# With no flag:
#   1. Refuse when spire-datastore-0 is not Ready, when Secret spire-datastore does not exist, or when a SPIRE server pod of
#      SPIRE_SERVER_REPLICAS is not Ready. When build/gate/m13-rotation shows that an earlier run changed the role, the servers can be
#      down for that reason, so their check is skipped. A record at the step start skips it only when the password of the Secret no
#      longer signs in.
#   2. Read the old password from Secret spire-datastore into memory, and make a new one of 32 letters and digits in memory.
#   3. Write build/gate/m13-rotation. It holds the start time and the last step, and no password.
#   4. Run ALTER ROLE spire through psql in spire-datastore-0, over the local socket. psql reads the statement on standard input, and
#      the session turns statement logging off first, so no log line of PostgreSQL holds the password.
#   5. Replace the password in Secret spire-datastore with a JSON merge patch on the standard input of kubectl patch.
#   6. Restart spire-server-0 at once and wait until it is Ready, then restart spire-server-1 at once, and so on. SPIRE closes idle
#      datastore connections after 30 s, so a server that waits loses its pool and cannot open a new connection with the old password.
#      Each new pod stages the new password from the Secret.
#   7. Check over TCP to the pod address that the new password signs in and the old one fails. The image trusts the socket and the
#      loopback, so the check uses the pod address, where the password rule applies. Both results together show that the rule applies.
#   8. Remove build/gate/m13-rotation, and print one JSON line.
# A run that stops after step 4 keeps build/gate/m13-rotation. The same command repairs it: the role takes a new password over the
# socket, which needs no password, and the Secret and the servers follow.
#   --check  Change nothing. Print one JSON line with the record, the Ready servers, the datastore and whether the password of the Secret
#            signs in. Exit 1 when a rotation is left halfway, a server or the datastore is not Ready, or the password does not sign in.
#   --init   Make Secret spire-datastore with a new password when it does not exist, for a cluster whose Password generator cannot run.
#            PostgreSQL reads it at its first start. When the Secret exists, change nothing. Refuse while ExternalSecret spire-datastore
#            exists and has not synced, because its first sync writes another password over the Secret.
# ExternalSecret spire-datastore uses refreshPolicy CreatedOnce and creationPolicy Orphan. It writes the Secret once, at its first sync,
# so it does not write the old password back over the patch. A new ExternalSecret object writes a new password.
# No password reaches an argument list, a file, a log line or the output. Each one moves through a shell variable and a pipe. An error
# line never echoes standard input: the psql and patch errors are not printed. SPIRE_RESTART_WAIT and SPIRE_POLL set the restart wait.
source "$(dirname "$0")/lib.sh"

name=spire:rotate-datastore-password
ns=spire-system
record="$BUILD_ROOT/gate/m13-rotation"
mode=rotate
case "${1:-}" in
  "") ;;
  --check) mode=check ;;
  --init) mode=init ;;
  *) json_fail "$name" "usage: spire-datastore-rotate.sh [--check | --init]" ;;
esac
(($# <= 1)) || json_fail "$name" "usage: spire-datastore-rotate.sh [--check | --init]"
[[ "${SPIRE_DATASTORE:-sqlite3}" == postgres ]] \
  || json_fail "$name" "the SPIRE servers of $CELL_NAME keep SQLite, so they have no datastore password. Run: CELL=dev-cp mise run spire:rotate-datastore-password"
server_pods="$(spire_server_pods 2>&1)" || json_fail "$name" "$server_pods"

# new_password prints 32 characters from the 62 letters and digits. head closes the pipe after 32, so tr ends with SIGPIPE.
new_password() { LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 32 || true; }

# secret_password prints the password of Secret spire-datastore on standard output, for a variable of the caller. It fails when the
# Secret or its key is absent.
secret_password() {
  k -n "$ns" get secret spire-datastore -o json 2>/dev/null | jq -er '.data.password // empty | @base64d' 2>/dev/null
}

# secret_exists succeeds when Secret spire-datastore exists. It reads only the metadata.
secret_exists() { k -n "$ns" get secret spire-datastore -o json 2>/dev/null | jq -e '.metadata.name == "spire-datastore"' >/dev/null 2>&1; }

datastore_ready() {
  k -n "$ns" get pod spire-datastore-0 -o json 2>/dev/null | jq -e '.metadata.deletionTimestamp == null
    and any(.status.conditions[]?; .type == "Ready" and .status == "True")' >/dev/null 2>&1
}

# sign_in <pod address> reads a password on standard input and signs in as spire over TCP from inside spire-datastore-0. It succeeds
# when the sign-in works, returns 1 when PostgreSQL refuses the password, and 2 on any other error. The password reaches psql through
# its environment inside the pod, never through an argument.
sign_in() {
  local err rc=0
  err="$(k -n "$ns" exec -i spire-datastore-0 -c postgres -- sh -c 'IFS= read -r PGPASSWORD; export PGPASSWORD; exec psql -X -w -q -h "$1" -U spire -d spire -tAc "select 1"' _ "$1" 2>&1 >/dev/null)" || rc=$?
  ((rc != 0)) || return 0
  [[ "$err" != *"password authentication failed"* ]] || return 1
  return 2
}

pod_ip() { k -n "$ns" get pod spire-datastore-0 -o jsonpath='{.status.podIP}' 2>/dev/null; }

# ready_servers prints the server pods that are Ready, one a line.
ready_servers() {
  local pod
  for pod in $server_pods; do
    if spire_server_pod_ready "$pod"; then echo "$pod"; fi
  done
}

if [[ "$mode" == init ]]; then
  if secret_exists; then
    log "Secret $ns/spire-datastore exists, so --init changes nothing"
    jq -nc '{created: false, secret: "spire-system/spire-datastore"}'
    exit 0
  fi
  es_rc=0 es_text=""
  es="$(k -n "$ns" get externalsecret spire-datastore --ignore-not-found -o json 2>/dev/null)" || es_rc=$?
  if ((es_rc != 0)); then
    es_text="$(k -n "$ns" get externalsecret spire-datastore --ignore-not-found -o json 2>&1 >/dev/null || true)"
    [[ "$es_text" == *"the server doesn't have a resource type"* ]] \
      || json_fail "$name" "could not read ExternalSecret $ns/spire-datastore, so nothing changed. Read: mise x -- kubectl --context kind-$CELL_NAME -n $ns get externalsecret spire-datastore"
  elif [[ -n "$es" ]]; then
    synced="$(printf '%s' "$es" | jq -r '.status.syncedResourceVersion // ""' 2>/dev/null)" \
      || json_fail "$name" "could not read ExternalSecret $ns/spire-datastore, so nothing changed"
    [[ -n "$synced" ]] \
      || json_fail "$name" "ExternalSecret $ns/spire-datastore exists and has not synced. Its first sync writes another password over the Secret, so --init would leave PostgreSQL and the Secret apart, and nothing changed. Wait for its sync, or delete ExternalSecret $ns/spire-datastore first"
  fi
  new_pw="$(new_password)"
  [[ "$new_pw" =~ ^[A-Za-z0-9]{32}$ ]] || json_fail "$name" "could not make a random password"
  printf '%s' "$new_pw" | jq -Rc '{apiVersion: "v1", kind: "Secret", type: "Opaque",
      metadata: {name: "spire-datastore", namespace: "spire-system", labels: {"app.kubernetes.io/name": "spire-datastore"}},
      data: {password: @base64}}' \
    | k create -f - >/dev/null 2>&1 \
    || json_fail "$name" "could not create Secret $ns/spire-datastore. Read: mise x -- kubectl --context kind-$CELL_NAME -n $ns get secret spire-datastore"
  unset new_pw
  log "created Secret $ns/spire-datastore with a new password"
  jq -nc '{created: true, secret: "spire-system/spire-datastore"}'
  exit 0
fi

if [[ "$mode" == check ]]; then
  pending=false signs=false ds=false
  [[ ! -e "$record" ]] || pending=true
  ready="$(ready_servers)"
  if datastore_ready; then ds=true; fi
  if [[ "$ds" == true ]] && ip="$(pod_ip)" && [[ -n "$ip" ]] && old_pw="$(secret_password)"; then
    if printf '%s\n' "$old_pw" | sign_in "$ip"; then signs=true; fi
  fi
  unset old_pw
  out="$(jq -nc --argjson pending "$pending" --arg ready "$ready" --arg want "$server_pods" --argjson ds "$ds" --argjson signs "$signs" '
    ($ready | split("\n") | map(select(length > 0))) as $r | ($want | split("\n") | map(select(length > 0))) as $w
    | {rotationPending: $pending, servers: {ready: ($r | length), want: ($w | length), notReady: ($w - $r)}, datastore: $ds, secretSignsIn: $signs}
    | .ok = (($pending | not) and .servers.ready == .servers.want and $ds and $signs)')"
  printf '%s\n' "$out"
  [[ "$out" == *'"ok":true'* ]] || exit 1
  exit 0
fi

begun=$SECONDS
datastore_ready || json_fail "$name" "spire-datastore-0 of $CELL_NAME is not Ready, so nothing changed. Read: mise x -- kubectl --context kind-$CELL_NAME -n $ns describe pod spire-datastore-0"
secret_exists \
  || json_fail "$name" "Secret $ns/spire-datastore does not exist, so nothing changed. Run: CELL=$CELL_NAME mise run spire:rotate-datastore-password -- --init, then run this command again"
ip="$(pod_ip)" && [[ -n "$ip" ]] || json_fail "$name" "spire-datastore-0 of $CELL_NAME has no pod address, so nothing changed"
old_pw="$(secret_password)" || old_pw=""
[[ -n "$old_pw" ]] || log "Secret $ns/spire-datastore holds no password, so the check of the old password is skipped"
check_servers=1
if [[ -e "$record" ]]; then
  last_step="$(sed -n 's/^STEP=//p' "$record" | tail -n 1)"
  case "$last_step" in
    altered | patched | restarted-*) check_servers=0 ;;
    *)
      if [[ -n "$old_pw" ]] && printf '%s\n' "$old_pw" | sign_in "$ip"; then
        log "build/gate/m13-rotation shows an earlier rotation that stopped before the role changed, so this run checks the servers"
      else
        check_servers=0
      fi ;;
  esac
  ((check_servers)) || log "build/gate/m13-rotation shows that an earlier rotation stopped halfway, so this run repairs it"
else
  if [[ -n "$old_pw" ]]; then
    rc=0
    printf '%s\n' "$old_pw" | sign_in "$ip" || rc=$?
    if ((rc == 1)); then
      check_servers=0
      log "Secret $ns/spire-datastore and the role spire hold different passwords and no rotation record exists, so this run repairs it"
    fi
  fi
fi
if ((check_servers)); then
  for pod in $server_pods; do
    spire_server_pod_ready "$pod" \
      || json_fail "$name" "the SPIRE server $pod of $CELL_NAME is not Ready, so a rotation would leave no server to serve, and nothing changed. Run: CELL=$CELL_NAME mise run cell:verify"
  done
fi
new_pw="$(new_password)"
[[ "$new_pw" =~ ^[A-Za-z0-9]{32}$ ]] || json_fail "$name" "could not make a random password, and nothing changed"

mkdir -p "$(dirname "$record")" || json_fail "$name" "could not create $(dirname "$record")"
printf 'STARTED=%s\nSTEP=start\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$record" || json_fail "$name" "could not write $record"
step() { printf 'STEP=%s\n' "$1" >>"$record"; }
repair="mise run spire:rotate-datastore-password"

printf "SET log_statement = 'none';\nSET log_min_error_statement = 'panic';\nALTER ROLE spire PASSWORD '%s';\n" "$new_pw" \
  | k -n "$ns" exec -i spire-datastore-0 -c postgres -- psql -X -q -v ON_ERROR_STOP=1 -h /var/run/postgresql -U spire -d spire >/dev/null 2>&1 \
  || json_fail "$name" "psql in spire-datastore-0 did not take the new password. The role can hold either password, and $record stays" repair="$repair"
step altered
printf '%s' "$new_pw" | jq -Rc '{data: {password: @base64}, metadata: {annotations: {"kubectl.kubernetes.io/last-applied-configuration": null}}}' \
  | k -n "$ns" patch secret spire-datastore --type merge --patch-file /dev/stdin >/dev/null 2>&1 \
  || json_fail "$name" "could not patch Secret $ns/spire-datastore, and the role holds a password that the Secret does not. $record stays" repair="$repair"
step patched
log "the role spire and Secret $ns/spire-datastore hold the new password"

for pod in $server_pods; do
  if ! err="$(spire_server_restart_pod "$pod" 2>&1)"; then
    json_fail "$name" "the restart of $pod failed: $err. $record stays" repair="$repair"
  fi
  step "restarted-$pod"
  log "restarted $pod with the new password"
done

rc=0
printf '%s\n' "$new_pw" | sign_in "$ip" || rc=$?
((rc == 0)) \
  || json_fail "$name" "the new password does not sign in over the address of spire-datastore-0, so the role does not hold it or the check path does not check passwords. $record stays" repair="$repair"
if [[ -n "$old_pw" ]]; then
  rc=0
  printf '%s\n' "$old_pw" | sign_in "$ip" || rc=$?
  case "$rc" in
    1) log "the old password no longer signs in over the address of spire-datastore-0" ;;
    0) json_fail "$name" "the old password still signs in to the datastore. $record stays" repair="$repair" ;;
    *) json_fail "$name" "the check of the old password could not reach the datastore. $record stays" repair="$repair" ;;
  esac
fi
unset old_pw new_pw
rm -f "$record"
log "rotated the datastore password of $CELL_NAME in $((SECONDS - begun))s"
jq -nc --arg pods "$server_pods" --argjson secs "$((SECONDS - begun))" \
  '{rotated: true, secret: "spire-system/spire-datastore", role: "spire", restarted: ($pods | split("\n") | map(select(length > 0))), seconds: $secs}'
