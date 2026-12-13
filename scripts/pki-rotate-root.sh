#!/usr/bin/env bash
# Replace the root CA of the SPIRE server of dev-cp with a new one: mise run pki:rotate-root [-- --step add|switch|retire] [--emergency].
# The recovery quorum signs each change of the env-roots key set. The script reads no root CA key. It makes the new root in memory,
# and uses it in the same process.
#
#   add     Make a new root and one staged intermediate CA that it signs for each server pod spire-server-<n> (SPIRE_SERVER_REPLICAS). The
#           new root feeds the writes in one process, one at a time: the key and the certificate of the root at
#           <POC_ROOT_CA_ITEM>/root-<UTC yyyymmddThhmmssZ>, and for each ordinal n the key and the certificate of its staged intermediate at
#           <cluster>/spire-server-<n>/next-intermediate-key and next-intermediate-cert. Each write is a branch of one fan-out that
#           reads its value into memory and then writes it under a lock, and the exit status of each branch counts. A failure after a write prints the names that exist, so that the owner can delete
#           them. The script reads nothing back from <POC_ROOT_CA_ITEM>. build/pki/root-next.env then names the new root. Next, the
#           quorum signs an env-roots set with both roots, and <cluster>/spire-server/root-cert takes both certificates. secrets:connect
#           syncs the Secret, the SPIRE servers restart one at a time, and the script checks that the bundle of each server holds the new
#           root. Last, the renders of dev-cp and of the management copies run, and the script waits until each cell acknowledges the set.
#   switch  Check that the held env-roots set holds the new root and, unless --emergency, that each cell acknowledged it. Check that the
#           staged certificate of each ordinal chains to the new root. Both checks come before the marker and any write. For each ordinal n,
#           copy the staged key and then the staged certificate into <cluster>/spire-server-<n>/intermediate-key and intermediate-cert,
#           with one read and one write for each field. secrets:connect syncs the Secret, and the script checks it. The SPIRE servers
#           restart one at a time, each Ready before the next stops. After the restart of each pod, the script checks that the subject key ID
#           of .active.upstream_authority_subject_key_id of spire-server localauthority x509 show of that pod equals the one of its staged
#           certificate. A mismatch stops the step with exit status 1 and keeps build/pki/root-next.env, because the disk upstream authority keeps its
#           cached CA when a reload fails. After the check, build/pki/root-next.env becomes build/pki/root.env, and the harness
#           Deployments restart. That last restart reads build/dev-cp/bundles, so it belongs in the worktree that rendered the harness.
#   retire  The quorum signs an env-roots set with the new root alone, and root-cert takes the new certificate alone. The old root goes
#           into build/pki/retired-roots.env with its end time. The renders run, and the script waits until each cell acknowledges the
#           set. Unless --emergency, the step first waits until the lifetime of an SVID has passed since the switch (SWITCHED_AT in
#           build/pki/root.env), because an SVID that the old root signed must expire before the cells drop that root. The lifetime is
#           the larger of SPIRE_SVID_TTL (cells/dev-cp.env, or the slow-tier marker) and agent_ttl of the live server config.
#           PKI_ROTATE_SVID_TTL (in seconds) overrides it. The step writes RETIRE_ACKED to root.env after the acknowledgements, so a run that stops earlier
#           redoes the renders and the wait. The step writes RETIRE_SET (the version of the set) to root.env after the renders. When
#           the wait for acknowledgements times out, mgmtd holds the retire set and every cell that did not acknowledge has no stream at
#           the gateway, the step exits with status 4, writes no RETIRE_ACKED and prints one JSON line with the cells, the version and
#           the resume command. Those cells are cut off, and they keep the old root until they reconnect. The same command later only
#           waits for the acknowledgements, with no new signature or render, and then writes
#           RETIRE_ACKED. When mgmtd lacks the retire set or holds the old root, the rerun redoes the step from the proposal. A cell
#           with a stream that did not acknowledge, and any other failure, exit with status 1. The step runs no upstreamauthority command. The SPIRE server keeps the old root in its
#           bundle until the root expires.
#
# With no --step the script runs the three steps in order. Each step reads the held env-roots set, build/pki/root.env,
# build/pki/root-next.env and the active authority, and skips what they show as done. A run that stops goes on from its step when it
# runs again. --emergency makes each proposal an emergency change, which skips the change gate of mgmtd, and skips each wait for
# acknowledgements. A cell in an island trusts the old root until it reconnects.
# Exit status: 0 done, 1 failure, 2 usage, 4 retire waits for the acknowledgement of a cell that is cut off (resume with the same command).
# The script prints one JSON line on standard output: the digests of the old and the new root, the versions of the env-roots set after
# each step and the seconds of each step. A failure prints one JSON error line with the commands that are left.
#
# Settings in .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD, POC_SECRET_WRITE_CMD, POC_RECOVERY_SIGNERS, POC_ROOT_CA (only
# while build/pki/root.env is absent) and POC_ROOT_CA_ITEM (default: the item of the active root). PKI_ROOT_DAYS (default 365) and
# PKI_INTERMEDIATE_DAYS (default 30) set the validity. PKI_ROTATE_CHECK_WAIT (default 120) bounds the checks of the Secret, the
# bundle and the authority in seconds, and PKI_ROTATE_ACK_WAIT (default 300) the wait for acknowledgements.
# Root bundles, keys and seeds move only through pipes and fifos. A key sits only in a subshell variable with tracing off. No here-string,
# heredoc, file, trace or log line holds one. The fifos in build/work carry the bytes of the new root between processes and hold none.
export CELL=dev-cp
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/recovery-seed.sh"
source "$ROOT/scripts/keysets-lib.sh"
source "$ROOT/scripts/rotation-lib.sh"
cd "$ROOT"

step=all
emergency=0
while (($#)); do
  case "$1" in
    --step)
      step="${2:-}"
      shift 2 || { echo "error: --step takes add, switch or retire" >&2; exit 2; }
      case "$step" in add | switch | retire) ;; *) echo "error: --step takes add, switch or retire" >&2; exit 2 ;; esac
      ;;
    --emergency) emergency=1; shift ;;
    *) echo "usage: pki-rotate-root.sh [--step add|switch|retire] [--emergency]" >&2; exit 2 ;;
  esac
done
steps=(add switch retire)
[[ "$step" == all ]] || steps=("$step")

CUR=""
fail() {
  local left=() s on=0 extra="" cmds=""
  if ((emergency)); then extra=" --emergency"; fi
  for s in "${steps[@]}"; do
    [[ "$s" != "$CUR" ]] || on=1
    if ((on)); then left+=("mise run pki:rotate-root -- --step $s$extra"); fi
  done
  printf 'error: %s\n' "$*" >&2
  if ((${#left[@]} > 0)); then
    printf 'Commands that are left, in order:\n' >&2
    printf '  %s\n' "${left[@]}" >&2
    cmds="$(printf '%s\n' "${left[@]}")"
  fi
  jq -nc --arg time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg error "$*" --arg step "$CUR" --arg cmds "$cmds" \
    '{time: $time, level: "ERROR", msg: "pki-rotate-root failed", error: $error, step: $step, remaining: ($cmds | split("\n") | map(select(length > 0)))}'
  exit 1
}

need_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD
load_local_settings POC_ROOT_CA POC_ROOT_CA_ITEM POC_RECOVERY_SIGNERS
: "${SPIRE_TRUST_DOMAIN:?}"
root_days="${PKI_ROOT_DAYS:-365}"
inter_days="${PKI_INTERMEDIATE_DAYS:-30}"
check_wait="${PKI_ROTATE_CHECK_WAIT:-120}"
ack_wait="${PKI_ROTATE_ACK_WAIT:-300}"
for n in "$root_days" "$inter_days" "$check_wait" "$ack_wait"; do
  [[ "$n" =~ ^[1-9][0-9]*$ ]] || fail "PKI_ROOT_DAYS, PKI_INTERMEDIATE_DAYS, PKI_ROTATE_CHECK_WAIT and PKI_ROTATE_ACK_WAIT take whole numbers above 0"
done

pki_dir="$BUILD_ROOT/pki"
root_env="$pki_dir/root.env"
next_env="$pki_dir/root-next.env"
retired_env="$pki_dir/retired-roots.env"
marker="$pki_dir/intermediate-rotating"
legacy_marker="$BUILD_ROOT/gate/m15-intermediate-rotated"
trusted_name="$(secret_name "$CELL_NAME" spire-server root-cert)"
server_pods="$(spire_server_pods)" || fail "SPIRE_SERVER_REPLICAS of $CELL_NAME is not a server count from 1 to 9"
ordinals="$(printf '%s\n' "$server_pods" | sed 's/^spire-server-//')"

# ordinal_names <n> sets inter_key_name, inter_cert_name, next_key_name and next_cert_name to the remote keys of the server pod
# spire-server-<n>.
ordinal_names() {
  inter_key_name="$(secret_name "$CELL_NAME" "spire-server-$1" intermediate-key)" || fail "no remote key name for spire-server-$1"
  inter_cert_name="$(secret_name "$CELL_NAME" "spire-server-$1" intermediate-cert)" || fail "no remote key name for spire-server-$1"
  next_key_name="$(secret_name "$CELL_NAME" "spire-server-$1" next-intermediate-key)" || fail "no remote key name for spire-server-$1"
  next_cert_name="$(secret_name "$CELL_NAME" "spire-server-$1" next-intermediate-cert)" || fail "no remote key name for spire-server-$1"
}

pki() { (cd "$ROOT" && mise run pki -- "$@"); }
read_secret() { bash -c "$POC_SECRET_READ_CMD" _ "$1"; }
propose_flags=()
if ((emergency)); then propose_flags=(--emergency); fi
SECS=() VERSIONS=() SKIPPED=()
OLD_SHA="" NEW_SHA=""

# state prints fresh, staged, switched or retiring: nothing is under way, a new root is staged and not switched, the switch ran and the
# old root is not retired, or the old root is retired and the retire step did not see each cell acknowledge it (RETIRE_ACKED).
state() {
  local old
  [[ ! -f "$next_env" ]] || { echo staged; return; }
  old="$(env_field "$root_env" OLD_ROOT_SHA256)"
  if [[ -z "$old" ]]; then echo fresh
  elif ! retired_root "$old"; then echo switched
  elif [[ -z "$(env_field "$root_env" RETIRE_ACKED)" ]]; then echo retiring
  else echo fresh; fi
}

# svid_ttl_seconds sets SVID_TTL to the lifetime of the SVIDs of the SPIRE server in seconds. PKI_ROTATE_SVID_TTL (seconds) wins.
# Otherwise it is the larger of SPIRE_SVID_TTL, which lib.sh takes from cells/dev-cp.env or from the slow-tier marker
# build/gate/m9-svid-ttl, and agent_ttl of the live server config (svid_ttl_live). A render that did not reach the server leaves the two
# apart, and the larger one is safe. When the live read fails, SPIRE_SVID_TTL alone counts.
svid_ttl_seconds() {
  local v="${PKI_ROTATE_SVID_TTL:-}" file live live_s
  if [[ -n "$v" ]]; then
    [[ "$v" =~ ^[0-9]+$ ]] || fail "PKI_ROTATE_SVID_TTL takes a number of seconds"
    SVID_TTL="$v"
    return 0
  fi
  file="$(ttl_seconds "${SPIRE_SVID_TTL:-}")" || fail "the SVID lifetime '${SPIRE_SVID_TTL:-}' is not a number with s, m or h. Set SPIRE_SVID_TTL in cells/dev-cp.env"
  SVID_TTL="$file"
  if live="$(svid_ttl_live 2>/dev/null)" && live_s="$(ttl_seconds "$live")"; then
    if ((live_s > SVID_TTL)); then SVID_TTL="$live_s"; fi
  else
    log "the live SVID lifetime of dev-cp could not be read, so the wait uses SPIRE_SVID_TTL (${SPIRE_SVID_TTL})"
  fi
}

# harness_restart restarts the harness Deployments, and then clears the HARNESS_RESTART line of root.env.
harness_restart() {
  RESTART_SCOPE=harness "$ROOT/scripts/restart.sh" \
    || fail "the root switched and each SPIRE server chains to its new intermediate, but the restart of the harness Deployments failed. Run it in the worktree that rendered the harness, because it reads build/$CELL_NAME/bundles: CELL=$CELL_NAME mise run cell:restart"
  { grep -v '^HARNESS_RESTART=' "$root_env" || true; } >"$root_env.new" && mv "$root_env.new" "$root_env" || fail "could not update $root_env"
}

# load_view reads the key sets of mgmtd into VIEW and checks that it holds an env-roots set.
load_view() {
  keysets_view || fail "mgmtd did not answer. Run: mise run harness:status"
  [[ -n "$(held_roots "$VIEW")" ]] || fail "mgmtd holds no env-roots set. Make the key sets with: mise run keysets -- init"
}

# held_has <base64 DER> succeeds when the held env-roots set holds the root.
held_has() {
  local roots
  roots="$(held_roots "$VIEW")"
  grep -qxF "$1" <<<"$roots"
}

# find_held <hex SHA-256> prints the base64 DER of the held root with that digest, or nothing.
find_held() {
  local r
  while IFS= read -r r; do
    if [[ -n "$r" && "$(der_sha256 "$r")" == "$1" ]]; then printf '%s\n' "$r"; fi
  done < <(held_roots "$VIEW")
}

# write_roots_cert <base64 DER>... writes the certificates as PEM text to root-cert, and fails when the write fails.
write_roots_cert() {
  local b
  { for b in "$@"; do b64_to_pem "$b"; done; } | bash -c "$POC_SECRET_WRITE_CMD" _ "$trusted_name" \
    || fail "POC_SECRET_WRITE_CMD failed for $trusted_name. Run the step again"
}

# sync_root_cert <base64 DER>... makes root-cert hold exactly the roots, and does nothing when it holds them already.
sync_root_cert() {
  local have want
  have="$(read_secret "$trusted_name" | pem_bodies | sort)" || fail "POC_SECRET_READ_CMD failed for $trusted_name"
  want="$(printf '%s\n' "$@" | sort)"
  if [[ "$have" == "$want" ]]; then
    log "$trusted_name holds the roots already"
    return 0
  fi
  write_roots_cert "$@"
  log "wrote $# certificates to $trusted_name"
}

# check_secret <key of Secret spire-upstream> <expected sorted base64 bodies> waits until the Secret holds exactly them.
check_secret() {
  local key="$1" want="$2" end=$((SECONDS + check_wait)) got
  until got="$(k -n spire-system get secret spire-upstream -o "jsonpath={.data.$key}" 2>/dev/null | base64 -d | pem_bodies | sort)" && [[ "$got" == "$want" ]]; do
    ((SECONDS < end)) || fail "Secret spire-system/spire-upstream does not hold the new $key, so the restart would keep the old one. Run: CELL=$CELL_NAME mise run secrets:connect"
    sleep "${ROTATE_POLL:-3}"
  done
  log "Secret spire-system/spire-upstream holds the new $key"
}

# server <pod> <args...> runs spire-server in the server pod.
server() {
  local pod="$1"
  shift
  k -n spire-system exec "$pod" -c spire-server -- /opt/spire/bin/spire-server "$@" -socketPath /run/spire/sockets/api.sock
}

# restart_pod <pod> restarts one SPIRE server pod and waits until it is Ready again, while the other pods serve.
restart_pod() {
  local err
  err="$(spire_server_restart_pod "$1" 2>&1)" || fail "the restart of the SPIRE server $1 failed: $err. Run: CELL=$CELL_NAME mise run cell:restart"
}

# renders gives the new roots to the dev-cp renders and to the management copies.
renders() {
  CELL=dev-cp mise run cell:up >&2 || fail "CELL=dev-cp mise run cell:up failed. Run it, then run the step again"
  CELL=management LINK_ISLANDS_OK=1 mise run cell:link >&2 || fail "CELL=management mise run cell:link failed. Run it, then run the step again"
}

# await_acks <epoch.counter> waits for the cells to acknowledge the env-roots set, unless the run is an emergency.
await_acks() {
  if ((emergency)); then
    log "emergency run: no wait for acknowledgements. A cell in an island trusts the old root until it reconnects"
    return 0
  fi
  WAIT_REASON=""
  wait_acks env-roots "$1" "$ack_wait" || fail "the cells did not acknowledge the env-roots set $1: $WAIT_REASON. Look at: mise run keysets -- show"
  log "each cell acknowledged the env-roots set $1"
}

# held_at_least <epoch.counter> succeeds when mgmtd holds env-roots at or above the version.
held_at_least() {
  local got
  got="$(printf '%s' "$VIEW" | jq -r '.classes["env-roots"].version // empty | .epoch * 1000000000 + .counter')"
  [[ -n "$got" ]] && ((got >= ${1%%.*} * 1000000000 + ${1#*.}))
}

# retire_wait <epoch.counter> waits for the acknowledgements of the retire set. On a timeout it exits with status 4 only when mgmtd holds
# the set and each cell that did not acknowledge has no stream at the gateway. It then prints one JSON line with the cells, the version and
# the resume command. Every other timeout fails with status 1.
retire_wait() {
  local unacked names gw connected
  if ((emergency)); then await_acks "$1"; return 0; fi
  WAIT_REASON=""
  if wait_acks env-roots "$1" "$ack_wait"; then
    log "each cell acknowledged the env-roots set $1"
    return 0
  fi
  keysets_view || fail "the cells did not acknowledge the env-roots set $1: $WAIT_REASON"
  unacked="$(printf '%s' "$VIEW" | jq -c '(.classes["env-roots"].unacked // [])')"
  held_at_least "$1" || fail "mgmtd holds env-roots at $(set_version env-roots), below the awaited set $1. Look at: mise run keysets -- show"
  [[ "$unacked" != "[]" ]] || fail "the cells did not acknowledge the env-roots set $1: $WAIT_REASON. Look at: mise run keysets -- show"
  gw="$(mise run gw -- status 2>/dev/null)" || fail "the cells ($(printf '%s' "$unacked" | jq -r 'join(",")')) did not acknowledge the env-roots set $1, and the gateway did not answer. Look at: mise run keysets -- show"
  connected="$(printf '%s' "$gw" | jq -r --argjson u "$unacked" '. as $g | [$u[] | select(($g.streams[.] // 0) >= 1)] | join(",")')" \
    || fail "the cells ($(printf '%s' "$unacked" | jq -r 'join(",")')) did not acknowledge the env-roots set $1, and the status of the gateway is not readable. Look at: mise run keysets -- show"
  [[ -z "$connected" ]] || fail "the connected cells ($connected) did not acknowledge the env-roots set $1. Look at: mise run keysets -- show"
  names="$(printf '%s' "$unacked" | jq -r 'join(",")')"
  printf 'warning: the retire step waits for the cells that did not acknowledge the env-roots set %s: %s\n' "$1" "$names" >&2
  jq -nc --arg time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg version "$1" --argjson unacked "$unacked" \
    '{time: $time, level: "WARN", msg: "pki-rotate-root waits for acknowledgements", step: "retire", version: $version, unacked: $unacked, resume: "mise run pki:rotate-root -- --step retire"}'
  exit 4
}

# propose_roots <change file> proposes the change, and has the quorum sign it. It leaves the adopted set in VIEW.
propose_roots() {
  local answer
  answer="$(mise run mgmt -- keysets propose --class env-roots ${propose_flags[@]+"${propose_flags[@]}"} <"$1")" \
    || fail "mgmtd refused the env-roots proposal: $(error_of "$answer")"
  quorum_sign env-roots "$1"
}

# build_change <--add b64 | --remove id> builds the next env-roots set from the held one into $WORK/change.json.
build_change() {
  printf '%s' "$VIEW" | jq -c '.classes["env-roots"].envelope' >"$WORK/held.env" || fail "mgmtd holds no env-roots envelope"
  mise run keysetctl -- build --class env-roots --from "$WORK/held.env" "$@" >"$WORK/change.json" || fail "keysetctl could not build the env-roots change"
}

# key_id_of <base64 DER> prints the ID of the root in the held set.
key_id_of() {
  printf '%s' "$VIEW" | jq -r --arg d "$1" '.classes["env-roots"].envelope.payload | @base64d | fromjson | .keys[] | select(.data == $d) | .id'
}

write_env() {
  mkdir -p "$pki_dir" || fail "could not create $pki_dir"
  printf '%s\n' "${@:2}" >"$1.new" && mv "$1.new" "$1" || fail "could not write $1"
}

# fan_value <in fifo> <out fifo> <pki subcommand> [public file] captures one value from the fan-out into memory, and then hands it to the
# main shell through the out fifo. It opens the out fifo after the capture, on every path, and prints the value only when the capture worked.
fan_value() {
  local v rc=0
  if [[ -n "${4:-}" ]]; then v="$(pki "$3" <"$1" | tee "$4")" || rc=$?; else v="$(pki "$3" <"$1")" || rc=$?; fi
  if ((rc == 0)); then printf '%s\n' "$v" >"$2"; else : >"$2"; fi
  return "$rc"
}

# create_root makes the new root and the staged intermediate of each ordinal in one fan-out. The root bundle goes from pkigen through tee
# into fifos, and each branch reads one fifo into memory. One tee passes the root bundle to the pkigen call of each ordinal. The main shell
# then takes each value from the output fifo of its branch, and writes the values one at a time. It checks the exit status of each branch.
# It sets NEW_B64 and NEXT_SKIS (by ordinal), and leaves the public certificates in $WORK.
create_root() {
  local stamp item section d="$WORK/fan" i n
  local pids=() bad=() written=() fifos=() splits=() outs=()
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  item="${POC_ROOT_CA_ITEM:-}"
  if [[ -z "$item" ]]; then
    item="$(pki_active_root)" || fail "no active root CA. Set POC_ROOT_CA or POC_ROOT_CA_ITEM in .envrc.local"
    item="${item%%/*}"
  fi
  section="root-$stamp"
  NEW_ROOT_CA="$item/$section"
  local root_key_name root_cert_name
  root_key_name="$(secret_name "$item" "$section" key)"
  root_cert_name="$(secret_name "$item" "$section" cert)"
  local targets=("$root_key_name" "$root_cert_name")
  for n in $ordinals; do
    ordinal_names "$n"
    targets+=("$next_key_name" "$next_cert_name")
    fifos+=("$d/ik-$n" "$d/ic-$n")
    splits+=("$d/ri-$n")
  done
  for i in "${!targets[@]}"; do outs+=("$d/o$i"); done
  mkdir -m 700 "$d" && mkfifo -m 600 "$d/rk" "$d/rc" "$d/ri" "${splits[@]}" "${fifos[@]}" "${outs[@]}" || fail "could not make the fifos in $WORK"
  ( set +x; set -o pipefail; fan_value "$d/rk" "$d/o0" key ) & pids+=($!)
  ( set +x; set -o pipefail; fan_value "$d/rc" "$d/o1" cert "$WORK/root.crt" ) & pids+=($!)
  i=2
  for n in $ordinals; do
    ( set +x; set -o pipefail; fan_value "$d/ik-$n" "$d/o$i" key ) & pids+=($!)
    ( set +x; set -o pipefail; fan_value "$d/ic-$n" "$d/o$((i + 1))" cert "$WORK/next-$n.crt" ) & pids+=($!)
    i=$((i + 2))
  done
  for n in $ordinals; do
    ( set -o pipefail; pki intermediate --trust-domain "$SPIRE_TRUST_DOMAIN" --days "$inter_days" <"$d/ri-$n" | tee "$d/ik-$n" >"$d/ic-$n" ) & pids+=($!)
  done
  ( tee "${splits[@]}" <"$d/ri" >/dev/null ) & pids+=($!)
  local gen=0
  pki root --trust-domain "$SPIRE_TRUST_DOMAIN" --days "$root_days" | tee "$d/rk" "$d/rc" >"$d/ri" || gen=$?
  for i in "${!targets[@]}"; do
    if ( set +x; v="$(cat "$d/o$i")"; [[ -n "$v" ]] && printf '%s\n' "$v" | bash -c "$POC_SECRET_WRITE_CMD" _ "${targets[i]}" ) \
      && wait "${pids[i]}"; then
      written+=("${targets[i]}")
    else
      wait "${pids[i]}" || :
      bad+=("$i")
    fi
  done
  for ((i = ${#targets[@]}; i < ${#pids[@]}; i++)); do wait "${pids[i]}" || bad+=("$i"); done
  if ((gen != 0 || ${#bad[@]} > 0)); then
    local msg="the fan-out of the new root failed (pkigen exit $gen, failed branches: ${bad[*]:-none})."
    if ((${#written[@]} > 0)); then
      msg="$msg These remote keys hold a value, and the owner can delete them: ${written[*]}. Another name of the ${#targets[@]} can hold a partial value."
    fi
    fail "$msg Run the step again. It makes a new root"
  fi
  [[ -s "$WORK/root.crt" ]] || fail "the fan-out made no root certificate"
  NEW_B64="$(pem_bodies <"$WORK/root.crt")"
  NEW_SHA="$(der_sha256 "$NEW_B64")"
  NEXT_SKIS=()
  for n in $ordinals; do
    ordinal_names "$n"
    [[ -s "$WORK/next-$n.crt" ]] || fail "the fan-out made no staged certificate for spire-server-$n"
    NEXT_SKIS[n]="$(pki info <"$WORK/next-$n.crt" | jq -r '.subject_key_id')" || fail "pkigen could not read the staged certificate of spire-server-$n"
    { cat "$WORK/root.crt" "$WORK/next-$n.crt"; } | pki verify >/dev/null \
      || fail "the staged intermediate of spire-server-$n does not chain to the new root. The new names above hold a value, and the owner can delete them"
    log "wrote a staged intermediate for spire-server-$n with subject key ID ${NEXT_SKIS[n]} to $next_key_name and $next_cert_name"
  done
  log "wrote the new root to $root_key_name and $root_cert_name"
}

step_add() {
  local st old_b64 old_not_after
  st="$(state)"
  if [[ "$st" == switched || "$st" == retiring ]]; then SKIPPED+=(add); log "the root is switched already, so the step add is done"; return 0; fi
  load_view
  if [[ "$st" == fresh ]]; then
    local roots
    roots="$(held_roots "$VIEW")"
    [[ "$(printf '%s\n' "$roots" | wc -l | tr -d ' ')" == 1 ]] \
      || fail "the env-roots set holds more than one root, and no root is staged. Retire the extra root, or restore build/pki/root-next.env"
    old_b64="$roots"
    OLD_SHA="$(der_sha256 "$old_b64")"
    if [[ -f "$root_env" ]]; then
      [[ "$(env_field "$root_env" ROOT_SHA256)" == "$OLD_SHA" ]] \
        || fail "build/pki/root.env names a root other than the one that the env-roots set holds. Check build/pki/root.env"
    fi
    old_not_after="$(b64_to_pem "$old_b64" | pki info | jq -r '.not_after')" || fail "pkigen could not read the held root"
    create_root
    local lines=("ROOT_CA=$NEW_ROOT_CA" "ROOT_SHA256=$NEW_SHA" "ROOT_CERT_B64=$NEW_B64" "OLD_ROOT_SHA256=$OLD_SHA" "OLD_ROOT_NOT_AFTER=$old_not_after") n
    for n in $ordinals; do lines+=("NEXT_INTERMEDIATE_SKI_$n=${NEXT_SKIS[n]}"); done
    write_env "$next_env" "${lines[@]}"
  else
    NEW_B64="$(env_field "$next_env" ROOT_CERT_B64)"
    NEW_SHA="$(env_field "$next_env" ROOT_SHA256)"
    OLD_SHA="$(env_field "$next_env" OLD_ROOT_SHA256)"
    [[ -n "$NEW_B64" && -n "$NEW_SHA" ]] || fail "build/pki/root-next.env is incomplete. Delete it and run the step again, which makes a new root"
    log "build/pki/root-next.env names the staged root $NEW_SHA, so the step goes on"
  fi
  if held_has "$NEW_B64"; then
    log "the env-roots set holds the new root already"
  else
    build_change --add "$NEW_B64"
    propose_roots "$WORK/change.json"
    held_has "$NEW_B64" || fail "mgmtd does not hold the new root after the signatures. Look at: mise run keysets -- show"
  fi
  VERSIONS+=("add=$(set_version env-roots)")
  load_roots
  sync_root_cert "${ROOTS[@]}"
  "$ROOT/scripts/secrets-connect.sh" || fail "secrets:connect failed. Run: CELL=$CELL_NAME mise run secrets:connect, then run the step again"
  check_secret root-cert "$(printf '%s\n' "${ROOTS[@]}" | sort)"
  local pod missing=0 end
  for pod in $server_pods; do
    bundle_has "$pod" "$NEW_B64" || missing=1
  done
  if ((missing == 0)); then
    log "each SPIRE server holds the new root in its bundle already, so none restarts"
  else
    for pod in $server_pods; do
      restart_pod "$pod"
      end=$((SECONDS + check_wait))
      until bundle_has "$pod" "$NEW_B64"; do
        ((SECONDS < end)) || fail "the bundle of the SPIRE server $pod lacks the new root after its restart, and the disk upstream authority keeps its cached CA when a reload fails. Read the server log: mise x -- kubectl --context kind-$CELL_NAME -n spire-system logs $pod -c spire-server"
        sleep "${ROTATE_POLL:-3}"
      done
      log "the bundle of the SPIRE server $pod holds the new root"
    done
  fi
  renders
  await_acks "$(set_version env-roots)"
}

# bundle_has <pod> <base64 DER> succeeds when the bundle that the SPIRE server pod serves holds the root.
bundle_has() {
  local bodies
  bodies="$(server "$1" bundle show -format pem 2>/dev/null | pem_bodies)" || return 1
  grep -qxF "$2" <<<"$bodies"
}

# load_roots sets ROOTS to the roots of the held set, in order.
load_roots() {
  ROOTS=()
  local r
  while IFS= read -r r; do
    if [[ -n "$r" ]]; then ROOTS+=("$r"); fi
  done < <(held_roots "$VIEW")
}

# active_ski <pod> prints the subject key ID of the upstream authority of the active X.509 authority of the server pod.
active_ski() {
  server "$1" localauthority x509 show -output json | jq -r '.active.upstream_authority_subject_key_id // ""'
}

step_switch() {
  local st staged staged_ski have end got n pod staged_count replicas pending=() staged_certs=() staged_skis=()
  st="$(state)"
  if [[ "$st" == switched || "$st" == retiring ]]; then SKIPPED+=(switch); log "the root is switched already"; return 0; fi
  if [[ "$st" == fresh ]]; then
    [[ -f "$root_env" ]] || fail "no root is staged. Run: mise run pki:rotate-root -- --step add"
    SKIPPED+=(switch)
    log "no root is staged, so there is nothing to switch"
    return 0
  fi
  NEW_B64="$(env_field "$next_env" ROOT_CERT_B64)"
  NEW_SHA="$(env_field "$next_env" ROOT_SHA256)"
  OLD_SHA="$(env_field "$next_env" OLD_ROOT_SHA256)"
  [[ -n "$NEW_B64" ]] || fail "build/pki/root-next.env is incomplete. Delete it, and run: mise run pki:rotate-root -- --step add"
  staged_count="$(grep -c '^NEXT_INTERMEDIATE_SKI_[0-9]=' "$next_env" || true)"
  replicas="$(printf '%s\n' "$ordinals" | wc -l | tr -d ' ')"
  staged_noun=servers
  ((staged_count != 1)) || staged_noun=server
  if ((staged_count == 0)) && [[ -n "$(env_field "$next_env" NEXT_INTERMEDIATE_SKI)" ]]; then
    fail "build/pki/root-next.env comes from a rotation of one server (M11), and it stages no intermediate for each server, so nothing was written. Finish that rotation with the M11 commit and one server before the move to $replicas servers. Do not delete the file: the env-roots set holds both roots, so --step add refuses without it"
  fi
  ((staged_count == replicas)) \
    || fail "build/pki/root-next.env stages an intermediate for $staged_count $staged_noun, and $CELL_NAME runs $replicas (SPIRE_SERVER_REPLICAS), so nothing was written. --step switch needs the server count of --step add. Set SPIRE_SERVER_REPLICAS in cells/$CELL_NAME.env back to $staged_count, and run: mise run pki:rotate-root -- --step switch"
  for n in $ordinals; do
    [[ -n "$(env_field "$next_env" "NEXT_INTERMEDIATE_SKI_$n")" ]] \
      || fail "build/pki/root-next.env names no staged intermediate for spire-server-$n, so nothing was written. --step switch needs the servers of --step add"
  done
  load_view
  held_has "$NEW_B64" || fail "the env-roots set of mgmtd does not hold the new root $NEW_SHA, so no cell trusts it and nothing was written. Run: mise run pki:rotate-root -- --step add"
  if ((!emergency)); then
    WAIT_REASON=""
    wait_acks env-roots "$(set_version env-roots)" 0 \
      || fail "the cells did not all acknowledge the env-roots set, so nothing was written: $WAIT_REASON. Wait, then run: mise run pki:rotate-root -- --step switch"
  fi
  # Each staged certificate must chain to the new root before the marker and the first write.
  for n in $ordinals; do
    ordinal_names "$n"
    NEXT_SKI="$(env_field "$next_env" "NEXT_INTERMEDIATE_SKI_$n")"
    staged="$(read_secret "$next_cert_name" | pem_bodies)" || fail "POC_SECRET_READ_CMD failed for $next_cert_name"
    [[ -n "$staged" ]] || fail "$next_cert_name holds no certificate"
    [[ "$(printf '%s\n' "$staged" | wc -l | tr -d ' ')" == 1 ]] || fail "$next_cert_name holds more than one certificate"
    { b64_to_pem "$NEW_B64"; b64_to_pem "$staged"; } | pki verify >/dev/null \
      || fail "the staged certificate at $next_cert_name does not chain to the new root $NEW_SHA, so nothing was written"
    staged_ski="$(b64_to_pem "$staged" | pki info | jq -r '.subject_key_id')" || fail "pkigen could not read the staged certificate"
    [[ "$staged_ski" == "$NEXT_SKI" ]] || fail "the staged certificate at $next_cert_name has the subject key ID $staged_ski, and build/pki/root-next.env names $NEXT_SKI, so nothing was written"
    staged_certs[n]="$staged"
    staged_skis[n]="$staged_ski"
  done
  for n in $ordinals; do
    ordinal_names "$n"
    pod="spire-server-$n"
    if [[ "$(active_ski "$pod" 2>/dev/null || true)" == "${staged_skis[n]}" ]]; then
      log "the active authority of $pod chains to its staged intermediate ${staged_skis[n]} already, so its copy and its restart are done"
      continue
    fi
    pending+=("$n")
    have="$(read_secret "$inter_cert_name" 2>/dev/null | pem_bodies | head -n 1)" || have=""
    if [[ "$have" == "${staged_certs[n]}" ]]; then
      log "$inter_cert_name holds the staged certificate already"
      continue
    fi
    mkdir -p "$pki_dir"
    date -u '+%Y-%m-%dT%H:%M:%SZ' >"$marker"
    read_secret "$next_key_name" | bash -c "$POC_SECRET_WRITE_CMD" _ "$inter_key_name" \
      || fail "the copy of $next_key_name to $inter_key_name failed. The marker $marker stays. Run the step again"
    read_secret "$next_cert_name" | bash -c "$POC_SECRET_WRITE_CMD" _ "$inter_cert_name" \
      || fail "the copy of $next_cert_name to $inter_cert_name failed. The key is new and the certificate is old, and the marker stays. Run the step again"
    log "copied the staged intermediate to $inter_key_name and $inter_cert_name"
  done
  if ((${#pending[@]} > 0)); then
    "$ROOT/scripts/secrets-connect.sh" || fail "secrets:connect failed. Run: CELL=$CELL_NAME mise run secrets:connect, then run the step again"
    for n in "${pending[@]}"; do
      check_secret "intermediate-cert-$n" "${staged_certs[n]}"
    done
    # One server at a time: each pod is Ready and chains to its new intermediate before the next one stops.
    for n in "${pending[@]}"; do
      pod="spire-server-$n"
      restart_pod "$pod"
      end=$((SECONDS + check_wait))
      until got="$(active_ski "$pod" 2>/dev/null)" && [[ "$got" == "${staged_skis[n]}" ]]; do
        ((SECONDS < end)) || fail "the active X.509 authority of the SPIRE server $pod has the upstream authority '${got:-unknown}', and its staged intermediate is ${staged_skis[n]}. build/pki/root-next.env stays. Read the server log: mise x -- kubectl --context kind-$CELL_NAME -n spire-system logs $pod -c spire-server"
        sleep "${ROTATE_POLL:-3}"
      done
      log "the active X.509 authority of the SPIRE server $pod chains to the new intermediate ${staged_skis[n]}"
    done
  fi
  [[ -n "$(env_field "$next_env" SWITCHED_AT)" ]] || printf 'SWITCHED_AT=%s\n' "$(date +%s)" >>"$next_env"
  printf 'HARNESS_RESTART=pending\n' >>"$next_env"
  mv "$next_env" "$root_env" || fail "could not move $next_env to $root_env"
  rm -f "$marker" "$legacy_marker"
  harness_restart
}

# svid_wait waits until the SVIDs that the old root signed have expired: SWITCHED_AT plus the lifetime of an SVID.
svid_wait() {
  local at ttl until_t now
  at="$(env_field "$root_env" SWITCHED_AT)"
  [[ "$at" =~ ^[0-9]+$ ]] || return 0
  svid_ttl_seconds
  ttl="$SVID_TTL"
  until_t=$((at + ttl))
  now="$(date +%s)"
  if ((now >= until_t)); then return 0; fi
  log "the old root stays until the SVIDs that it signed expire, in $((until_t - now)) s"
  while now="$(date +%s)" && ((now < until_t)); do
    sleep "$(( until_t - now < 1 ? 1 : until_t - now ))"
  done
}

step_retire() {
  local st old_id old_b64 not_after waiting
  st="$(state)"
  if [[ "$st" == staged ]]; then fail "a new root is staged and not switched. Run: mise run pki:rotate-root -- --step switch"; fi
  if [[ "$st" == fresh ]]; then SKIPPED+=(retire); log "no root waits for its retirement"; return 0; fi
  load_view
  OLD_SHA="$(env_field "$root_env" OLD_ROOT_SHA256)"
  NEW_SHA="$(env_field "$root_env" ROOT_SHA256)"
  waiting="$(env_field "$root_env" RETIRE_SET)"
  if [[ -n "$waiting" ]] && { [[ -n "$(find_held "$OLD_SHA")" ]] || ! held_at_least "$waiting"; }; then
    log "mgmtd does not hold the retire set $waiting, or holds the old root again, so the step goes on from the proposal"
    { grep -v '^RETIRE_SET=' "$root_env" || true; } >"$root_env.new" && mv "$root_env.new" "$root_env" || fail "could not update $root_env"
    waiting=""
  fi
  if [[ -n "$waiting" ]]; then
    log "the retire set $waiting is held and rendered, so the step only waits for the acknowledgements"
    VERSIONS+=("retire=$waiting")
    retire_wait "$waiting"
    if ((emergency)); then printf 'RETIRE_ACKED=emergency-%s\n' "$waiting" >>"$root_env"; else printf 'RETIRE_ACKED=%s\n' "$waiting" >>"$root_env"; fi
    return 0
  fi
  not_after="$(env_field "$root_env" OLD_ROOT_NOT_AFTER)"
  old_b64="$(find_held "$OLD_SHA")"
  if [[ -n "$old_b64" ]]; then
    if ((!emergency)); then svid_wait; fi
    old_id="$(key_id_of "$old_b64")"
    build_change --remove "$old_id"
    propose_roots "$WORK/change.json"
    [[ -z "$(find_held "$OLD_SHA")" ]] \
      || fail "mgmtd still holds the old root after the signatures. Look at: mise run keysets -- show"
  else
    log "the env-roots set holds no old root already"
  fi
  VERSIONS+=("retire=$(set_version env-roots)")
  load_roots
  sync_root_cert "${ROOTS[@]}"
  if ! retired_root "$OLD_SHA"; then
    mkdir -p "$pki_dir"
    printf 'ROOT_SHA256=%s NOT_AFTER=%s RETIRED_AT=%s\n' "$OLD_SHA" "${not_after:-unknown}" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >>"$retired_env"
  fi
  renders
  if ((!emergency)); then printf 'RETIRE_SET=%s\n' "$(set_version env-roots)" >>"$root_env"; fi
  retire_wait "$(set_version env-roots)"
  if ((emergency)); then printf 'RETIRE_ACKED=emergency-%s\n' "$(set_version env-roots)" >>"$root_env"; else printf 'RETIRE_ACKED=%s\n' "$(set_version env-roots)" >>"$root_env"; fi
}

make_work
if [[ "$step" != switch ]]; then pick_signers; fi
if [[ ! -f "$next_env" && "$(env_field "$root_env" HARNESS_RESTART)" == pending ]]; then
  log "an earlier switch did not finish the restart of the harness Deployments, so it runs now"
  harness_restart
fi
for s in "${steps[@]}"; do
  CUR="$s"
  begun=$SECONDS
  "step_$s"
  SECS+=("$s=$((SECONDS - begun))")
done
CUR=""

# The old and the new digest come from the files, because a step that was skipped did not set them.
old_sha="${OLD_SHA:-$(env_field "$root_env" OLD_ROOT_SHA256)}"
new_sha="${NEW_SHA:-$(env_field "$root_env" ROOT_SHA256)}"
join_json() { printf '%s\n' "$@" | jq -Rn '[inputs | select(length > 0) | split("=") | {(.[0]): .[1]}] | add // {}'; }
jq -nc --arg old "$old_sha" --arg new "$new_sha" --argjson versions "$(join_json ${VERSIONS[@]+"${VERSIONS[@]}"})" \
  --argjson seconds "$(join_json ${SECS[@]+"${SECS[@]}"})" --arg skipped "${SKIPPED[*]:-}" --argjson emergency "$emergency" \
  '{old_root_sha256: $old, new_root_sha256: $new, env_roots: $versions, seconds: $seconds, skipped: ($skipped | split(" ") | map(select(length > 0))), emergency: ($emergency == 1)}'
