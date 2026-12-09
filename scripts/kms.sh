#!/usr/bin/env bash
# The key service kmsd on this Mac, which plays the cloud KMS: it holds the KEK of each cluster in memory only, and the KMS plugin of
# each node wraps and unwraps through it over mTLS at 127.0.0.1:KMSD_PORT.
# Usage: kms.sh serve start|stop|restart|status | create-kek --cluster <name>|--all | rotate-kek --cluster <name> | rotate-tls --all | encrypt <mode> | node-restart
#   serve start    Build build/bin/kmsd and start it with nohup under env -i, with HOME, PATH, USER, TMPDIR, the OTEL_* variables and
#                  POC_SECRET_READ_CMD, POC_SECRET_WRITE_CMD and POC_KMS_ITEM. Each command except stop and status runs under keep_awake.
#                  The standard input of kmsd is a pipe. For each active key in build/kms/keys.env, one at a time, the pipe gets the
#                  output of `bash -c "$POC_SECRET_READ_CMD" _ "<name>"`, and then the line KMS-END. No shell variable, argument, file or log
#                  holds a key. A failed read ends the stream with no KMS-END, and kmsd then refuses to start. With an empty cache, kmsd
#                  starts with no key and serves only its control socket build/kms/ctl.sock (mode 0600).
#                  When Service otel-collector of observability-system in management exists, start also runs a supervised port-forward
#                  kubectl --context kind-management -n observability-system port-forward --address 127.0.0.1 svc/otel-collector
#                  KMSD_OTLP_PORT:4317, which restarts when it exits, and kmsd gets OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:KMSD_OTLP_PORT
#                  (gRPC) when the caller sets none. The forward enters the pod through the kubelet, so no NetworkPolicy flow is involved. With no
#                  management, kmsd starts without the forward and start prints the hint to run serve restart once management exists.
#   serve stop     Stop kmsd and the forward. It zeroes its keys at exit. serve restart does stop and start. serve status prints one JSON line,
#                  with the field forward: {running, pid, endpoint}.
#   create-kek     Needs a running kmsd. It asks kmsd for a new random KEK of each named cluster, or of each cluster of harness/topology.yaml
#                  that has the component admission. kmsd writes it through POC_SECRET_WRITE_CMD to <POC_KMS_ITEM>/<cluster>-kek/<UTC>,
#                  reads it back, and adds the public name to build/kms/keys.env. The first create-kek also makes the TLS key, and kmsd then
#                  opens its listener. A cluster that has a KEK is refused with --cluster and skipped with --all.
#   rotate-kek     --cluster <name>. A promote marks the replaced KEK retiring in the cache. When the cluster has a retiring KEK, rotate-kek
#                  finishes it and stops: canary, rewrite, a count of Secrets under each retiring key_id that must be 0, then retire.
#                  Otherwise it makes a new KEK, promotes it, and does the same for the old one. The canary, the rewrite and the count belong to
#                  kms:encrypt (hook_canary, hook_rewrite, hook_count below). With GATE_M12_ROTATE=1 it records each phase in
#                  build/gate/m12-rotation as "<cluster> <phase> <old key_id> <new key_id>". kms.sh never removes a line; the gate that wrote it does.
#   rotate-tls     --all. A new TLS key is pending. Both pins go to the nodes (hook_pins), and only then the key becomes active in the cache.
#                  kmsd restarts on it, the old pin goes, and the old key retires. A failure before the activation retires the new key, so
#                  kmsd and the cache stay on the old key.
#   encrypt        init|status|rewrite --cluster <name>, canary|count --cluster <name> --key-id <id>, and pins <pin>... with no cluster. It runs
#                  cmd/hostsvc encryption, which works inside the node of the cluster. count prints one integer on standard output. canary owns the
#                  wait of K5, and rewrite moves each Secret to the active KEK inside the node. pins writes exactly these kmsd pins into plugin.json
#                  of each node with encryption.
#   node-restart   --cluster <name>: restart the container <cluster>-control-plane, wait for a Ready node, then run harness:readdress -- --check --advise.
# Settings come from .envrc.local, as in .envrc.local.example: POC_SECRET_READ_CMD, POC_SECRET_WRITE_CMD and POC_KMS_ITEM.
CELL=management
source "$(dirname "$0")/lib.sh"
args=("$@")

dir="$BUILD_ROOT/kms"
bin="$BUILD_ROOT/bin/kmsd"
pidfile="$dir/serve.pid"
logfile="$dir/serve.log"
sockfile="$dir/ctl.sock"
cachefile="$dir/keys.env"
bindingsfile="$dir/bindings.json"
: "${KMSD_PORT:?}"
port="$KMSD_PORT"
addr="127.0.0.1:$port"
wait_seconds="${KMSD_SERVE_WAIT:-15}"
stop_seconds="${KMSD_STOP_WAIT:-20}"
rotation_file="$BUILD_ROOT/gate/m12-rotation"
: "${KMSD_OTLP_PORT:?}"
otlp_port="$KMSD_OTLP_PORT"
fwdpidfile="$dir/otlp-forward.pid"
fwdlogfile="$dir/otlp-forward.log"

cmd_of() { ps -ww -p "$1" -o command= 2>/dev/null || true; }

# rel <path> prints the path relative to the repository root when it lies under it. kmsd runs there, and a unix socket path stays under 104 bytes.
rel() { if [[ "$1" == "$ROOT/"* ]]; then printf '%s\n' "${1#"$ROOT"/}"; else printf '%s\n' "$1"; fi; }

is_service_cmd() { [[ "$1" == "$bin serve" || "$1" == "$bin serve "* ]]; }

# running_pid prints the pid of kmsd of the pid file, and nothing when no process with the command line "$bin serve" has that pid.
running_pid() {
  local pid
  [[ -f "$pidfile" ]] || return 0
  pid="$(tr -d '[:space:]' <"$pidfile")"
  [[ "$pid" =~ ^[0-9]+$ ]] || return 0
  kill -0 "$pid" 2>/dev/null || return 0
  is_service_cmd "$(cmd_of "$pid")" && echo "$pid"
  return 0
}

port_holders() {
  command -v lsof >/dev/null 2>&1 || return 0
  { lsof -nP -iTCP:"$port" -sTCP:LISTEN -t 2>/dev/null || true; } | sort -un | paste -sd' ' -
}

# ctl <command> [args...] runs kmsd ctl on the control socket, from the repository root. The answer holds public data only.
ctl() { (cd "$ROOT" && "$bin" ctl "$1" --socket "$(rel "$sockfile")" "${@:2}"); }

valid_cluster() { [[ "$1" =~ ^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$ ]]; }

# cache_names prints the remote name of each active or retiring KEK and each active TLS key of the cache, one on each line. The cache holds public data.
cache_names() {
  local kind cluster state name
  [[ -f "$cachefile" ]] || return 0
  while read -r kind cluster _ state name; do
    case "$kind $state" in
      "kek active" | "kek retiring" | "tls active") ;;
      *) continue ;;
    esac
    [[ "$name" =~ ^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+/[0-9]{8}T[0-9]{6}Z$ ]] || die "$cachefile holds the invalid name '$name'"
    printf '%s\n' "$name"
  done <"$cachefile"
}

last_log_line() { tail -n 1 "$logfile" 2>/dev/null || true; }

do_status() {
  local pid running=false st=null fpid
  pid="$(running_pid)"
  if [[ -n "$pid" ]]; then
    running=true
    st="$(ctl status 2>/dev/null)" || st=null
  fi
  fpid="$(forward_pid)"
  jq -nc --argjson running "$running" --arg pid "$pid" --argjson kmsd "$st" --arg err "$([[ "$running" == true ]] || last_log_line)" \
    --arg fpid "$fpid" --arg endpoint "http://127.0.0.1:$otlp_port" \
    '{running: $running, pid: (if $pid == "" then null else ($pid | tonumber) end), kmsd: $kmsd, last_log: $err,
      forward: {running: ($fpid != ""), pid: (if $fpid == "" then null else ($fpid | tonumber) end), endpoint: $endpoint}}'
}

# need_up fails with the start command when kmsd does not run or does not answer.
need_up() {
  [[ -n "$(running_pid)" ]] && ctl status >/dev/null 2>&1 \
    || die "kmsd does not run. Run: mise run kms:serve -- start"
}

do_stop() {
  local pid cmd waited
  stop_forward
  [[ -f "$pidfile" ]] || { log "kmsd has no pid file, so nothing stops"; return 0; }
  pid="$(tr -d '[:space:]' <"$pidfile")"
  [[ "$pid" =~ ^[0-9]+$ ]] || die "$pidfile holds '$pid', not a pid. Remove the file if it is stale"
  if ! kill -0 "$pid" 2>/dev/null; then
    rm -f "$pidfile"
    log "process $pid of kmsd is gone already"
    return 0
  fi
  cmd="$(cmd_of "$pid")"
  is_service_cmd "$cmd" || die "process $pid is not kmsd: its command line is '$cmd', and kmsd runs '$bin serve'. Remove $pidfile if it is stale"
  kill "$pid"
  waited=0
  while kill -0 "$pid" 2>/dev/null; do
    if ((waited >= stop_seconds * 5)); then
      log "process $pid did not stop within ${stop_seconds}s, so it gets KILL"
      kill -9 "$pid" 2>/dev/null || true
      sleep 0.2
      break
    fi
    sleep 0.2
    waited=$((waited + 1))
  done
  if kill -0 "$pid" 2>/dev/null; then die "process $pid did not end after KILL"; fi
  rm -f "$pidfile"
  log "stopped kmsd, process $pid"
}

# forward_pid prints the pid of the supervisor of the OTLP port-forward, and nothing when it does not run. The pid file counts only when the
# process leads its own process group and its command line carries the marker kmsd-otlp-forward, so a stale file never names an unrelated
# process. A file that fails the test is removed.
forward_pid() {
  local pid pgid cmd
  [[ -f "$fwdpidfile" ]] || return 0
  pid="$(tr -d '[:space:]' <"$fwdpidfile")"
  if [[ "$pid" =~ ^[0-9]+$ ]]; then
    pgid="$(ps -p "$pid" -o pgid= 2>/dev/null | tr -d '[:space:]')"
    cmd="$(ps -ww -p "$pid" -o command= 2>/dev/null || true)"
    if [[ "$pgid" == "$pid" && "$cmd" == *kmsd-otlp-forward* ]]; then
      echo "$pid"
      return 0
    fi
  fi
  rm -f "$fwdpidfile"
}

# management_collector_exists succeeds when Service otel-collector of observability-system exists in the cluster management.
management_collector_exists() {
  kubectl --context kind-management -n observability-system get service otel-collector -o name >/dev/null 2>&1
}

# start_forward starts the supervisor: bash -c with the marker kmsd-otlp-forward as its name. It runs the port-forward to the collector of
# management and runs it again each time that it exits, after a pause that starts at KMSD_FORWARD_RETRY seconds (default 2), doubles up to 30
# seconds after each run shorter than 60 seconds, and resets after a longer run. The supervisor leads its own process group, so stop_forward
# ends it and kubectl together.
start_forward() {
  local pid loop
  loop='delay="$2"
while :; do
  started=$SECONDS
  kubectl --context kind-management -n observability-system port-forward --address 127.0.0.1 svc/otel-collector "$1:4317" >>"$3" 2>&1 || true
  sleep "$delay"
  if ((SECONDS - started >= 60)); then delay="$2"; else delay="$(awk -v d="$delay" "BEGIN { d *= 2; if (d > 30) d = 30; print d }")"; fi
done'
  set -m
  bash -c "$loop" kmsd-otlp-forward "$otlp_port" "${KMSD_FORWARD_RETRY:-2}" "$fwdlogfile" </dev/null >/dev/null 2>&1 &
  pid=$!
  set +m
  disown "$pid" 2>/dev/null || true
  echo "$pid" >"$fwdpidfile"
  log "the OTLP port-forward of kmsd runs on 127.0.0.1:$otlp_port, supervisor process $pid"
}

stop_forward() {
  local pid
  pid="$(forward_pid)"
  if [[ -n "$pid" ]]; then
    if kill -- "-$pid" 2>/dev/null; then
      log "stopped the OTLP port-forward, supervisor process $pid"
    else
      log "could not signal the process group of the OTLP port-forward, supervisor process $pid. Check port $otlp_port with: lsof -nP -iTCP:$otlp_port -sTCP:LISTEN"
    fi
  fi
  rm -f "$fwdpidfile"
}

do_start() {
  local pid holders names=() name envs end n listed forward=0
  pid="$(running_pid)"
  holders="$(port_holders)"
  if [[ -n "$holders" && "$holders" != "$pid" ]]; then
    die "port $port is held by process $holders ($(cmd_of "${holders%% *}")), and the pid file names ${pid:-no kmsd}. Stop that process, then run: mise run kms:serve -- start"
  fi
  if [[ -n "$pid" ]]; then
    if ctl status >/dev/null 2>&1; then
      log "kmsd runs already, process $pid"
      return 0
    fi
    die "process $pid is kmsd, but the control socket does not answer. Run: mise run kms:serve -- restart"
  fi
  load_local_settings POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_KMS_ITEM
  listed="$(cache_names)" || exit 1
  while IFS= read -r name; do [[ -z "$name" ]] || names+=("$name"); done <<<"$listed"
  if ((${#names[@]} > 0)) && [[ -z "${POC_SECRET_READ_CMD:-}" ]]; then
    die "POC_SECRET_READ_CMD is not set, and $cachefile names ${#names[@]} keys. Copy it from .envrc.local.example to .envrc.local and complete it"
  fi
  mkdir -p "$dir" "$(dirname "$bin")"
  chmod 700 "$dir"
  (cd "$ROOT" && go build -o "$bin" ./cmd/kmsd) || die "could not build $bin"
  [[ ! -f "$logfile" ]] || mv -f "$logfile" "$logfile.1"
  envs=("HOME=$HOME" "PATH=$PATH" "USER=${USER:-$(id -un)}" "TMPDIR=${TMPDIR:-/tmp}")
  for n in POC_SECRET_READ_CMD POC_SECRET_WRITE_CMD POC_KMS_ITEM; do
    [[ -z "${!n:-}" ]] || envs+=("$n=${!n}")
  done
  for n in $(compgen -e | grep '^OTEL_' || true); do envs+=("$n=${!n}"); done
  if [[ -z "${OTEL_EXPORTER_OTLP_ENDPOINT:-}" ]]; then
    if [[ -n "$(forward_pid)" || -z "$(lsof -nP -iTCP:"$otlp_port" -sTCP:LISTEN -t 2>/dev/null || true)" ]] && management_collector_exists; then
      forward=1
      envs+=("OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:$otlp_port" "OTEL_EXPORTER_OTLP_PROTOCOL=grpc")
    elif ! management_collector_exists; then
      log "management has no collector yet, so kmsd starts with no telemetry export. Once management exists, run: mise run kms:serve -- restart"
    else
      log "port $otlp_port is held by another process, so kmsd starts with no telemetry export"
    fi
  fi
  cd "$ROOT" || exit 1
  set -m
  {
    for name in ${names[@]+"${names[@]}"}; do
      bash -c "$POC_SECRET_READ_CMD" _ "$name" || exit 1
      printf '\n'
    done
    printf '%s\n' KMS-END
  } | nohup env -i "${envs[@]}" "$bin" serve --listen "$addr" --socket "$(rel "$sockfile")" --bindings "$(rel "$bindingsfile")" \
    --cache "$(rel "$cachefile")" >"$logfile" 2>&1 &
  pid=$!
  set +m
  disown "$pid" 2>/dev/null || true
  echo "$pid" >"$pidfile"
  end=$((SECONDS + wait_seconds))
  while :; do
    if ! kill -0 "$pid" 2>/dev/null; then
      rm -f "$pidfile"
      die "kmsd exited at start. Last log line: $(last_log_line)"
    fi
    if ctl status >/dev/null 2>&1; then
      log "kmsd runs on $addr, process $pid, with ${#names[@]} keys"
      if ((forward)); then
        stop_forward
        : >"$fwdlogfile"
        start_forward
      fi
      return 0
    fi
    if ((SECONDS >= end)); then
      kill "$pid" 2>/dev/null || true
      rm -f "$pidfile"
      die "after ${wait_seconds}s the control socket of kmsd does not answer. Last log line: $(last_log_line)"
    fi
    sleep 0.2
  done
}

# topology_clusters prints the clusters that carry the component admission.
topology_clusters() {
  command -v yq >/dev/null 2>&1 || die "yq is not on PATH, so --all cannot read harness/topology.yaml"
  yq -r '.clusters[] | select((.components // []) | contains(["admission"])) | .name' "$ROOT/harness/topology.yaml"
}

# cluster_state <cluster> prints the state of a cluster in the status of kmsd: active or no_kek.
cluster_state() { ctl status --clusters "$1" | jq -r --arg c "$1" '.clusters[$c].state // "no_kek"'; }

do_create() {
  local clusters=() all=0 c created=() skipped=() resp out
  while (($#)); do
    case "$1" in
      --cluster) [[ $# -ge 2 ]] || die "--cluster needs a name"; clusters+=("$2"); shift 2 ;;
      --all) all=1; shift ;;
      *) die "usage: kms.sh create-kek --cluster <name>|--all" ;;
    esac
  done
  if ((all)); then
    while IFS= read -r c; do [[ -z "$c" ]] || clusters+=("$c"); done < <(topology_clusters)
  fi
  ((${#clusters[@]} > 0)) || die "usage: kms.sh create-kek --cluster <name>|--all"
  need_up
  for c in "${clusters[@]}"; do valid_cluster "$c" || die "'$c' is not a cluster name"; done
  for c in "${clusters[@]}"; do
    if [[ "$(cluster_state "$c")" == active ]]; then
      ((all)) || die "cluster $c has a KEK already. Rotate it with: mise run kms:rotate-kek -- --cluster $c"
      skipped+=("$c")
      continue
    fi
    resp="$(ctl create-kek --cluster "$c")" || die "create-kek for $c failed: $(jq -r '.error // empty' <<<"$resp")"
    created+=("$(jq -c --arg c "$c" '{cluster: $c, key_id}' <<<"$resp")")
    log "made the KEK of $c"
  done
  out="$(printf '%s\n' ${created[@]+"${created[@]}"} | jq -sc 'map(select(. != null))')"
  jq -nc --argjson created "$out" --arg skipped "${skipped[*]:-}" '{created: $created, skipped: ($skipped | split(" ") | map(select(length > 0)))}'
}

# The hooks below belong to kms:encrypt. Each runs in the repository root with --cluster.
# hook_canary <cluster> <new key_id> waits until a canary Secret is stored under the new key_id.
hook_canary() { (cd "$ROOT" && mise run kms:encrypt -- canary --cluster "$1" --key-id "$2"); }
# hook_rewrite <cluster> rewrites every Secret of the cluster inside its node.
hook_rewrite() { (cd "$ROOT" && mise run kms:encrypt -- rewrite --cluster "$1"); }
# hook_count <cluster> <old key_id> prints the number of Secrets that the cluster still holds under the key_id.
hook_count() { (cd "$ROOT" && mise run kms:encrypt -- count --cluster "$1" --key-id "$2"); }
# hook_pins <pin>... makes the host service write exactly these kmsd pins into the node of each cluster.
hook_pins() { (cd "$ROOT" && mise run kms:encrypt -- pins "$@"); }

# gate_mark <cluster> <phase> <old key_id> <new key_id> records a phase in build/gate/m12-rotation, when a gate runs the rotation.
gate_mark() {
  [[ "${GATE_M12_ROTATE:-}" == 1 ]] || return 0
  mkdir -p "$(dirname "$rotation_file")"
  printf '%s %s %s %s\n' "$1" "$2" "$3" "$4" >>"$rotation_file"
}

# finish_rotation <cluster> <new key_id> <old key_id>... runs the canary under the new key, the rewrite, the count of each old key and the
# retire of each old key. It stops at the first failure and retires nothing before every count is 0.
finish_rotation() {
  local cluster="$1" new="$2" first="$3" old count
  shift 2
  hook_canary "$cluster" "$new" || die "the canary under $new failed, so nothing is rewritten and the old keys stay held"
  gate_mark "$cluster" canary "$first" "$new"
  hook_rewrite "$cluster" || die "the rewrite of the Secrets of $cluster failed, so the old keys stay held"
  gate_mark "$cluster" rewritten "$first" "$new"
  for old in "$@"; do
    count="$(hook_count "$cluster" "$old")" || die "the count of Secrets under $old failed, so it stays held"
    [[ "$count" =~ ^[0-9]+$ ]] || die "the count of Secrets under $old is not a number, so it stays held"
    ((count == 0)) || die "$count Secrets of $cluster are still under $old, so it stays held. Run the same command again to finish"
  done
  for old in "$@"; do
    ctl retire --cluster "$cluster" --key-id "$old" >/dev/null || die "retire of $old failed"
  done
}

do_rotate_kek() {
  local cluster="" st active retiring=() k resp new
  while (($#)); do
    case "$1" in
      --cluster) [[ $# -ge 2 ]] || die "--cluster needs a name"; cluster="$2"; shift 2 ;;
      *) die "usage: kms.sh rotate-kek --cluster <name>" ;;
    esac
  done
  [[ -n "$cluster" ]] || die "name the cluster: mise run kms:rotate-kek -- --cluster <name>"
  valid_cluster "$cluster" || die "'$cluster' is not a cluster name"
  need_up
  st="$(ctl status --clusters "$cluster")"
  active="$(jq -r --arg c "$cluster" '.clusters[$c] | select(.state == "active") | .key_id // empty' <<<"$st")"
  [[ -n "$active" ]] || die "cluster $cluster has no active KEK. Make one with: mise run kms:create-kek -- --cluster $cluster"
  while IFS= read -r k; do [[ -z "$k" ]] || retiring+=("$k"); done < <(jq -r --arg c "$cluster" '.clusters[$c].retiring // [] | .[]' <<<"$st")
  if ((${#retiring[@]} > 0)); then
    log "cluster $cluster has retiring KEKs (${retiring[*]}), so this run finishes them and makes no new KEK"
    finish_rotation "$cluster" "$active" "${retiring[@]}"
    jq -nc --arg c "$cluster" --arg new "$active" --arg old "${retiring[*]}" \
      '{cluster: $c, old_key_ids: ($old | split(" ")), new_key_id: $new, retired: true, resumed: true}'
    return
  fi
  resp="$(ctl new-kek --cluster "$cluster")" || die "new-kek for $cluster failed: $(jq -r '.error // empty' <<<"$resp")"
  new="$(jq -r '.key_id' <<<"$resp")"
  gate_mark "$cluster" created "$active" "$new"
  ctl promote --cluster "$cluster" --key-id "$new" >/dev/null || die "promote of $new failed. The old KEK $active stays active"
  gate_mark "$cluster" promoted "$active" "$new"
  finish_rotation "$cluster" "$new" "$active"
  jq -nc --arg c "$cluster" --arg old "$active" --arg new "$new" '{cluster: $c, old_key_ids: [$old], new_key_id: $new, retired: true, resumed: false}'
}

do_rotate_tls() {
  local all=0 resp before after old new old_pin new_pin k
  local -a stale=()
  while (($#)); do
    case "$1" in
      --all) all=1; shift ;;
      *) die "usage: kms.sh rotate-tls --all. The TLS key serves every cluster, so every cluster takes its pin" ;;
    esac
  done
  ((all)) || die "usage: kms.sh rotate-tls --all. The TLS key serves every cluster, so every cluster takes its pin"
  need_up
  before="$(ctl status)"
  old="$(jq -r '.tls_key_id // empty' <<<"$before")"
  old_pin="$(jq -r '.tls_pin // empty' <<<"$before")"
  [[ -n "$old" ]] || die "kmsd has no TLS key yet. Run: mise run kms:create-kek -- --all"
  while IFS= read -r k; do [[ -z "$k" ]] || stale+=("$k"); done < <(jq -r '.tls_stale_key_ids // [] | .[]' <<<"$before")
  if ((${#stale[@]} > 0)); then
    log "kmsd holds older TLS keys (${stale[*]}), so this run finishes that rotation and makes no new TLS key"
    hook_pins "$old_pin" || die "the nodes did not drop the older pins. kmsd serves TLS key $old, and the nodes hold its pin. Run rotate-tls --all again"
    for k in "${stale[@]}"; do ctl retire-tls --key-id "$k" >/dev/null || die "retire of the TLS key $k failed"; done
    jq -nc --arg old "${stale[*]}" --arg new "$old" --arg pin "$old_pin" '{old_key_ids: ($old | split(" ")), new_key_id: $new, tls_pin: $pin, resumed: true}'
    return
  fi
  resp="$(ctl create-tls)" || die "create-tls failed: $(jq -r '.error // empty' <<<"$resp")"
  new="$(jq -r '.key_id' <<<"$resp")"
  after="$(ctl status)"
  new_pin="$(jq -r '.tls_pin_next // empty' <<<"$after")"
  [[ -n "$new_pin" ]] || { ctl retire-tls --key-id "$new" >/dev/null || true; die "kmsd reports no pin for the new TLS key $new"; }
  if ! hook_pins "$old_pin" "$new_pin"; then
    hook_pins "$old_pin" || log "could not write the old pin back, so a node may still hold the pin of the TLS key $new"
    ctl retire-tls --key-id "$new" >/dev/null || log "could not retire the new TLS key $new in kmsd"
    die "the nodes did not take both pins, so the new TLS key $new is retired and kmsd stays on $old"
  fi
  if ! ctl activate-tls --key-id "$new" >/dev/null; then
    hook_pins "$old_pin" || log "could not write the old pin back, so a node may still hold the pin of the TLS key $new"
    ctl retire-tls --key-id "$new" >/dev/null || true
    die "the cache did not take the new TLS key $new, so it is retired and kmsd stays on $old"
  fi
  do_stop
  do_start
  need_up
  [[ "$(ctl status | jq -r '.tls_pin')" == "$new_pin" ]] || die "kmsd did not restart on the new TLS key $new. The nodes hold both pins, so either key serves safely"
  hook_pins "$new_pin" || die "the nodes did not drop the old pin. They hold both pins, so kmsd serves safely. Run rotate-tls --all again to finish: it drops the older key"
  ctl retire-tls --key-id "$old" >/dev/null || die "retire of the TLS key $old failed"
  jq -nc --arg old "$old" --arg new "$new" --arg pin "$new_pin" '{old_key_id: $old, new_key_id: $new, tls_pin: $pin}'
}

# parse_cluster_key sets target_cell and target_key from --cluster <name> and --key-id <id>. Any other argument is refused.
parse_cluster_key() {
  target_cell="" target_key=""
  while (($#)); do
    case "$1" in
      --cluster) [[ $# -ge 2 ]] || die "--cluster needs a name"; target_cell="$2"; shift 2 ;;
      --key-id) [[ $# -ge 2 ]] || die "--key-id needs an id"; target_key="$2"; shift 2 ;;
      *) die "unknown argument '$1'" ;;
    esac
  done
}

# do_encrypt <mode> [args...] runs one mode of cmd/hostsvc encryption from the repository root.
do_encrypt() {
  local mode="${1:-}" rc=0 out last p
  shift || true
  case "$mode" in
    pins)
      (($# >= 1 && $# <= 2)) || die "usage: kms.sh encrypt pins <pin> [<pin>]"
      for p in "$@"; do [[ "$p" =~ ^[0-9a-f]{64}$ ]] || die "'$p' is not a pin (a SHA-256 in lowercase hex)"; done
      out="$(cd "$ROOT" && go run ./cmd/hostsvc encryption pins "$@")" || rc=$?
      ((rc == 0)) || die "pins failed: $(tail -n 1 <<<"$out")"
      return 0
      ;;
    init | status | rewrite | canary | count) parse_cluster_key "$@" ;;
    *) die "usage: kms.sh encrypt init|status|rewrite --cluster <name> | canary|count --cluster <name> --key-id <id> | pins <pin>..." ;;
  esac
  [[ -n "$target_cell" ]] || die "name the cluster: mise run kms:encrypt -- $mode --cluster <name>"
  valid_cluster "$target_cell" || die "'$target_cell' is not a cluster name"
  case "$mode" in
    canary | count) [[ "$target_key" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "usage: kms.sh encrypt $mode --cluster <name> --key-id <id>" ;;
    *) [[ -z "$target_key" ]] || die "$mode takes no --key-id" ;;
  esac
  local args=(--cluster "$target_cell" --kms-socket "$(rel "$sockfile")")
  [[ -z "$target_key" ]] || args+=(--key-id "$target_key")
  out="$(cd "$ROOT" && go run ./cmd/hostsvc encryption "$mode" "${args[@]}")" || rc=$?
  last="$(tail -n 1 <<<"$out")"
  ((rc == 0)) || die "encryption $mode of $target_cell failed: $last"
  case "$mode" in
    count)
      [[ "$last" =~ ^[0-9]+$ ]] || die "the count of $target_cell is not a number"
      printf '%s\n' "$last"
      ;;
    init | status) printf '%s\n' "$last" ;;
  esac
}

do_node_restart() {
  local node end ready
  parse_cluster_key "$@"
  [[ -z "$target_key" ]] || die "node-restart takes no --key-id"
  [[ -n "$target_cell" ]] || die "name the cluster: mise run kms:node-restart -- --cluster <name>"
  valid_cluster "$target_cell" || die "'$target_cell' is not a cluster name"
  node="$target_cell-control-plane"
  docker restart "$node" >/dev/null || die "docker could not restart $node"
  end=$((SECONDS + ${KMS_NODE_WAIT:-300}))
  while :; do
    ready="$(kubectl --context "kind-$target_cell" get node "$node" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)"
    [[ "$ready" == True ]] && break
    ((SECONDS < end)) || die "node $node is not Ready ${KMS_NODE_WAIT:-300}s after the restart"
    sleep "${KMS_NODE_POLL:-3}"
  done
  log "node $node is Ready"
  (cd "$ROOT" && mise run harness:readdress -- --check --advise) || die "harness:readdress --check failed"
}

case "${1:-}" in
  encrypt) shift; do_encrypt "$@" ;;
  node-restart) shift; do_node_restart "$@" ;;
  serve)
    case "${2:-}" in
      start) keep_awake "${args[@]}"; do_start ;;
      stop) do_stop ;;
      restart) keep_awake "${args[@]}"; do_stop; do_start ;;
      status) do_status ;;
      *) die "usage: kms.sh serve start|stop|restart|status" ;;
    esac ;;
  create-kek) keep_awake "${args[@]}"; shift; do_create "$@" ;;
  rotate-kek) keep_awake "${args[@]}"; shift; do_rotate_kek "$@" ;;
  rotate-tls) keep_awake "${args[@]}"; shift; do_rotate_tls "$@" ;;
  *) die "usage: kms.sh serve start|stop|restart|status | create-kek --cluster <name>|--all | rotate-kek --cluster <name> | rotate-tls --all | encrypt <mode> | node-restart" ;;
esac
