#!/usr/bin/env bash
# Repair what a gate:m13 run can leave behind. The M13 tests cordon a node of dev-cp, rotate the datastore password and make probe objects in
# namespaces m13-<name>. A test writes each change to build/gate/m13-* before it makes it. The script
#   1. uncordons each node of build/gate/m13-cordon (one node name of dev-cp on each line) and removes the file;
#   2. waits until every SPIRE server pod of dev-cp is Ready (GATE_M13_WAIT, default 300 s). When build/gate/m13-rotation shows that the role of the datastore changed
#      (the step altered, patched or restarted-<pod>), the servers can be down for that reason, so step 3 runs first and this wait follows it. A record at the step start does not stop the repair on a server that stays down: the rotation script decides;
#   3. finishes the rotation of build/gate/m13-rotation with CELL=dev-cp mise run spire:rotate-datastore-password, which repairs a halfway run and removes the file;
#   4a. deletes the NetworkPolicy spire-system/m13-clusterip-source of dev-cp, which admits a namespace m13-<name> to the SPIRE server pods;
#   4. deletes the namespaces m13-<name> with the label cell.poc.internal/e2e=true in every existing cluster, and waits until none is left;
#   4b. for each line <cell> <run> <pod UID or -> of build/gate/m13-probes (an attestprobe run of an M13 test in cell-identity-system), deletes the Job and the
#      NetworkPolicy with the label cell.poc.internal/attestprobe=<run> in the cell, evicts each agent of that probe pod (/spire/agent/cluster_jwt/<cell>/<pod UID>/...)
#      through a Ready SPIRE server of dev-cp, and removes the line. With no UID in the line, it reads the UID from the probe pod first. Objects of another run stay;
#   5. waits GATE_M13_REFILL_WAIT seconds (default 70), so each drained source refills: 10 failures at one token each 6 s refill in 60 s, and 10 s of margin;
#   6. runs mise run harness:status until it passes.
# A line of m13-cordon that is no node name, and a line of m13-probes that is not <cell> <run> <pod UID or ->, stop the script. It is safe to run again.
#
# Usage: gate-m13-repair.sh [--check]
#   --check lists each trace with the repair command, and exits 1 when it finds one. A file m13-cordon, m13-rotation or m13-probes, a SPIRE server pod of dev-cp that is
#   not Ready, the NetworkPolicy spire-system/m13-clusterip-source of dev-cp and a namespace m13-<name> are traces. It changes nothing.
# GATE_M13_WAIT bounds each wait in seconds (default 300), and GATE_M13_POLL the seconds between two reads (default 5).
export CELL=dev-cp
source "$(dirname "$0")/lib.sh"

check=0
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  *) die "usage: gate-m13-repair.sh [--check]" ;;
esac
((${#} <= 1)) || die "usage: gate-m13-repair.sh [--check]"
repair="mise run gate:m13:repair"
test_label="cell.poc.internal/e2e"
celld_ns="cell-identity-system"
cordon_file="$BUILD_ROOT/gate/m13-cordon"
rotation_file="$BUILD_ROOT/gate/m13-rotation"
probes_file="$BUILD_ROOT/gate/m13-probes"
probe_label="cell.poc.internal/attestprobe"
clusterip_policy="m13-clusterip-source"
wait_seconds="${GATE_M13_WAIT:-300}"
poll="${GATE_M13_POLL:-5}"
refill_seconds="${GATE_M13_REFILL_WAIT:-70}"
node_re='^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$'
probe_re='^[a-z0-9]([-a-z0-9]*[a-z0-9])? [0-9a-f]{8} ([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|-)$'

existing="$(existing_clusters)" || die "could not list the clusters. Run: mise run harness:status"
server_pods="$(spire_server_pods 2>&1)" || die "$server_pods"

# cordoned_nodes prints each node of m13-cordon. A line that is no node name stops the script.
cordoned_nodes() {
  local line
  [[ -f "$cordon_file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ $node_re ]] || die "${cordon_file#"$ROOT"/} holds '$line', which is no node name. Fix the file"
    printf '%s\n' "$line"
  done <"$cordon_file"
}

# probe_lines prints each line of m13-probes. A line that is not <cell> <run> <pod UID or -> stops the script.
probe_lines() {
  local line
  [[ -f "$probes_file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ $probe_re ]] || die "${probes_file#"$ROOT"/} holds '$line', which is not <cell> <run> <pod UID or ->. Fix the file"
    printf '%s\n' "$line"
  done <"$probes_file"
}

# m13_namespaces <cluster> prints the namespaces m13-<name> with the test label in the cluster.
m13_namespaces() {
  local out
  out="$(kubectl --context "kind-$1" get namespaces -l "$test_label=true" -o name)" || return 1
  grep '^namespace/m13-' <<<"$out" | sed 's|^namespace/||' || true
}

# servers_not_ready prints each SPIRE server pod of dev-cp that is not Ready.
servers_not_ready() {
  local pod
  for pod in $server_pods; do
    spire_server_pod_ready "$pod" || echo "$pod"
  done
}

traces() {
  local node pod c ns out
  out="$(cordoned_nodes)" || exit 1
  for node in $out; do
    echo "build/gate/m13-cordon names the node $node, which a test cordoned"
  done
  if [[ -e "$rotation_file" ]]; then
    echo "build/gate/m13-rotation exists, so a rotation of the datastore password did not finish"
  fi
  out="$(probe_lines)" || exit 1
  while read -r c run uid; do
    [[ -n "$c" ]] || continue
    echo "build/gate/m13-probes names the attestprobe run $run of $c (pod $uid), whose Job, NetworkPolicy or agents a test did not remove"
  done <<<"$out"
  if grep -qx -- dev-cp <<<"$existing"; then
    for pod in $(servers_not_ready); do
      echo "the SPIRE server $pod of dev-cp is not Ready"
    done
    out="$(kubectl --context kind-dev-cp -n spire-system get networkpolicy "$clusterip_policy" --ignore-not-found -o name)" \
      || die "could not read the NetworkPolicies of spire-system in dev-cp"
    [[ -z "$out" ]] || echo "dev-cp holds the NetworkPolicy spire-system/$clusterip_policy, which TestM13ClusterIPSource did not remove"
  fi
  for c in $existing; do
    out="$(m13_namespaces "$c")" || die "could not list the namespaces of $c"
    for ns in $out; do
      echo "$c holds the test namespace $ns"
    done
  done
}

if ((check)); then
  found="$(traces)" || exit 1
  [[ -n "$found" ]] || exit 0
  printf '%s\n' "$found" >&2
  die "a run of gate:m13 left traces. Run: $repair"
fi

# Every failure from here on leaves the repair unfinished, and a new run continues it.
die() { printf 'error: %s. Run: %s again\n' "$*" "$repair" >&2; exit 1; }

# wait_until <seconds> <what> <command...> runs the command until it succeeds, up to the seconds.
wait_until() {
  local limit="$1" what="$2" waited=0
  shift 2
  log "waiting up to ${limit}s until $what"
  until "$@"; do
    ((waited < limit)) || return 1
    sleep "$poll"
    waited=$((waited + poll))
  done
}

servers_ready() { [[ -z "$(servers_not_ready)" ]]; }
has_dev_cp=0
! grep -qx -- dev-cp <<<"$existing" || has_dev_cp=1
wait_servers() {
  ((has_dev_cp)) || return 0
  wait_until "$wait_seconds" "every SPIRE server of dev-cp is Ready" servers_ready || die "a SPIRE server of dev-cp is still not Ready after ${wait_seconds}s. Read: CELL=dev-cp mise run cell:verify"
}

# Step 1: the cordoned nodes.
nodes="$(cordoned_nodes)" || exit 1
if [[ -n "$nodes" ]]; then
  for node in $nodes; do
    log "uncordoning the node $node"
    kubectl --context kind-dev-cp uncordon "$node" >/dev/null || die "could not uncordon the node $node. Check it with: mise x -- kubectl --context kind-dev-cp get node $node, or remove its line from build/gate/m13-cordon"
  done
  rm -f "$cordon_file"
fi

# Steps 2 and 3: the servers and the rotation. A rotation that changed the role comes first, because the servers can be down for that reason.
rotation_first=0
if [[ -e "$rotation_file" ]]; then
  last_step="$(sed -n 's/^STEP=//p' "$rotation_file" | tail -n 1)"
  case "$last_step" in altered | patched | restarted-*) rotation_first=1 ;; esac
fi
if ((rotation_first)); then
  :
elif [[ -e "$rotation_file" ]]; then
  ((!has_dev_cp)) || wait_until "$wait_seconds" "every SPIRE server of dev-cp is Ready" servers_ready \
    || log "a SPIRE server of dev-cp is not Ready, so the rotation script decides"
else
  wait_servers
fi
if [[ -e "$rotation_file" ]]; then
  log "build/gate/m13-rotation exists, so the rotation of the datastore password finishes"
  CELL=dev-cp mise run spire:rotate-datastore-password || die "CELL=dev-cp mise run spire:rotate-datastore-password failed"
fi
wait_servers

# Step 4a: the ingress policy of the ClusterIP probe.
if ((has_dev_cp)); then
  log "deleting the NetworkPolicy spire-system/$clusterip_policy of dev-cp"
  kubectl --context kind-dev-cp -n spire-system delete networkpolicy "$clusterip_policy" --ignore-not-found >/dev/null \
    || die "could not delete the NetworkPolicy spire-system/$clusterip_policy of dev-cp"
fi

# Step 4: the test namespaces.
for c in $existing; do
  namespaces="$(m13_namespaces "$c")" || die "could not list the namespaces of $c"
  for ns in $namespaces; do
    kubectl --context "kind-$c" delete namespace "$ns" --wait=false >/dev/null || die "could not delete the namespace $ns of $c"
  done
done
no_namespaces() {
  local c out
  for c in $existing; do
    out="$(m13_namespaces "$c" 2>/dev/null)" || return 1
    [[ -z "$out" ]] || return 1
  done
}
wait_until "$wait_seconds" "no test namespace m13-* is left" no_namespaces || die "a test namespace m13-* is still there after ${wait_seconds}s"

# Step 4b: the attestprobe runs of the M13 tests. Each line goes only after its objects and agents are gone.
probes="$(probe_lines)" || exit 1
probe_list=()
while IFS= read -r line; do probe_list+=("$line"); done <<<"$probes"
for line in "${probe_list[@]}"; do
  [[ -n "$line" ]] || continue
  read -r c run uid <<<"$line"
  if grep -qx -- "$c" <<<"$existing"; then
    if [[ "$uid" == - ]]; then
      uid="$(kubectl --context "kind-$c" -n "$celld_ns" get pods -l "$probe_label=$run" -o 'jsonpath={.items[*].metadata.uid}')" \
        || die "could not read the probe pod of the run $run in $c"
      uid="${uid%% *}"
      uid="${uid:--}"
    fi
    log "deleting the attestprobe Job and NetworkPolicy of the run $run in $c"
    kubectl --context "kind-$c" -n "$celld_ns" delete jobs,networkpolicies -l "$probe_label=$run" --cascade=foreground --ignore-not-found --wait=true --timeout=180s >/dev/null \
      || die "could not delete the attestprobe objects of the run $run in $c"
  fi
  if [[ "$uid" == - ]]; then
    log "the run $run of $c has no probe pod left, so no agent of it can be found"
  elif ((has_dev_cp)); then
    server="$(spire_server_ready_pod dev-cp 2>&1)" || die "$server"
    agents="$(kubectl --context kind-dev-cp -n spire-system exec "$server" -c spire-server -- \
      /opt/spire/bin/spire-server agent list -socketPath /run/spire/sockets/api.sock -output json)" || die "could not list the agents of the SPIRE server in dev-cp"
    ids="$(jq -r --arg p "/spire/agent/cluster_jwt/$c/$uid/" '.agents[]? | select((.id.path // "") | startswith($p)) | "spiffe://\(.id.trust_domain)\(.id.path)"' <<<"$agents")" \
      || die "the agent list of the SPIRE server in dev-cp is no JSON"
    n=0
    for id in $ids; do
      kubectl --context kind-dev-cp -n spire-system exec "$server" -c spire-server -- \
        /opt/spire/bin/spire-server agent evict -socketPath /run/spire/sockets/api.sock -spiffeID "$id" >/dev/null || die "could not evict the probe agent $id"
      n=$((n + 1))
    done
    log "evicted $n agents of the probe pod $uid of $c"
  fi
  { grep -vxF -- "$line" "$probes_file" || true; } >"$probes_file.new"
  if [[ -s "$probes_file.new" ]]; then mv "$probes_file.new" "$probes_file"; else rm -f "$probes_file" "$probes_file.new"; fi
done

# Step 5: the refill of the drained sources.
log "waiting ${refill_seconds}s, so each drained source refills"
sleep "$refill_seconds"

# Step 6: harness:status.
harness_status_settled || die "harness:status reports a bad value after the repair. Read its problems"
log "every trace of a run of gate:m13 is repaired"
