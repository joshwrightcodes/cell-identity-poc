#!/usr/bin/env bash
# Repair what a gate:m10 run can leave behind. The M10 tests cut links, force a directory, remove an approver, lower the mark of a bundle
# state, move the root tag and sign sets that stay open, and they run probe objects in namespaces m10-<name>. The script
#   1. heals every cut of the partition tool (scripts/partition.sh heal --all), because a M10 test cuts a link with the helpers of M9;
#   2. when build/gate/m10-forced exists (a test writes it before it forces a directory into mgmtd), runs mise run approvers -- restore, which puts the
#      newest adopted directory back, and removes the marker;
#   3. when build/gate/m10-removed names an approver (one ID on each line, written before a test removes it), proposes that approver again from its
#      entry in build/approvers/keys.env, unless the directory holds it, and removes the marker. POC_APPROVER and one other approver sign the change;
#   4. closes each bundle.apply operation that expired with no final result (mise run mgmt -- op close), and waits until no operation is open;
#   5. publishes the hydrated set of each target in build/gate/m10-targets (one cluster on each line, written before a test lowers the mark of its bundle
#      state or signs a set for it), as POC_APPROVER, so that the version rises above a mark that a test lowered. It removes the file when every publish ended;
#   6. removes the annotation cell.poc.internal/root-guard from ConfigMap bundle-state of each target, which the break glass of the root guard sets;
#   7. deletes each namespace m10-<name> with the label cell.poc.internal/e2e=true in every existing cluster, and waits until none is left;
#   8. runs mise run harness:status until it passes, up to HARNESS_STATUS_WAIT seconds (default 600).
# It touches no object without the label and none with another prefix. It is safe to run again.
#
# Usage: gate-m10-repair.sh [--check]
#   --check lists each trace with the repair command, and exits 1 when it finds one. It changes nothing. An expired operation that no served set
#   used is only information. It exits 0 when it finds no trace.
# GATE_M10_WAIT bounds the wait for the namespaces in seconds (default 180), GATE_M10_OPEN_WAIT the wait for an open operation (default 2100, as long as
# the expiry of a served set plus margin), and GATE_M10_POLL the seconds between two reads (default 5).
# The step 5 needs POC_APPROVER (from the environment or .envrc.local, with no default). The script stops with status 3 without it.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/approver-lib.sh"

check=0
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  *) die "usage: gate-m10-repair.sh [--check]" ;;
esac
((${#} <= 1)) || die "usage: gate-m10-repair.sh [--check]"
repair="mise run gate:m10:repair"
test_label="cell.poc.internal/e2e"
forced="$BUILD_ROOT/gate/m10-forced"
removed="$BUILD_ROOT/gate/m10-removed"
recorded="$BUILD_ROOT/gate/m10-targets"
guard_annotation="cell.poc.internal/root-guard"
wait_seconds="${GATE_M10_WAIT:-180}"
open_wait="${GATE_M10_OPEN_WAIT:-2100}"
poll="${GATE_M10_POLL:-5}"

existing="$(existing_clusters)" || die "could not list the clusters. Run: mise run harness:status"

# The targets are the existing clusters with a bundle role: dev-cp first, then each cell in topology order.
targets=()
for want in cp cell; do
  for cluster in $existing; do
    role="$(bundle_role_of "$cluster" 2>/dev/null)" || continue
    [[ "$role" != "$want" ]] || targets+=("$cluster")
  done
done

# cuts prints one line for each rule of the partition tool, as node and tag.
cuts() {
  local out
  [[ -x "$ROOT/scripts/partition.sh" ]] || return 0
  out="$("$ROOT/scripts/partition.sh" list)" || { echo "the partition tool could not list its rules. Run: mise run partition -- list" >&2; return 1; }
  [[ -z "$out" ]] || jq -r '"\(.node) \(.tag)"' <<<"$out"
}

# crumb_ids <file> prints the lines of a breadcrumb that hold a name of a cluster or an approver ID. Another line stops the script.
crumb_ids() {
  local line
  [[ -f "$1" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?$ ]] || die "${1#"$ROOT"/} holds '$line', which is no name. Fix the file, then run: $repair"
    printf '%s\n' "$line"
  done <"$1"
}

# pause_of <target> prints the value of the guard annotation of ConfigMap bundle-state in the target, and nothing when it is absent.
pause_of() {
  local ns
  ns="$(bundle_state_ns "$(bundle_role_of "$1")")" || exit 1
  kubectl --context "kind-$1" -n "$ns" get configmap bundle-state --ignore-not-found \
    -o "jsonpath={.metadata.annotations.cell\\.poc\\.internal/root-guard}" || die "could not read ConfigMap bundle-state of $1"
}

# m10_namespaces <cluster> prints the namespaces m10-<name> with the test label in the cluster.
m10_namespaces() {
  local out
  out="$(kubectl --context "kind-$1" get namespaces -l "$test_label=true" -o name)" || return 1
  grep '^namespace/m10-' <<<"$out" | sed 's|^namespace/||' || true
}

# op_ids <jq filter> prints the IDs of the bundle.apply operations of mgmtd that match the filter.
op_ids() {
  local ops
  ops="$(mise run mgmt -- op list 2>/dev/null)" || die "could not list the operations of mgmtd. Run: mise run mgmt -- op list"
  jq -r ".ops[]? | select(.kind == \"bundle.apply\" and ($1)) | .id" <<<"$ops" || die "mise run mgmt -- op list printed no operation list"
}
open_ops() { op_ids '.state == "open"'; }
expired_ops() { op_ids '.state == "expired"'; }

# traces prints one line for each trace of a stopped run. Each read that fails stops the script, because a failed read in a loop list would hide a trace.
traces() {
  local out ids node tag id c ns
  out="$(cuts)" || exit 1
  while read -r node tag; do
    if [[ -n "$node" ]]; then echo "the node $node holds the cut $tag of the partition tool"; fi
  done <<<"$out"
  if [[ -e "$forced" ]]; then
    echo "the marker build/gate/m10-forced exists, so mgmtd may hold a directory that no approver signed"
  fi
  ids="$(crumb_ids "$removed")" || exit 1
  for id in $ids; do
    echo "build/gate/m10-removed names $id, which a test removed from the directory"
  done
  ids="$(crumb_ids "$recorded")" || exit 1
  for id in $ids; do
    echo "build/gate/m10-targets names $id, so a test changed its signed set or lowered the mark of its bundle state"
  done
  ids="$(open_ops)" || exit 1
  for id in $ids; do
    echo "the bundle.apply operation $id is open, so mgmtd refuses a new set for its cell until it ends"
  done
  ids="$(expired_ops)" || exit 1
  for id in $ids; do
    echo "the bundle.apply operation $id expired with no final result"
  done
  for c in "${targets[@]}"; do
    out="$(pause_of "$c")" || exit 1
    [[ -z "$out" ]] || echo "ConfigMap bundle-state of $c carries the annotation $guard_annotation, so its root guard is paused"
  done
  for c in $existing; do
    out="$(m10_namespaces "$c")" || die "could not list the namespaces of $c"
    for ns in $out; do
      echo "$c holds the test namespace $ns"
    done
  done
}

if ((check)); then
  found="$(traces)" || exit 1
  [[ -n "$found" ]] || exit 0
  printf '%s\n' "$found" >&2
  die "a run of gate:m10 left traces. Run: $repair"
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

# Step 1: heal every cut.
if [[ -x "$ROOT/scripts/partition.sh" ]]; then
  "$ROOT/scripts/partition.sh" heal --all >/dev/null || die "the partition tool could not heal every cut"
fi

# Step 2: a forced directory.
if [[ -e "$forced" ]]; then
  log "the marker build/gate/m10-forced exists, so the directory is restored"
  mise run approvers -- restore >/dev/null || die "mise run approvers -- restore failed"
  rm -f "$forced"
fi

# Step 3: a removed approver.
ids="$(crumb_ids "$removed")" || exit 1
if [[ -n "$ids" ]]; then
  held="$(mise run approvers -- show)" || die "mise run approvers -- show failed, so the directory is unknown: $(jq -r '.error // empty' <<<"$held" 2>/dev/null || true)"
  for id in $ids; do
    if jq -e --arg id "$id" 'any(.approvers[]?; .id == $id)' >/dev/null <<<"$held"; then
      log "the directory holds $id already"
      continue
    fi
    roles="$(env_value "$id" ROLES)"
    pub="$(env_value "$id" PUB)"
    [[ -n "$roles" && -n "$pub" ]] || die "build/approvers/keys.env holds no roles or public key of $id, so it cannot be added again. Create the key with: mise run approver:create-key -- --id $id --role <role>"
    log "adding $id to the directory again"
    mise run approvers -- propose --add "$id:$roles:$pub" >/dev/null || die "mise run approvers -- propose --add for $id failed"
  done
  rm -f "$removed"
fi

# Step 4: the operations. mgmtd refuses a new set while a served one is open.
ids="$(expired_ops)" || exit 1
for id in $ids; do
  log "closing the expired operation $id"
  mise run mgmt -- op close "$id" >/dev/null || die "could not close the operation $id. Run: mise run mgmt -- op close $id"
done
no_open() { local out; out="$(open_ops 2>/dev/null)" && [[ -z "$out" ]]; }
wait_until "$open_wait" "no bundle.apply operation is open" no_open \
  || die "a bundle.apply operation is still open after ${open_wait}s, and mgmtd refuses a new set until it ends. Read it with: mise run mgmt -- op list"
ids="$(expired_ops)" || exit 1
for id in $ids; do
  mise run mgmt -- op close "$id" >/dev/null || die "could not close the operation $id. Run: mise run mgmt -- op close $id"
done

# Step 5: the hydrated set of each recorded target, which raises the version above a lowered mark.
ids="$(crumb_ids "$recorded")" || exit 1
if [[ -n "$ids" ]]; then
  require_approver
  for target in "${targets[@]}"; do
    grep -qx -- "$target" <<<"$ids" || continue
    log "publishing the hydrated set of $target again"
    if ! err="$(mise run bundle -- publish --target "$target" --wait 2>&1 >/dev/null)"; then
      if [[ "$err" == *bundle_open* ]]; then
        die "mgmtd refused the set of $target because a set is still open (bundle_open): ${err##*$'\n'}. Wait for it to end"
      fi
      die "could not publish the hydrated set of $target: ${err##*$'\n'}. Run: CELL=$target mise run cell:hydrate, then mise run bundle -- publish --target $target --wait"
    fi
  done
  rm -f "$recorded"
fi

# Step 6: a guard pause.
for c in "${targets[@]}"; do
  out="$(pause_of "$c")" || exit 1
  [[ -n "$out" ]] || continue
  ns="$(bundle_state_ns "$(bundle_role_of "$c")")"
  log "removing the guard pause of $c"
  kubectl --context "kind-$c" -n "$ns" annotate configmap bundle-state "$guard_annotation-" >/dev/null \
    || die "could not remove the annotation $guard_annotation from ConfigMap bundle-state of $c"
done

# Step 7: the test namespaces.
for c in $existing; do
  namespaces="$(m10_namespaces "$c")" || die "could not list the namespaces of $c"
  for ns in $namespaces; do
    kubectl --context "kind-$c" delete namespace "$ns" --wait=false >/dev/null || die "could not delete the namespace $ns of $c"
  done
done
no_namespaces() {
  local c out
  for c in $existing; do
    out="$(m10_namespaces "$c" 2>/dev/null)" || return 1
    [[ -z "$out" ]] || return 1
  done
}
wait_until "$wait_seconds" "no test namespace m10-* is left" no_namespaces || die "a test namespace m10-* is still there after ${wait_seconds}s"

# Step 8: harness:status.
harness_status_settled || die "harness:status reports a bad value after the repair. Read its problems"
log "every trace of a run of gate:m10 is repaired"
