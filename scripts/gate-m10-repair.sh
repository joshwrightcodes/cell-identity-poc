#!/usr/bin/env bash
# Repair what a gate:m10 run can leave behind. The M10 tests cut links, force a directory, remove an approver, raise a floor, lower the mark of a
# bundle state, move the root tag and sign sets that stay open, and they put probe objects (a marker ConfigMap with the e2e label) in apps-sample, and in a namespace m10-<name> when a test makes one. The script
#   1. heals every cut of the partition tool (scripts/partition.sh heal --all), because a M10 test cuts a link with the helpers of M9;
#   2. when build/gate/m10-forced exists (a test writes it before it forces a directory into mgmtd), runs mise run approvers -- restore, which restores
#      the newest adopted directory, and removes the marker. When mgmtd holds a pending directory, which an interrupted change leaves, it posts the
#      held directory again through mgmt -- approvers restore, and that drops the pending one, also a proposal that a person has started;
#   3. when build/gate/m10-removed names an approver (one ID on each line, written before a test removes it), proposes that approver again from its
#      entry in build/approvers/keys.env, unless the directory holds it, and removes the marker. POC_APPROVER and one other approver sign the change.
#      Then it waits until each bound cell with a recent status reports the version of mgmtd (GATE_M10_DIRECTORY_WAIT, default 180 s);
#   4. closes each bundle.apply operation that expired with no final result (mise run mgmt -- op close), and waits until no operation is open;
#   5. restores the floor for each line of build/gate/m10-floors (<target> <epoch>.<counter>, the floor before a test raised it) in ConfigMap
#      approval-state of the target. A running celld keeps the higher floor in memory and writes the ConfigMap again, so the step scales celld to 0, waits until no pod
#      is left, patches the ConfigMap, scales celld to 1, waits for the rollout and reads the floor again. The engine never lowers a floor, so only
#      this step does;
#   6. publishes the hydrated set of each target in build/gate/m10-targets and of each target that holds a probe object, as POC_APPROVER.
#      The version then rises above a mark that a test lowered. A test writes its line before it lowers the mark of the bundle state or signs a set.
#      A probe object is the Application apps-sample or the ConfigMap m10-marker in apps-sample or apps-demo. After a publish it deletes the ConfigMap m10-marker with the label from that target. It removes the file when every publish ended;
#   7. removes the annotation cell.poc.internal/root-guard from ConfigMap bundle-state of each target, which the break glass of the root guard sets;
#   8. deletes each namespace m10-<name> that a test made, with the label cell.poc.internal/e2e=true in every existing cluster, and waits until none is left;
#   9. runs mise run harness:status until it passes, up to HARNESS_STATUS_WAIT seconds (default 600).
# It touches no object without the label and none with another prefix. It is safe to run again.
#
# Usage: gate-m10-repair.sh [--check]
#   --check lists each trace with the repair command, and exits 1 when it finds one. A pending directory, a probe object and a bound cell that reports
#   another version than mgmtd are traces. It changes nothing. An expired operation that no served set used is only information. It exits 0 when it finds no trace.
# GATE_M10_WAIT bounds the wait for the namespaces in seconds (default 180), GATE_M10_OPEN_WAIT the wait for an open operation (default 2100, as long as
# the expiry of a served set plus margin), GATE_M10_DIRECTORY_WAIT the wait for the cell versions (default 180), and GATE_M10_POLL the seconds between two reads (default 5).
# The steps 3 and 6 need POC_APPROVER (from the environment or .envrc.local, with no default). The script stops with status 3 without it.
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
floors="$BUILD_ROOT/gate/m10-floors"
guard_annotation="cell.poc.internal/root-guard"
marker_cm=m10-marker
marker_namespaces=(apps-sample apps-demo)
wait_seconds="${GATE_M10_WAIT:-180}"
open_wait="${GATE_M10_OPEN_WAIT:-2100}"
poll="${GATE_M10_POLL:-5}"
directory_wait="${GATE_M10_DIRECTORY_WAIT:-180}"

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

# crumb_floors prints the lines of build/gate/m10-floors as "<target> <epoch>.<counter>". Another line stops the script.
crumb_floors() {
  local line
  [[ -f "$floors" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ ^[a-z0-9]([-a-z0-9]*[a-z0-9])?\ [0-9]+\.[0-9]+$ ]] || die "build/gate/m10-floors holds '$line', which is no '<target> <epoch>.<counter>'. Fix the file, then run: $repair"
    printf '%s\n' "$line"
  done <"$floors"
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

# probes prints one line for each probe object that a test left in a target: "<target> holds ...".
probes() {
  local target apps ns
  for target in "${targets[@]}"; do
    apps="$(kubectl --context "kind-$target" -n argocd get applications -o json | jq -r '.items[].metadata.name')" \
      || die "could not list the Applications of $target"
    if grep -qx apps-sample <<<"$apps"; then
      printf '%s holds the Application apps-sample\n' "$target"
    fi
    for ns in "${marker_namespaces[@]}"; do
      if [[ -n "$(kubectl --context "kind-$target" -n "$ns" get configmap "$marker_cm" --ignore-not-found -o name)" ]]; then
        printf '%s holds the ConfigMap %s in %s\n' "$target" "$marker_cm" "$ns"
      fi
    done
  done
}

# op_ids <jq filter> prints the IDs of the bundle.apply operations of mgmtd that match the filter.
op_ids() {
  local ops
  ops="$(mise run mgmt -- op list 2>/dev/null)" || die "could not list the operations of mgmtd. Run: mise run mgmt -- op list"
  jq -r ".ops[]? | select(.kind == \"bundle.apply\" and ($1)) | .id" <<<"$ops" || die "mise run mgmt -- op list printed no operation list"
}
open_ops() { op_ids '.state == "open"'; }
expired_ops() { op_ids '.state == "expired" and .served == true'; }
unserved_ops() { op_ids '.state == "expired" and .served != true'; }

# directory_view prints the answer of mgmt -- approvers get, and nothing while mgmtd holds no directory. Another failure stops the script.
directory_view() {
  local out
  if out="$(mise run mgmt -- approvers get 2>/dev/null)"; then printf '%s\n' "$out"; return 0; fi
  [[ "$out" == *no_directory* ]] || die "mise run mgmt -- approvers get failed, so the directory of mgmtd is unknown. Run: mise run harness:status"
}

# status_json prints mise run mgmt -- status, and stops the script when it fails.
status_json() {
  mise run mgmt -- status 2>/dev/null || die "mise run mgmt -- status failed. Run: mise run harness:status"
}

# cell_gaps prints "<cell> <version of the cell or none> <version of mgmtd>" for each bound cell with a status from the last 2 minutes whose version
# differs from the version of mgmtd or is absent. It prints nothing while mgmtd holds no directory.
cell_gaps() {
  local status now
  status="$(status_json)" || exit 1
  now="$(node_now)" || die "could not read the time of the node dev-cp-control-plane. Run: mise run harness:status"
  jq -r --argjson now "$now" 'def ts: try (sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) catch 0;
    def v: "\(.epoch).\(.counter)";
    (.approvers // null) as $m | if $m == null then empty else
    .cells[]? | select(.bound and ($now - ((.lastStatusAt // "") | ts)) <= 120)
    | select((.approvers // null) == null or ([.approvers.epoch, .approvers.counter] < [$m.epoch, $m.counter]))
    | "\(.name) \(if .approvers == null then "none" else (.approvers | v) end) \($m | v)" end' <<<"$status"
}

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
  out="$(probes)" || exit 1
  [[ -z "$out" ]] || printf '%s\n' "$out"
  out="$(directory_view)" || exit 1
  if [[ -n "$out" ]] && jq -e '(.pending // null) != null' >/dev/null <<<"$out"; then
    echo "mgmtd holds a pending approver directory, which an interrupted change left, so it refuses a new proposal"
  fi
  ids="$(crumb_floors)" || exit 1
  while read -r target version; do
    [[ -z "$target" ]] || echo "build/gate/m10-floors names $target, so a test raised its floor above $version and did not write it back"
  done <<<"$ids"
  ids="$(open_ops)" || exit 1
  for id in $ids; do
    echo "the bundle.apply operation $id is open, so mgmtd refuses a new set for its cell until it ends"
  done
  ids="$(expired_ops)" || exit 1
  for id in $ids; do
    echo "the bundle.apply operation $id expired with no final result"
  done
  out="$(cell_gaps)" || exit 1
  while read -r c have want; do
    [[ -z "$c" ]] || echo "$c reports the approver directory version $have, and mgmtd holds version $want"
  done <<<"$out"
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
  unserved="$(unserved_ops)" || exit 1
  for id in $unserved; do echo "info: the operation $id expired and was never served. It is no failure. $repair closes it" >&2; done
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

# Step 2: a forced directory, and a pending one.
changed=0
if [[ -e "$forced" ]]; then
  log "the marker build/gate/m10-forced exists, so the directory is restored"
  out="$(mise run approvers -- restore)" || die "mise run approvers -- restore failed: $(jq -r '.error // empty' <<<"$out" 2>/dev/null || true)"
  rm -f "$forced"
  changed=1
fi
view="$(directory_view)" || exit 1
if [[ -n "$view" ]] && jq -e '(.pending // null) != null' >/dev/null <<<"$view"; then
  log "mgmtd holds a pending directory, so the held directory is posted again, which drops the pending one"
  out="$(jq -c '.envelope' <<<"$view" | mise run mgmt -- approvers restore)" \
    || die "mise run mgmt -- approvers restore failed: $(jq -r '.error // empty' <<<"$out" 2>/dev/null || true)"
  changed=1
fi

# Step 3: a removed approver.
ids="$(crumb_ids "$removed")" || exit 1
if [[ -n "$ids" ]]; then
  require_approver
  view="$(directory_view)" || exit 1
  [[ -n "$view" ]] || die "mgmtd holds no directory, so no approver can be added again. Run: mise run approvers -- restore"
  held="$(jq -r '.envelope.payload | @base64d | fromjson | .approvers[].id' <<<"$view")" || die "the directory of mgmtd holds no readable payload"
  for id in $ids; do
    if grep -qx -- "$id" <<<"$held"; then
      log "the directory holds $id already"
      continue
    fi
    roles="$(env_value "$id" ROLES)"
    pub="$(env_value "$id" PUB)"
    [[ -n "$roles" && -n "$pub" ]] || die "build/approvers/keys.env holds no roles or public key of $id, so it cannot be added again. Create the key with: mise run approver:create-key -- --id $id --role <role>"
    log "adding $id to the directory again"
    out="$(mise run approvers -- propose --add "$id:$roles:$pub")" || die "mise run approvers -- propose --add for $id failed: $(jq -r '.error // empty' <<<"$out" 2>/dev/null || true)"
    changed=1
  done
  rm -f "$removed"
fi

# The cells adopt a change from their next record frame. A cell that stays behind needs the recovery that harness:status names.
no_gaps() { local out; out="$(cell_gaps 2>/dev/null)" && [[ -z "$out" ]]; }
# far_behind prints the cells of cell_gaps that hold a directory in another epoch than mgmtd, or more than 8 changes below it. A record frame
# never brings such a cell up to date.
far_behind() {
  local cell cv mv
  while read -r cell cv mv; do
    [[ -n "$cell" && "$cv" != none ]] || continue
    if [[ "${cv%%.*}" != "${mv%%.*}" ]] || ((${mv#*.} - ${cv#*.} > 8)); then echo "$cell"; fi
  done < <(cell_gaps 2>/dev/null)
}
if ((changed)); then
  wait_until "$directory_wait" "each bound cell reports the directory version of mgmtd" no_gaps \
    || {
      far="$(far_behind)"
      hint="Read their problems with: mise run harness:status"
      for cell in $far; do
        hint+=". $cell is more than 8 changes behind or in another epoch, so it never catches up. $(approval_state_recovery "$cell")"
      done
      die "after ${directory_wait}s these cells report another directory version than mgmtd ($(cell_gaps 2>&1 | paste -sd';' -)). $hint"
    }
fi

# Step 4: the operations. mgmtd refuses a new set while a served one is open.
ids="$(op_ids '.state == "expired"')" || exit 1
for id in $ids; do
  log "closing the expired operation $id"
  mise run mgmt -- op close "$id" >/dev/null || die "could not close the operation $id. Run: mise run mgmt -- op close $id"
done
no_open() { local out; out="$(open_ops 2>/dev/null)" && [[ -z "$out" ]]; }
wait_until "$open_wait" "no bundle.apply operation is open" no_open \
  || die "a bundle.apply operation is still open after ${open_wait}s, and mgmtd refuses a new set until it ends. Read it with: mise run mgmt -- op list"
ids="$(op_ids '.state == "expired"')" || exit 1
for id in $ids; do
  mise run mgmt -- op close "$id" >/dev/null || die "could not close the operation $id. Run: mise run mgmt -- op close $id"
done

# Step 5: the floors that a test raised.
celld_scale() { "${HARNESS_REPLICAS:-$ROOT/scripts/harness-replicas.sh}" "$1" cell-identity-system deployment/celld "$2" >/dev/null; }
ids="$(crumb_floors)" || exit 1
if [[ -n "$ids" ]]; then
  while read -r target version; do
    [[ -n "$target" ]] || continue
    log "restoring the floor $version in the approval state of $target"
    # A running celld keeps the higher floor in memory and writes it to the ConfigMap again, so the write happens while no celld pod runs.
    celld_scale "$target" 0 || die "could not scale celld of $target to 0. Run: scripts/harness-replicas.sh $target cell-identity-system deployment/celld 1"
    kubectl --context "kind-$target" -n cell-identity-system wait --for=delete pod -l app.kubernetes.io/name=celld --timeout=120s >/dev/null \
      || die "a celld pod of $target is still there after 120s, so the floor stays as it is"
    want="$(jq -nc --arg v "$version" '{floor: {epoch: ($v | split(".")[0] | tonumber), counter: ($v | split(".")[1] | tonumber)}}')"
    kubectl --context "kind-$target" -n cell-ops-system patch configmap approval-state --type=merge --field-manager=harness-floor \
      -p "$(jq -nc --arg f "$want" '{data: {"floor.json": $f}}')" >/dev/null \
      || die "could not write the floor of $target"
    celld_scale "$target" 1 || die "could not scale celld of $target to 1. Run: scripts/harness-replicas.sh $target cell-identity-system deployment/celld 1"
    kubectl --context "kind-$target" -n cell-identity-system rollout status deployment/celld --timeout=300s >/dev/null \
      || die "celld of $target is not Ready after 300s"
    got="$(kubectl --context "kind-$target" -n cell-ops-system get configmap approval-state -o 'jsonpath={.data.floor\.json}')" || die "could not read the floor of $target"
    [[ "$(jq -c '.floor' <<<"$got")" == "$(jq -c '.floor' <<<"$want")" ]] || die "the floor of $target is $got after the write, want $want"
  done <<<"$ids"
  rm -f "$floors"
fi

# Step 6: the hydrated set of each recorded target, which raises the version above a lowered mark.
ids="$(crumb_ids "$recorded")" || exit 1
probed="$(probes)" || exit 1
ids="$(printf '%s\n%s\n' "$ids" "$(awk '{print $1}' <<<"$probed")" | sed '/^$/d')"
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
    for ns in "${marker_namespaces[@]}"; do
      kubectl --context "kind-$target" -n "$ns" delete configmap -l "$test_label=true" --field-selector "metadata.name=$marker_cm" --ignore-not-found >/dev/null \
        || die "could not delete the ConfigMap $ns/$marker_cm of $target"
    done
  done
  rm -f "$recorded"
fi

# Step 7: a guard pause.
for c in "${targets[@]}"; do
  out="$(pause_of "$c")" || exit 1
  [[ -n "$out" ]] || continue
  ns="$(bundle_state_ns "$(bundle_role_of "$c")")"
  log "removing the guard pause of $c"
  kubectl --context "kind-$c" -n "$ns" annotate configmap bundle-state "$guard_annotation-" >/dev/null \
    || die "could not remove the annotation $guard_annotation from ConfigMap bundle-state of $c"
done

# Step 8: the test namespaces.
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

# Step 9: harness:status.
harness_status_settled || die "harness:status reports a bad value after the repair. Read its problems"
log "every trace of a run of gate:m10 is repaired"
