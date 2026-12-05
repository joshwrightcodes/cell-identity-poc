#!/usr/bin/env bash
# Repair what a gate:m11 run can leave behind. The M11 tests restore mgmtd, force key sets into the records, rotate the root CA and the keys of
# mgmtd, change the API server key of dev-cell-1, cut links with the helpers of M9 and may build images with an overlay. The script
#   1. when build/images.env holds a line "# overlay", runs a full mise run images with no POC_IMAGES_OVERLAY, then CELL=<cell> mise run cell:up for
#      each live cell and CELL=dev-cp mise run cell:up, so each workload runs an image with no overlay again;
#   2. heals every cut of the partition tool (scripts/partition.sh heal --all), because an M11 test cuts links with the helpers of M9;
#   3. when build/gate/m11-restore exists (a test writes it before it restores the state of mgmtd), runs mise run mgmt:resume and removes the marker;
#   4. when build/gate/m11-served names classes (one class on each line, written before a test serves a forced set), serves the newest cached set of each
#      class again with mise run keysets -- serve (the cache is build/keysets/<class>.json) and removes the marker;
#   5. when build/gate/m11-root exists (a test writes it before it rotates the root), runs CELL=dev-cp mise run pki:rotate-root, which goes on from the step
#      that stopped (the word emergency in the marker adds --emergency), and removes the marker;
#   6. for each cell that mgmtd holds cluster keys for (mgmt -- keys held): approves the hold with mise run approve -- keys, as POC_APPROVER, only when
#      build/gate/m11-held has a line "<cell> <key-sha256>" that names the cell and the jwksSHA256 of the hold (a test writes the line before it makes the
#      hold), and removes that line. Any other hold stays, and the repair fails with the owner command mise run approve -- keys --cell <cell>. The hold of
#      dev-cell-1 comes from the key rotation test and is dropped: gate-m2-repair.sh puts the API server back and runs the key check, which ends the hold.
#      The script runs gate-m2-repair.sh when it reports a trace or mgmtd holds keys of dev-cell-1;
#   7. deletes each namespace m11-<name> with the label cell.poc.internal/e2e=true in every existing cluster, and waits until none is left;
#   8. runs mise run harness:status until it passes, up to HARNESS_STATUS_WAIT seconds (default 600).
# Recovery seeds: the script reads none and holds none. Step 3 (mgmt:resume) and step 5 (pki:rotate-root) call scripts that read a recovery seed in a pipe
# when the quorum signs a change, with the signers of POC_RECOVERY_SIGNERS. Step 4 reads no seed. Step 6 reads the seed of an approver in a pipe of
# approve.sh. The script reads no root CA key. It touches no object without the label and none with another prefix. It is safe to run again.
#
# Usage: gate-m11-repair.sh [--check]
#   --check lists each trace, and exits 1 when it finds one. It changes nothing.
# GATE_M11_WAIT bounds the wait for the namespaces in seconds (default 180) and GATE_M11_POLL the seconds between two reads (default 5).
# Step 6 needs POC_APPROVER (from the environment or .envrc.local, with no default) when it approves a recorded hold. The script then stops with status 3.
export CELL=management
source "$(dirname "$0")/lib.sh"

check=0
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  *) die "usage: gate-m11-repair.sh [--check]" ;;
esac
((${#} <= 1)) || die "usage: gate-m11-repair.sh [--check]"
repair="mise run gate:m11:repair"
test_label="cell.poc.internal/e2e"
restore_marker="$BUILD_ROOT/gate/m11-restore"
served_marker="$BUILD_ROOT/gate/m11-served"
root_marker="$BUILD_ROOT/gate/m11-root"
held_marker="$BUILD_ROOT/gate/m11-held"
images_env="$BUILD_ROOT/images.env"
wait_seconds="${GATE_M11_WAIT:-180}"
poll="${GATE_M11_POLL:-5}"
classes=(recovery mgmt-keys env-roots)

existing="$(existing_clusters)" || die "could not list the clusters. Run: mise run harness:status"

has_overlay() { [[ -f "$images_env" ]] && grep -q '^# overlay ' "$images_env"; }

# cuts prints one line for each rule of the partition tool, as node and tag.
cuts() {
  local out
  [[ -x "$ROOT/scripts/partition.sh" ]] || return 0
  out="$("$ROOT/scripts/partition.sh" list)" || { echo "the partition tool could not list its rules. Run: mise run partition -- list" >&2; return 1; }
  [[ -z "$out" ]] || jq -r '"\(.node) \(.tag)"' <<<"$out"
}

# served_classes prints the lines of build/gate/m11-served. Another line than a class stops the script.
served_classes() {
  local line
  [[ -f "$served_marker" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    [[ " ${classes[*]} " == *" $line "* ]] || die "build/gate/m11-served holds '$line', which is no key set class. Fix the file, then run: $repair"
    printf '%s\n' "$line"
  done <"$served_marker"
}

# held_cells prints one line "<cell> <key-sha256>" for each hold of cluster keys that mgmtd lists.
held_cells() {
  local out
  out="$(mise run mgmt -- keys held 2>/dev/null)" || die "mise run mgmt -- keys held failed. Run: mise run harness:status"
  jq -r '.[]? | "\(.cell) \(.jwksSHA256)"' <<<"$out" || die "mise run mgmt -- keys held printed no list"
}

# recorded_hold <cell> <sha> succeeds when build/gate/m11-held has the line "<cell> <sha>".
recorded_hold() { [[ -f "$held_marker" ]] && grep -qxF -- "$1 $2" "$held_marker"; }

# m2_traces prints the report of gate-m2-repair.sh --check, and fails when it finds a trace.
m2_traces() {
  [[ -x "$ROOT/scripts/gate-m2-repair.sh" ]] || return 0
  "$ROOT/scripts/gate-m2-repair.sh" --check 2>&1
}

# m11_namespaces <cluster> prints the namespaces m11-<name> with the test label in the cluster.
m11_namespaces() {
  local out
  out="$(kubectl --context "kind-$1" get namespaces -l "$test_label=true" -o name)" || return 1
  grep '^namespace/m11-' <<<"$out" | sed 's|^namespace/||' || true
}

# traces prints one line for each trace of a stopped run. Each read that fails stops the script, because a failed read in a loop list would hide a trace.
traces() {
  local out node tag c ns line
  if has_overlay; then
    echo "build/images.env holds a line # overlay, so the images come from a build with an overlay"
  fi
  out="$(cuts)" || exit 1
  while read -r node tag; do
    [[ -z "$node" ]] || echo "the node $node holds the cut $tag of the partition tool"
  done <<<"$out"
  if [[ -e "$restore_marker" ]]; then
    echo "build/gate/m11-restore exists, so a test restored the state of mgmtd and mgmt:resume did not end"
  fi
  out="$(served_classes)" || exit 1
  for c in $out; do
    echo "build/gate/m11-served names the class $c, so mgmtd may serve a set that no quorum signed"
  done
  if [[ -e "$root_marker" ]]; then
    echo "build/gate/m11-root exists, so a root rotation did not end"
  fi
  out="$(held_cells)" || exit 1
  while read -r c sha; do
    [[ -n "$c" ]] || continue
    if recorded_hold "$c" "$sha"; then
      echo "mgmtd holds cluster keys for $c (key set $sha) that an M11 test recorded, and no approver released them"
    else
      echo "mgmtd holds cluster keys for $c (key set $sha) that no M11 test recorded. The owner releases them with: mise run approve -- keys --cell $c"
    fi
  done <<<"$out"
  if out="$(m2_traces)"; then :; else
    while IFS= read -r line; do
      [[ -z "$line" ]] || echo "gate-m2-repair.sh --check: $line"
    done <<<"$out"
  fi
  for c in $existing; do
    out="$(m11_namespaces "$c")" || die "could not list the namespaces of $c"
    for ns in $out; do
      echo "$c holds the test namespace $ns"
    done
  done
}

if ((check)); then
  found="$(traces)" || exit 1
  [[ -n "$found" ]] || exit 0
  printf '%s\n' "$found" >&2
  die "a run of gate:m11 left traces. Run: $repair"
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

left=()

# Step 1: an image build with an overlay.
if has_overlay; then
  log "build/images.env holds a line # overlay, so every image is built again with no overlay"
  env -u POC_IMAGES_OVERLAY mise run images || die "mise run images failed"
  has_overlay && die "build/images.env still holds a line # overlay after a full run of mise run images"
  for c in $(live_cells); do
    log "rolling $c"
    CELL="$c" mise run cell:up || die "CELL=$c mise run cell:up failed"
  done
  CELL=dev-cp mise run cell:up || die "CELL=dev-cp mise run cell:up failed"
fi

# Step 2: the cuts.
if [[ -n "$(cuts)" ]]; then
  "$ROOT/scripts/partition.sh" heal --all >/dev/null || die "the partition tool could not heal every cut"
fi

# Step 3: a restore of mgmtd.
if [[ -e "$restore_marker" ]]; then
  log "the marker build/gate/m11-restore exists, so mgmtd resumes"
  mise run mgmt:resume || die "mise run mgmt:resume failed"
  rm -f "$restore_marker"
fi

# Step 4: forced sets.
ids="$(served_classes)" || exit 1
if [[ -n "$ids" ]]; then
  for c in $ids; do
    [[ -s "$BUILD_ROOT/keysets/$c.json" ]] || die "build/keysets/$c.json holds no cached set, so mgmtd keeps serving a forced $c set. Run: mise run keysets -- restore"
    log "serving the newest cached $c set again"
    mise run keysets -- serve --class "$c" --envelope "$BUILD_ROOT/keysets/$c.json" >/dev/null || die "mise run keysets -- serve for $c failed"
  done
  rm -f "$served_marker"
fi

# Step 5: a root rotation.
if [[ -e "$root_marker" ]]; then
  args=()
  if grep -qw emergency "$root_marker"; then args=(-- --emergency); fi
  log "the marker build/gate/m11-root exists, so the root rotation goes on"
  CELL=dev-cp mise run pki:rotate-root ${args[@]+"${args[@]}"} || die "mise run pki:rotate-root failed"
  rm -f "$root_marker"
fi

# Step 6: held cluster keys, then the API server of dev-cell-1.
held="$(held_cells)" || exit 1
while read -r c sha; do
  [[ -n "$c" && "$c" != dev-cell-1 ]] || continue
  recorded_hold "$c" "$sha" || continue
  require_approver
  log "approving the cluster keys of $c that an M11 test recorded, as $POC_APPROVER"
  mise run approve -- keys --cell "$c" --yes >/dev/null || die "mise run approve -- keys for $c failed"
  grep -vxF -- "$c $sha" "$held_marker" >"$held_marker.new" || true
  mv "$held_marker.new" "$held_marker"
done <<<"$held"
if grep -q '^dev-cell-1 ' <<<"$held" || ! m2_traces >/dev/null; then
  "$ROOT/scripts/gate-m2-repair.sh" || die "gate-m2-repair.sh failed"
fi
held="$(held_cells)" || exit 1
while read -r c sha; do
  [[ -n "$c" ]] || continue
  left+=("mgmtd still holds cluster keys for $c (key set $sha). The owner releases them with: mise run approve -- keys --cell $c")
done <<<"$held"
[[ -s "$held_marker" || ! -e "$held_marker" ]] || rm -f "$held_marker"

# Step 7: the test namespaces.
for c in $existing; do
  namespaces="$(m11_namespaces "$c")" || die "could not list the namespaces of $c"
  for ns in $namespaces; do
    kubectl --context "kind-$c" delete namespace "$ns" --wait=false >/dev/null || die "could not delete the namespace $ns of $c"
  done
done
no_namespaces() {
  local c out
  for c in $existing; do
    out="$(m11_namespaces "$c" 2>/dev/null)" || return 1
    [[ -z "$out" ]] || return 1
  done
}
wait_until "$wait_seconds" "no test namespace m11-* is left" no_namespaces || die "a test namespace m11-* is still there after ${wait_seconds}s"

# Step 8: harness:status.
harness_status_settled || die "harness:status reports a bad value after the repair. Read its problems"
if ((${#left[@]} > 0)); then
  printf 'error: %s\n' "${left[@]}" >&2
  die "the repair left held cluster keys"
fi
log "every trace of a run of gate:m11 is repaired"
