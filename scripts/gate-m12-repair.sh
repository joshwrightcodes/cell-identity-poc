#!/usr/bin/env bash
# Repair what a gate:m12 run can leave behind. The M12 tests stop kmsd, rotate a KEK, bind temporary Roles, switch admission to Warn, apply probe sets
# and make probe objects in namespaces m12-<name>. A test writes each change to build/gate/m12-* before it makes it. The script
#   1. starts kmsd (mise run kms:serve -- start) when build/gate/m12-kmsd exists (a line "stopped <UTC>"), and removes the file;
#   2. judges each cluster in build/gate/m12-rotation (<cluster> <phase> <old key_id> <new key_id>) by the state of kmsd, not by the phase in the line, because
#      the phase lines outlive a test. A cluster with retiring KEKs gets mise run kms:rotate-kek -- --cluster <cluster>, which finishes the retiring keys and makes
#      no new KEK. A cluster that holds a KEK that no promote made active (held keys above the active key and the retiring keys) has a rotation that stopped before
#      the promote: the script promotes the new key_id of the last line (mise run kmsd -- ctl promote, the command that kmsd names) and then runs rotate-kek. A cluster
#      with neither has a finished rotation, and no new one starts. Then it removes the file;
#   3. when build/images.env holds a line "# overlay" or build/gate/m12-roll exists, runs a full mise run images with no POC_IMAGES_OVERLAY, then rolls each live
#      cell, dev-cp and the management link, as gate-m11-repair.sh does. The roll marker keeps a stopped roll;
#   4. deletes each Role and binding of build/gate/m12-roles (<cluster> <namespace> <kind> <name>, the kind in any case), and removes the file. A name must start
#      with m12-, and any other name stops the script before it deletes anything;
#   5. deletes the namespaces m12-<name> with the label cell.poc.internal/e2e=true in every existing cluster, and waits until none is left. This comes before step 6,
#      because stage 2 of the admission apply stops while a namespace has no default-deny;
#   6. applies admission with Deny again in each cluster of build/gate/m12-warn (<cluster>), with ADMISSION_WARN_ONLY unset
#      (the script unsets it at its start): HARNESS_ONLY=admission CELL=<cluster> mise run cell:up, which renders the bindings without --warn-only. Then it removes the file;
#   7. closes the expired bundle.apply operations, waits until none is open (GATE_M12_OPEN_WAIT, default 2100 s), then publishes the hydrated set of each cluster of build/gate/m12-sets (<cluster> <last good root digest>), as POC_APPROVER. Before
#      each publish, mise run bundle -- digest computes the root digest of the hydrated render, and a root that differs from the last good one stops the script before the publish. The version then rises above
#      a probe set, and the content is the last good content. It removes the file;
#   8. runs mise run harness:status until it passes.
# Line formats: m12-kmsd "stopped <UTC>"; m12-rotation "<cluster> <phase> <old key_id> <new key_id>"; m12-roles "<cluster> <namespace> <kind> <name>", where kind is Role, RoleBinding,
# ClusterRole, ClusterRoleBinding, Application, ExternalSecret or Secret in any case, and a cluster-scoped kind ignores the namespace field; m12-warn "<cluster>"; m12-sets "<cluster> <last good root digest>", with or without the prefix sha256:.
# Before and after each publish, the root digest must equal that digest, or the script stops.
# A line that does not fit its format stops the script. It is safe to run again.
#
# Usage: gate-m12-repair.sh [--check]
#   --check lists each trace with the repair command, and exits 1 when it finds one. A file m12-kmsd, m12-roles, m12-warn or m12-sets, a cluster with retiring or pending KEKs,
#   a line "# overlay", a namespace m12-<name>, and a live admission binding that is missing, has no Deny or has the action Warn are traces. It changes nothing.
# GATE_M12_OVERLAY=1 makes --check ignore the line # overlay. GATE_M12_WAIT bounds the wait for the namespaces in seconds (default 180), and GATE_M12_POLL
# the seconds between two reads (default 5). Step 7 needs POC_APPROVER (from the environment or .envrc.local, with no default). The script then stops with status 3.
export CELL=management
unset ADMISSION_WARN_ONLY
source "$(dirname "$0")/lib.sh"

check=0
case "${1:-}" in
  "") ;;
  --check) check=1 ;;
  *) die "usage: gate-m12-repair.sh [--check]" ;;
esac
((${#} <= 1)) || die "usage: gate-m12-repair.sh [--check]"
repair="mise run gate:m12:repair"
test_label="cell.poc.internal/e2e"
kmsd_file="$BUILD_ROOT/gate/m12-kmsd"
rotation_file="$BUILD_ROOT/gate/m12-rotation"
roles_file="$BUILD_ROOT/gate/m12-roles"
warn_file="$BUILD_ROOT/gate/m12-warn"
sets_file="$BUILD_ROOT/gate/m12-sets"
roll_marker="$BUILD_ROOT/gate/m12-roll"
images_env="$BUILD_ROOT/images.env"
wait_seconds="${GATE_M12_WAIT:-180}"
poll="${GATE_M12_POLL:-5}"
open_wait="${GATE_M12_OPEN_WAIT:-2100}"
name_re='^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'

existing="$(existing_clusters)" || die "could not list the clusters. Run: mise run harness:status"

has_overlay() { [[ -f "$images_env" ]] && grep -q '^# overlay ' "$images_env"; }

# lines <file> <fields> prints each non-empty line of a gate file that holds exactly that many fields. Another line stops the script.
lines() {
  local line f
  [[ -f "$1" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    read -ra f <<<"$line"
    ((${#f[@]} == $2)) || die "${1#"$ROOT"/} holds '$line', which has ${#f[@]} fields, not $2. Fix the file, then run: $repair"
    printf '%s\n' "$line"
  done <"$1"
}

# roles_lines prints the lines of m12-roles. A name that does not start with m12- stops the script, because a test never makes such an object.
roles_lines() {
  local out c ns k n
  out="$(lines "$roles_file" 4)" || exit 1
  while read -r c ns k n; do
    [[ -z "$c" ]] || [[ "$n" == m12-* ]] || die "${roles_file#"$ROOT"/} holds '$c $ns $k $n', whose name does not start with m12-, so the script does not delete it. Fix the file, then run: $repair"
  done <<<"$out"
  printf '%s' "$out"
}

# clusters_of <file> <fields> prints the distinct names in the first field. A first field that is no name stops the script.
clusters_of() {
  local out c names=()
  out="$(lines "$1" "$2")" || exit 1
  while read -r c _; do
    [[ -n "$c" ]] || continue
    [[ "$c" =~ $name_re ]] || die "${1#"$ROOT"/} holds '$c', which is no cluster name. Fix the file, then run: $repair"
    names+=("$c")
  done <<<"$out"
  ((${#names[@]} == 0)) || printf '%s\n' "${names[@]}" | sort -u
}

# kmsd_status prints the answer of mise run kms:serve -- status, and stops the script when kmsd does not run.
kmsd_status() {
  local out
  out="$(mise run kms:serve -- status)" || die "mise run kms:serve -- status failed"
  jq -e '.running == true and (.kmsd | type) == "object"' >/dev/null <<<"$out" || die "kmsd does not run. Run: mise run kms:serve -- start"
  printf '%s\n' "$out"
}

# retiring_of <status> <cluster> prints the retiring key IDs of the cluster in the status of kmsd.
retiring_of() { jq -r --arg c "$2" '.kmsd.clusters[$c].retiring // [] | .[]' <<<"$1"; }

# pending_count <status> <cluster> prints the number of KEKs that kmsd holds but no promote made active: the held keys, less the active key and the retiring keys.
pending_count() { jq -r --arg c "$2" '(.kmsd.clusters[$c] // {}) as $k | if ($k.key_id // "") == "" then 0 else ([($k.held // 0) - 1 - (($k.retiring // []) | length), 0] | max) end' <<<"$1"; }

# pending_id <cluster> prints the new key_id of the last line of m12-rotation for the cluster, which is the key that a rotation made and did not promote.
pending_id() {
  local id
  id="$(lines "$rotation_file" 4 | awk -v c="$1" '$1 == c { id = $4 } END { print id }')" || exit 1
  [[ "$id" =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "kmsd holds a KEK of $1 that no promote made active, and build/gate/m12-rotation names no valid new key_id for it. Promote it by hand: mise run kmsd -- ctl promote --cluster $1 --key-id <the newest key_id>"
  printf '%s\n' "$id"
}

# m12_namespaces <cluster> prints the namespaces m12-<name> with the test label in the cluster.
m12_namespaces() {
  local out
  out="$(kubectl --context "kind-$1" get namespaces -l "$test_label=true" -o name)" || return 1
  grep '^namespace/m12-' <<<"$out" | sed 's|^namespace/||' || true
}

# admission_traces prints one line for each cluster with a live admission binding that is missing, has no Deny or only warns. It runs the checks of cell:verify.
admission_traces() {
  local c out rc
  for c in $(admission_clusters); do
    grep -qx -- "$c" <<<"$existing" || continue
    rc=0
    out="$(CELL="$c" bash -c 'source "$1/scripts/lib.sh" && source "$1/scripts/verify-lib.sh" && rc=0 && { check_admission_bound || rc=1; check_admission_warn_only || rc=1; } && exit "$rc"' _ "$ROOT" 2>&1)" || rc=$?
    ((rc == 0)) || echo "$c holds an admission binding that is missing, has no Deny or only warns: $(tr '\n' ' ' <<<"$out")"
  done
}

# traces prints one line for each trace of a stopped run. Each read that fails stops the script, because a failed read in a loop list would hide a trace.
traces() {
  local out c ns status k
  if has_overlay && [[ "${GATE_M12_OVERLAY:-}" != 1 ]]; then
    echo "build/images.env holds a line # overlay, so the images come from a build with an overlay"
  fi
  if [[ -e "$roll_marker" ]]; then
    echo "build/gate/m12-roll exists, so the roll of the workloads after the build with no overlay did not end"
  fi
  if [[ -e "$kmsd_file" ]]; then
    echo "build/gate/m12-kmsd exists, so a test stopped kmsd and it may not run"
  fi
  out="$(clusters_of "$rotation_file" 4)" || exit 1
  if [[ -n "$out" ]]; then
    if status="$(mise run kms:serve -- status 2>/dev/null)" && jq -e '.running == true and (.kmsd | type) == "object"' >/dev/null <<<"$status"; then
      for c in $out; do
        for k in $(retiring_of "$status" "$c"); do
          echo "$c holds the retiring KEK $k, so a rotation did not finish"
        done
        if (($(pending_count "$status" "$c") > 0)); then
          echo "$c holds a KEK that no promote made active, so a rotation stopped before the promote"
        fi
      done
    else
      echo "kmsd does not run or does not answer, so the rotations of build/gate/m12-rotation cannot be judged"
    fi
  fi
  out="$(roles_lines)" || exit 1
  while read -r c ns k _; do
    [[ -z "$c" ]] || echo "build/gate/m12-roles names the $k $c/$ns, which a test made"
  done <<<"$out"
  out="$(clusters_of "$warn_file" 1)" || exit 1
  for c in $out; do
    echo "build/gate/m12-warn names $c, so its admission bindings may only warn"
  done
  out="$(clusters_of "$sets_file" 2)" || exit 1
  for c in $out; do
    echo "build/gate/m12-sets names $c, so a test applied a probe set to it"
  done
  admission_traces
  for c in $existing; do
    out="$(m12_namespaces "$c")" || die "could not list the namespaces of $c"
    for ns in $out; do
      echo "$c holds the test namespace $ns"
    done
  done
}

if ((check)); then
  found="$(traces)" || exit 1
  [[ -n "$found" ]] || exit 0
  printf '%s\n' "$found" >&2
  die "a run of gate:m12 left traces. Run: $repair"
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

# Step 1: kmsd.
if [[ -e "$kmsd_file" ]]; then
  log "build/gate/m12-kmsd exists, so kmsd starts"
  mise run kms:serve -- start || die "mise run kms:serve -- start failed"
  rm -f "$kmsd_file"
fi

# Step 2: the KEK rotations. The state of kmsd decides, not the phase of the line. A KEK that no promote made active is a rotation in flight: the script
# promotes it, and kms.sh rotate-kek then finishes the retiring key. It never makes a new KEK.
clusters="$(clusters_of "$rotation_file" 4)" || exit 1
if [[ -n "$clusters" ]]; then
  status="$(kmsd_status)" || exit 1
  for c in $clusters; do
    if (($(pending_count "$status" "$c") > 0)); then
      id="$(pending_id "$c")" || exit 1
      log "$c holds a KEK that no promote made active, so $id is promoted"
      sock="$BUILD_ROOT/kms/ctl.sock"
      [[ "$sock" != "$ROOT/"* ]] || sock="${sock#"$ROOT"/}"
      (cd "$ROOT" && mise run kmsd -- ctl promote --socket "$sock" --cluster "$c" --key-id "$id") \
        || die "promote of $id in $c failed, and the line of m12-rotation may be stale. Promote the newest KEK by hand: mise run kmsd -- ctl promote --socket $sock --cluster $c --key-id <newest key_id>, then run the repair"
      mise run kms:rotate-kek -- --cluster "$c" || die "mise run kms:rotate-kek -- --cluster $c failed"
    elif [[ -n "$(retiring_of "$status" "$c")" ]]; then
      log "$c has retiring KEKs, so its rotation finishes"
      mise run kms:rotate-kek -- --cluster "$c" || die "mise run kms:rotate-kek -- --cluster $c failed"
    else
      log "$c has no retiring or pending KEK, so its rotation is finished and no new one starts"
    fi
  done
  rm -f "$rotation_file"
fi

# Step 3: an image build with an overlay, and the roll after it.
if has_overlay && [[ ! -e "$roll_marker" ]]; then
  mkdir -p "$BUILD_ROOT/gate" || die "could not create build/gate"
  printf 'roll\n' >"$roll_marker" || die "could not write build/gate/m12-roll"
fi
if [[ -e "$roll_marker" ]]; then
  if has_overlay; then
    log "build/images.env holds a line # overlay, so every image is built again with no overlay"
    env -u POC_IMAGES_OVERLAY mise run images || die "mise run images failed"
    has_overlay && die "build/images.env still holds a line # overlay after a full run of mise run images"
  fi
  cells="$(live_cells)" || die "the live cells are unknown, so the roll cannot go on"
  for c in $cells; do
    log "rolling $c"
    CELL="$c" mise run cell:up || die "CELL=$c mise run cell:up failed"
  done
  CELL=dev-cp mise run cell:up || die "CELL=dev-cp mise run cell:up failed"
  log "rolling the management workloads"
  CELL=management LINK_ONLY=mgmt-api mise run cell:link || die "CELL=management LINK_ONLY=mgmt-api mise run cell:link failed"
  rm -f "$roll_marker"
fi

# Step 4: the Roles and bindings.
out="$(roles_lines)" || exit 1
if [[ -n "$out" ]]; then
  while read -r c ns k n; do
    [[ -n "$c" ]] || continue
    k="$(tr '[:upper:]' '[:lower:]' <<<"$k")"
    [[ "$c" =~ $name_re && "$n" =~ ^[a-z0-9]([-a-z0-9.:]*[a-z0-9])?$ ]] || die "build/gate/m12-roles holds '$c $ns $k $n', which has no valid name"
    case "$k" in role | rolebinding | application | externalsecret | secret) [[ "$ns" =~ $name_re ]] || die "build/gate/m12-roles holds '$c $ns $k $n', which has no valid namespace" ;; esac
    case "$k" in
      role | rolebinding | externalsecret | secret)
        log "deleting the $k $n in $ns of $c"
        kubectl --context "kind-$c" -n "$ns" delete "$k" "$n" --ignore-not-found >/dev/null || die "could not delete the $k $n in $ns of $c" ;;
      application)
        log "deleting the $k $n in $ns of $c, and its objects stay"
        kubectl --context "kind-$c" -n "$ns" delete "$k" "$n" --cascade=orphan --ignore-not-found >/dev/null || die "could not delete the $k $n in $ns of $c" ;;
      clusterrole | clusterrolebinding)
        log "deleting the $k $n of $c"
        kubectl --context "kind-$c" delete "$k" "$n" --ignore-not-found >/dev/null || die "could not delete the $k $n of $c" ;;
      *) die "build/gate/m12-roles holds the kind '$k', which is no Role, RoleBinding, ClusterRole, ClusterRoleBinding, Application, ExternalSecret or Secret" ;;
    esac
  done <<<"$out"
  rm -f "$roles_file"
fi

# Step 5: the test namespaces, before admission, because stage 2 of the admission apply stops while a namespace has no default-deny.
for c in $existing; do
  namespaces="$(m12_namespaces "$c")" || die "could not list the namespaces of $c"
  for ns in $namespaces; do
    kubectl --context "kind-$c" delete namespace "$ns" --wait=false >/dev/null || die "could not delete the namespace $ns of $c"
  done
done
no_namespaces() {
  local c out
  for c in $existing; do
    out="$(m12_namespaces "$c" 2>/dev/null)" || return 1
    [[ -z "$out" ]] || return 1
  done
}
wait_until "$wait_seconds" "no test namespace m12-* is left" no_namespaces || die "a test namespace m12-* is still there after ${wait_seconds}s"

# Step 6: admission with Deny.
clusters="$(clusters_of "$warn_file" 1)" || exit 1
if [[ -n "$clusters" ]]; then
  for c in $clusters; do
    log "applying admission with Deny in $c"
    env -u ADMISSION_WARN_ONLY HARNESS_ONLY=admission CELL="$c" mise run cell:up || die "HARNESS_ONLY=admission CELL=$c mise run cell:up failed"
  done
  rm -f "$warn_file"
fi

# op_ids <jq filter> prints the IDs of the bundle.apply operations of mgmtd that match the filter.
op_ids() {
  local ops
  ops="$(mise run mgmt -- op list 2>/dev/null)" || die "could not list the operations of mgmtd. Run: mise run mgmt -- op list"
  jq -r ".ops[]? | select(.kind == \"bundle.apply\" and ($1)) | .id" <<<"$ops" || die "mise run mgmt -- op list printed no operation list"
}
no_open() { local out; out="$(op_ids '.state == "open"' 2>/dev/null)" && [[ -z "$out" ]]; }
close_expired() {
  local id ids
  ids="$(op_ids '.state == "expired"')" || exit 1
  for id in $ids; do
    log "closing the expired operation $id"
    mise run mgmt -- op close "$id" >/dev/null || die "could not close the operation $id. Run: mise run mgmt -- op close $id"
  done
}

# Step 7: the hydrated set of each cluster with a probe set. mgmtd refuses a new set while a served one is open.
out="$(lines "$sets_file" 2)" || exit 1
if [[ -n "$out" ]]; then
  require_approver
  close_expired
  wait_until "$open_wait" "no bundle.apply operation is open" no_open \
    || die "a bundle.apply operation is still open after ${open_wait}s, and mgmtd refuses a new set until it ends. Read it with: mise run mgmt -- op list"
  close_expired
  while read -r c digest; do
    [[ -n "$c" ]] || continue
    [[ "$c" =~ $name_re ]] || die "build/gate/m12-sets holds '$c', which is no cluster name"
    [[ "$digest" =~ ^(sha256:)?[0-9a-f]{64}$ ]] || die "build/gate/m12-sets holds '$digest' for $c, which is no root digest"
    log "publishing the hydrated set of $c again, over a probe set (last good root $digest)"
    rendered="$(mise run bundle -- digest --target "$c")" || die "could not compute the root digest of the hydrated set of $c, and nothing is published. Run: CELL=$c mise run cell:hydrate, then mise run bundle -- digest --target $c"
    [[ "${rendered#sha256:}" == "${digest#sha256:}" ]] || die "the root of the hydrated set of $c is $rendered, and the last good root is $digest. Nothing is published, and the line of $c stays in build/gate/m12-sets. Render the last good content again: CELL=$c mise run cell:hydrate"
    errf="$(mktemp)"
    if ! published="$(mise run bundle -- publish --target "$c" --wait 2>"$errf")"; then
      err="$(tail -n 1 "$errf")"
      rm -f "$errf"
      if [[ "$err" == *bundle_open* ]]; then
        die "mgmtd refused the set of $c because a set is still open (bundle_open): $err. Wait for it to end"
      fi
      die "could not publish the hydrated set of $c: $err. Run: CELL=$c mise run cell:hydrate, then mise run bundle -- publish --target $c --wait"
    fi
    rm -f "$errf"
    got="$(jq -rs '[.[] | select(type == "object" and .rootDigest != null) | .rootDigest] | last // ""' <<<"$published")" || die "the publish of $c printed no JSON"
    [[ -n "$got" ]] || die "the publish of $c printed no rootDigest, so the set cannot be compared with the last good root $digest"
    [[ "${got#sha256:}" == "${digest#sha256:}" ]] || die "the root of the new set of $c is $got, and the last good root is $digest. The set of $c is published and live, and it may differ from the last good set, so check it by hand: mise run bundle -- get --target $c. After the check, remove the line of $c from build/gate/m12-sets"
  done <<<"$out"
  rm -f "$sets_file"
fi

# Step 8: harness:status.
harness_status_settled || die "harness:status reports a bad value after the repair. Read its problems"
log "every trace of a run of gate:m12 is repaired"
