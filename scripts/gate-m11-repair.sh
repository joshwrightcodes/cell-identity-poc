#!/usr/bin/env bash
# Repair what a gate:m11 run can leave behind. The M11 tests restore mgmtd, force key sets into the records, rotate the root CA and the keys of
# mgmtd, change the API server key of dev-cell-1, cut links with the helpers of M9 and may build images with an overlay. The script
#   1. when build/images.env holds a line "# overlay" or build/gate/m11-roll exists, runs a full mise run images with no POC_IMAGES_OVERLAY, then
#      CELL=<cell> mise run cell:up for each live cell, CELL=dev-cp mise run cell:up and CELL=management LINK_ONLY=mgmt-api mise run cell:link, so each
#      workload runs an image with no overlay again. The script writes build/gate/m11-roll before the build and removes it after the roll, so a stopped
#      roll goes on in the next run. A failed read of the live cells stops the repair;
#   2. heals every cut of the partition tool (scripts/partition.sh heal --all), because an M11 test cuts links with the helpers of M9. A failed list stops it;
#   3. when build/gate/m11-restore exists (a test writes it before it restores the state of mgmtd), runs mise run mgmt:resume and removes the marker. A line "reset <backup name> <public key>" in the marker
#      is written just before a test resets the state of mgmtd, which then holds a new key and an empty state. When mgmtd already signs with the recorded key, the script does no undo. Otherwise it first runs
#      mise run mgmt:restore-state -- --undo-reset <public key>, which puts the state and the key from before the reset back (the backup name is evidence only, and the script restores no backup). A failed undo,
#      or a line with no key, stops the repair with an owner message and no fallback, because a restored backup with the new key leaves the plane blocked. When envd or the gateway does not pin the key of mgmtd after the undo, it runs
#      CELL=dev-cp HARNESS_ONLY=envd mise run cell:up before the resume. After the resume it runs a full CELL=dev-cp mise run cell:up only when the gateway still pins another key. A forced epoch and a pending
#      epoch statement end at the epoch bump of mgmt:resume for mgmtd and envd, so the marker covers them. A host service with the old binary keeps the revision of a forced serve as its mark.
#      After the resume, the script runs mise run hostsvc:serve -- spec --reset when its spec revision is above the revision that mgmtd signed. The command refuses while a step runs a stage.
#      When build/gate/m10-targets exists, the script names mise run gate:m10:repair at the end, because the test cleanup that lowers a mark of a bundle state belongs to that script;
#   4. for each class in build/gate/m11-served (one class on each line, written before a test serves a forced set), puts the envelope that mgmtd holds for the class back with mise run mgmt -- keysets restore, confirms that no class has a forced envelope any more, and removes the marker. The script never
#      serves a set from build/keysets. A forced class that the marker does not name is an owner action: the script never restores it, reports it with
#      the owner command and ends with status 1;
#   5. when build/gate/m11-root exists (a test writes it before it rotates the root) and a rotation is in flight (build/pki/root-next.env exists, or
#      build/pki/root.env has SWITCHED_AT and no RETIRE_ACKED), runs CELL=dev-cp mise run pki:rotate-root, which goes on from the step that stopped, and
#      removes the marker. When the retire step exits with status 4 (a cell in an island has not acknowledged the retire set), the script starts nothing new:
#      it keeps the marker, reports the cells and ends with status 1, and a later run (after the cells reconnect) only waits for the acknowledgements. The marker holds exactly mode=planned or mode=emergency (the second adds --emergency). With no rotation in flight the script
#      removes the marker and logs it. Any other content stops the repair;
#   5b. when build/gate/m11-mgmtkey exists (a test writes it before it rotates the signing key of mgmtd) the script reads mise run mgmt -- status and keysets get, and
#      resumes only a rotation whose stage matches the mode. With mode=planned and a staged key, or mode=emergency and a staged key or a pending quorum set, it runs
#      mise run mgmt -- rotate-signing-key --yes (plus --emergency), which goes on from the step that stopped. With mode=planned, no staged key and a held mgmt-keys set of
#      two keys (the commit went through), it runs hostsvc:serve -- sync, then the steps planes and retire of rotate-signing-key, in the order of that script. A planned
#      marker with a pending set and no staged key, or an emergency marker with a planned stage, is an owner action: the script names the command, keeps the marker and ends
#      with status 1. When no rotation is in flight, it runs hostsvc:serve -- sync. After each resume, the script compares mgmt -- pubkey with ConfigMap mgmt-signing-pub of management and ConfigMap mgmt-spec-key
#      of envd and of the gateway in dev-cp. When one differs, it runs hostsvc:serve -- sync and the step planes. With mode=planned and nothing in flight, it then runs the step retire again
#      when the one held key is the key that mgmtd signs with. That step publishes a signed set that a stopped run left, and a set that another gate left rolled back. Otherwise it keeps the marker and names the cause.
#      It removes the marker only when all three equal the key and no step failed.
#      After an emergency rotation that finished (the planes hold the key), it runs mise run bundle -- verify --target <cell> for dev-cp and each live cell and publishes again, with mise run bundle -- publish --target <cell> --wait as POC_APPROVER, each cell that fails,
#      because the removed key signed the roots of the cells and bundle -- verify refuses such a root. A cell in an island, and a publish that fails, go to the left items and keep the marker.
#      The marker holds exactly mode=planned or mode=emergency. Any other content stops the repair;
#   6. for each cell that mgmtd holds cluster keys for (mgmt -- keys held): approves the hold with mise run approve -- keys --expect-sha <digest>, as POC_APPROVER, only when
#      build/gate/m11-held has a line "<cell> <key-sha256>" that names the cell and the jwksSHA256 of the hold (a test writes the line before it makes the
#      hold), and removes that line. A line with no matching hold is pruned and logged. Any other hold stays, and the repair fails with the owner command mise run approve -- keys --cell <cell>. The hold of
#      dev-cell-1 comes from the key rotation test and is dropped: gate-m2-repair.sh puts the API server back and runs the key check, which ends the hold.
#      The script runs gate-m2-repair.sh when it reports a trace or mgmtd holds keys of dev-cell-1;
#   7. deletes each namespace m11-<name> with the label cell.poc.internal/e2e=true in every existing cluster, and waits until none is left;
#   8. waits until mgmtd-0 is Ready (GATE_M11_WAIT), runs hostsvc:serve -- sync, then runs mise run harness:status until it passes, up to HARNESS_STATUS_WAIT seconds (default 600).
# Recovery seeds: the script reads none and holds none. Step 1 (cell:link of management), step 3 (mgmt:resume), step 5 (pki:rotate-root) and step 5b (rotate-signing-key with mode=emergency) call scripts that
# may read a recovery seed in a pipe when the quorum signs a change, with the signers of POC_RECOVERY_SIGNERS. Step 5b with mode=planned reads the seeds of the two approvers of POC_ROTATE_APPROVERS in the pipes
# of keysets -- approve, and the sync and planes steps read no seed. Step 4 reads no seed. Step 6 reads the seed of an approver in a pipe of
# approve.sh. The script reads no root CA key. It touches no object without the label and none with another prefix. It is safe to run again.
#
# Usage: gate-m11-repair.sh [--check]
#   --check lists each trace, and exits 1 when it finds one. It changes nothing.
# GATE_M11_OVERLAY=1 makes --check ignore the line # overlay of build/images.env, for a gate run on an image build with an overlay. The repair itself still rebuilds the images with no overlay.
# GATE_M11_WAIT bounds the wait for the namespaces in seconds (default 180) and GATE_M11_POLL the seconds between two reads (default 5).
# Step 5b after an emergency rotation (a publish of each connected cell) and step 6 need POC_APPROVER (from the environment or .envrc.local, with no default) when they approve a set or a recorded hold. The script then stops with status 3.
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
forced_command="mise run mgmt -- keysets restore (the held envelope of the class from mise run mgmt -- keysets get, in a JSON array on standard input)"
test_label="cell.poc.internal/e2e"
restore_marker="$BUILD_ROOT/gate/m11-restore"
served_marker="$BUILD_ROOT/gate/m11-served"
roll_marker="$BUILD_ROOT/gate/m11-roll"
root_marker="$BUILD_ROOT/gate/m11-root"
mgmtkey_marker="$BUILD_ROOT/gate/m11-mgmtkey"
held_marker="$BUILD_ROOT/gate/m11-held"
images_env="$BUILD_ROOT/images.env"
root_env="$BUILD_ROOT/pki/root.env"
root_next_env="$BUILD_ROOT/pki/root-next.env"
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

# root_in_flight succeeds when a root rotation started and did not end.
root_in_flight() {
  [[ -e "$root_next_env" ]] && return 0
  [[ -f "$root_env" ]] && grep -q '^SWITCHED_AT=.' "$root_env" && ! grep -q '^RETIRE_ACKED=.' "$root_env"
}

# forced_classes prints each class for which mgmtd serves a forced envelope.
forced_classes() {
  local out
  out="$(mise run mgmt -- keysets get 2>/dev/null)" || die "mise run mgmt -- keysets get failed. Run: mise run harness:status"
  jq -r '(.classes // {}) | to_entries[] | select((.value.forced // null) | . != null and . != false and . != "" and . != {}) | .key' <<<"$out" \
    || die "mise run mgmt -- keysets get printed no key sets"
}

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
  if has_overlay && [[ "${GATE_M11_OVERLAY:-}" != 1 ]]; then
    echo "build/images.env holds a line # overlay, so the images come from a build with an overlay"
  fi
  if [[ -e "$roll_marker" ]]; then
    echo "build/gate/m11-roll exists, so the roll of the workloads after the build with no overlay did not end"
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
  marked="$(served_classes)" || exit 1
  out="$(forced_classes)" || exit 1
  for c in $out; do
    if grep -qx -- "$c" <<<"$marked"; then
      echo "mgmtd serves a forced envelope for the class $c, so it may serve a set that no quorum signed"
    else
      echo "mgmtd serves a forced envelope for the class $c, and build/gate/m11-served does not name it. The owner restores it with: $forced_command"
    fi
  done
  if [[ -e "$root_marker" ]]; then
    echo "build/gate/m11-root exists, so a root rotation did not end"
  fi
  if [[ -e "$mgmtkey_marker" ]]; then
    echo "build/gate/m11-mgmtkey exists, so a rotation of the signing key of mgmtd did not end"
  fi
  out="$(held_cells)" || exit 1
  while read -r c sha; do
    [[ -n "$c" ]] || continue
    if recorded_hold "$c" "$sha"; then
      echo "mgmtd holds cluster keys for $c (key set $sha) that an M11 test recorded, and no approver released them"
    elif [[ "$c" == dev-cell-1 ]]; then
      echo "mgmtd holds cluster keys for $c (key set $sha) that the key rotation test makes. The repair drops them with the key check: $repair"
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
held_left="" forced_left="" root_left="" mgmtkey_left=""

# Step 1: an image build with an overlay, and the roll after it.
if has_overlay && [[ ! -e "$roll_marker" ]]; then
  mkdir -p "$BUILD_ROOT/gate" || die "could not create build/gate"
  printf 'roll\n' >"$roll_marker" || die "could not write build/gate/m11-roll"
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

# Step 2: the cuts.
out="$(cuts)" || die "the partition tool could not list its rules"
if [[ -n "$out" ]]; then
  "$ROOT/scripts/partition.sh" heal --all >/dev/null || die "the partition tool could not heal every cut"
fi

# planes_hold_key succeeds when the published key and the pinned keys of envd and of the gateway equal the key that mgmtd signs with.
planes_hold_key() {
  local live published envd_key gw_key
  live="$(mise run mgmt -- pubkey | jq -er '."spec.pub"')" || die "mise run mgmt -- pubkey failed"
  published="$(kubectl --context kind-management -n mgmt-system get configmap mgmt-signing-pub -o 'jsonpath={.data.spec\.pub}' 2>/dev/null)" || published=""
  envd_key="$(kubectl --context kind-dev-cp -n envd-system get configmap mgmt-spec-key -o 'jsonpath={.data.spec\.pub}' 2>/dev/null)" || envd_key=""
  gw_key="$(kubectl --context kind-dev-cp -n gateway-system get configmap mgmt-spec-key -o 'jsonpath={.data.spec\.pub}' 2>/dev/null)" || gw_key=""
  [[ "$published" == "$live" && "$envd_key" == "$live" && "$gw_key" == "$live" ]]
}
# gateway_holds_key succeeds when the gateway of dev-cp pins the key that mgmtd signs with.
gateway_holds_key() {
  local live gw_key
  live="$(mise run mgmt -- pubkey | jq -er '."spec.pub"')" || die "mise run mgmt -- pubkey failed"
  gw_key="$(kubectl --context kind-dev-cp -n gateway-system get configmap mgmt-spec-key -o 'jsonpath={.data.spec\.pub}' 2>/dev/null)" || gw_key=""
  [[ "$gw_key" == "$live" ]]
}
# Step 3: a restore of mgmtd.
if [[ -e "$restore_marker" ]]; then
  reset_line="$(grep '^reset ' "$restore_marker" | tail -n 1)" || reset_line=""
  had_reset=0
  if [[ -n "$reset_line" ]]; then
    read -r _ reset_backup reset_key _ <<<"$reset_line"
    [[ "$reset_backup" =~ ^state\.json\.backup-[0-9A-Za-z.-]+$ ]] || die "build/gate/m11-restore names '$reset_backup', which is no state backup. Fix the file"
    live_key="$(mise run mgmt -- pubkey | jq -er '."spec.pub"')" || die "mise run mgmt -- pubkey failed. When mgmtd is down after a reset-state, bring it up with: mise run gate:m4:repair"
    if [[ -n "$reset_key" && "$reset_key" == "$live_key" ]]; then
      log "mgmtd signs with the key from before the reset, so the script does no undo and keeps the state"
    else
      [[ -n "$reset_key" ]] || die "build/gate/m11-restore holds no public key, so the undo of the reset cannot find the key from before it. The owner puts the files back on the volume of mgmtd, or adds the key to the line"
      log "the marker build/gate/m11-restore names a reset, so mgmtd takes back the state and the key from before it"
      mise run mgmt:restore-state -- --undo-reset "$reset_key" || die "mise run mgmt:restore-state -- --undo-reset failed. The script restores no backup, because a backup with the new key leaves the plane blocked. The owner checks the files ed25519.key.reset-<time> and state.json.reset-<time> on the volume of mgmtd (the backup is $reset_backup)"
    fi
    had_reset=1
    if ! planes_hold_key; then
      log "envd or the gateway does not pin the key of mgmtd, so envd renders again"
      CELL=dev-cp HARNESS_ONLY=envd mise run cell:up || die "CELL=dev-cp HARNESS_ONLY=envd mise run cell:up failed"
    fi
  fi
  log "the marker build/gate/m11-restore exists, so mgmtd resumes"
  mise run mgmt:resume || die "mise run mgmt:resume failed"
  host_status="$(mise run hostsvc:serve -- status)" || die "mise run hostsvc:serve -- status failed"
  mgmt_status="$(mise run mgmt -- status)" || die "mise run mgmt -- status failed"
  if jq -ne --argjson h "${host_status:-null}" --argjson m "${mgmt_status:-null}" '($h.spec_revision | type) == "object" and ($m.signed | type) == "object"
    and [$h.spec_revision.epoch, $h.spec_revision.counter] > [$m.signed.epoch, $m.signed.counter]' >/dev/null 2>&1; then
    log "the host service holds a spec revision above the one that mgmtd signed, so its stored spec moves aside"
    mise run hostsvc:serve -- spec --reset || die "mise run hostsvc:serve -- spec --reset failed. Wait until no step runs a stage"
  fi
  if ((had_reset)) && ! gateway_holds_key; then
    log "the gateway of dev-cp does not pin the key of mgmtd, so dev-cp renders in full"
    CELL=dev-cp mise run cell:up || die "CELL=dev-cp mise run cell:up failed"
  fi
  rm -f "$restore_marker"
fi

# Step 4: forced sets.
ids="$(served_classes)" || exit 1
if [[ -n "$ids" ]]; then
  view="$(mise run mgmt -- keysets get)" || die "mise run mgmt -- keysets get failed"
  for c in $ids; do
    envelope="$(jq -c --arg c "$c" '.classes[$c].envelope // empty' <<<"$view")" || die "mise run mgmt -- keysets get printed no key sets"
    [[ -n "$envelope" ]] || die "mgmtd holds no $c set, so it cannot restore it. Put the sets back with: mise run keysets -- restore"
    log "restoring the $c set that mgmtd holds"
    printf '[%s]' "$envelope" | mise run mgmt -- keysets restore >/dev/null || die "mise run mgmt -- keysets restore for $c failed"
  done
  forced="$(forced_classes)" || exit 1
  for c in $ids; do
    ! grep -qx -- "$c" <<<"$forced" || die "mgmtd still serves a forced envelope for $c after the restore"
  done
  rm -f "$served_marker"
fi
forced="$(forced_classes)" || exit 1
for c in $forced; do
  forced_left=1
  left+=("mgmtd serves a forced envelope for the class $c, and build/gate/m11-served does not name it. The owner restores it with: $forced_command")
done

# Step 5: a root rotation.
if [[ -e "$root_marker" ]]; then
  mode="$(cat "$root_marker")" || die "could not read build/gate/m11-root"
  args=()
  case "$mode" in
    mode=planned) ;;
    mode=emergency) args=(-- --emergency) ;;
    *) die "build/gate/m11-root holds '$mode', which is neither mode=planned nor mode=emergency. Fix the file" ;;
  esac
  if root_in_flight; then
    log "the marker build/gate/m11-root exists and a root rotation is in flight, so it goes on ($mode)"
    rc=0
    rotate_out="$(CELL=dev-cp mise run pki:rotate-root ${args[@]+"${args[@]}"})" || rc=$?
    [[ -z "$rotate_out" ]] || printf '%s\n' "$rotate_out"
    if ((rc == 4)); then
      root_left=1
      waiting_cells="$(printf '%s\n' "$rotate_out" | jq -Rrn '[inputs | fromjson? | select(.msg == "pki-rotate-root waits for acknowledgements") | .unacked[]?] | unique | join(",")' 2>/dev/null)" || waiting_cells=""
      left+=("the retire step of the root rotation waits for ${waiting_cells:-a cell} to acknowledge the retire set. Run the repair again when the cells are connected, or: mise run pki:rotate-root -- --step retire")
    elif ((rc != 0)); then
      die "mise run pki:rotate-root failed"
    fi
  else
    log "the marker build/gate/m11-root exists, but no root rotation is in flight, so the script only removes the marker"
  fi
  if [[ -z "$root_left" ]]; then rm -f "$root_marker"; fi
fi

# Step 5b: a rotation of the signing key of mgmtd.
if [[ -e "$mgmtkey_marker" ]]; then
  mode="$(cat "$mgmtkey_marker")" || die "could not read build/gate/m11-mgmtkey"
  args=()
  case "$mode" in
    mode=planned) ;;
    mode=emergency) args=(--emergency) ;;
    *) die "build/gate/m11-mgmtkey holds '$mode', which is neither mode=planned nor mode=emergency. Fix the file" ;;
  esac
  key_view="$(mise run mgmt -- keysets get)" || die "mise run mgmt -- keysets get failed"
  key_status="$(mise run mgmt -- status)" || die "mise run mgmt -- status failed"
  staged_key="$(jq -r '.stagedKey // ""' <<<"$key_status")" || die "mise run mgmt -- status printed no status"
  pending_set="$(jq -r 'if (.pending["mgmt-keys"] // null) != null then "yes" else "" end' <<<"$key_view")" || die "mise run mgmt -- keysets get printed no key sets"
  quorum_only="$(jq -r 'if .quorumOnly["mgmt-keys"] == true then "yes" else "" end' <<<"$key_view")" || die "mise run mgmt -- keysets get printed no key sets"
  held_keys="$(jq -r '(.classes["mgmt-keys"].envelope.payload // empty) | @base64d | fromjson | .keys | length' <<<"$key_view")" || die "mise run mgmt -- keysets get printed no mgmt-keys set"
  held_keys="${held_keys:-0}"
  action=none
  if [[ "$mode" == mode=planned ]]; then
    if [[ -n "$staged_key" ]]; then
      action=run
    elif [[ -n "$pending_set" && "$held_keys" -le 1 ]]; then
      action=owner
      owner_cmd="mise run mgmt -- keysets get, then mise run mgmt -- rotate-signing-key --yes (it starts a new planned rotation)"
    elif [[ "$held_keys" -gt 1 ]]; then
      action=retire
    fi
  else
    if [[ ( -n "$pending_set" && -z "$quorum_only" ) || "$held_keys" -gt 1 ]]; then
      action=owner
      owner_cmd="mise run mgmt -- keysets get, then mise run mgmt -- rotate-signing-key --yes (to finish the planned stage), or mise run mgmt -- rotate-signing-key --emergency (to discard it)"
    elif [[ -n "$staged_key" || -n "$pending_set" ]]; then
      action=run
    fi
  fi
  case "$action" in
    owner)
      mgmtkey_left=1
      left+=("the marker build/gate/m11-mgmtkey ($mode) does not match the stage of mgmtd. The owner decides with: $owner_cmd")
      ;;
    run)
      log "the marker build/gate/m11-mgmtkey exists and a rotation of the signing key is in flight, so it goes on ($mode)"
      mise run mgmt -- rotate-signing-key --yes ${args[@]+"${args[@]}"} || die "mise run mgmt -- rotate-signing-key failed"
      ;;
    retire)
      log "the marker build/gate/m11-mgmtkey exists and the commit went through, so sync, planes and retire run in this order"
      mise run hostsvc:serve -- sync || die "mise run hostsvc:serve -- sync failed"
      mise run mgmt -- rotate-signing-key --step planes || die "mise run mgmt -- rotate-signing-key --step planes failed"
      mise run mgmt -- rotate-signing-key --yes --step retire || die "mise run mgmt -- rotate-signing-key --step retire failed"
      ;;
    none)
      log "the marker build/gate/m11-mgmtkey exists, but no rotation of the signing key is in flight"
      mise run hostsvc:serve -- sync || die "mise run hostsvc:serve -- sync failed"
      ;;
  esac
  if [[ -z "$mgmtkey_left" ]]; then
    if ! planes_hold_key; then
      log "the planes do not hold the key that mgmtd signs with, so sync and planes run"
      mise run hostsvc:serve -- sync || die "mise run hostsvc:serve -- sync failed"
      mise run mgmt -- rotate-signing-key --step planes || die "mise run mgmt -- rotate-signing-key --step planes failed"
      planes_hold_key || die "the planes still do not hold the key that mgmtd signs with"
    fi
    if [[ "$mode" == mode=planned && "$action" == none ]]; then
      held_key="$(jq -r '(.classes["mgmt-keys"].envelope.payload // empty) | @base64d | fromjson | .keys[0].data // ""' <<<"$key_view")" || held_key=""
      now_key="$(mise run mgmt -- pubkey | jq -r '."spec.pub" // ""')" || now_key=""
      if [[ "$held_keys" -ne 1 ]]; then
        mgmtkey_left=1
        left+=("mgmtd holds $held_keys keys in its mgmt-keys set, so the step retire cannot republish the signed sets. Look at: mise run mgmt -- keysets get")
      elif [[ -z "$now_key" || "$held_key" != "$now_key" ]]; then
        mgmtkey_left=1
        left+=("the held mgmt-keys key is not the key that mgmtd signs with, so the step retire cannot republish the signed sets. Look at: mise run mgmt -- keysets get")
      else
        mise run mgmt -- rotate-signing-key --yes --step retire \
          || { mgmtkey_left=1; left+=("the republish of the signed sets failed. Run: mise run mgmt -- rotate-signing-key --yes --step retire"); }
      fi
    fi
    if [[ "$mode" == mode=emergency ]]; then
      cells="$(live_cells)" || die "the live cells are unknown, so the roots of the cells cannot be published again"
      if grep -qx dev-cp <<<"$existing"; then cells="dev-cp"$'\n'"$cells"; fi
      islands="$(island_cells)" || die "the status of the gateway is unreadable, so the cells in an island are unknown"
      for c in $cells; do
        if grep -qx -- "$c" <<<"$islands"; then
          mgmtkey_left=1
          left+=("$c is in an island, and its root stays signed by the removed key. After it reconnects, run: mise run bundle -- publish --target $c --wait")
          continue
        fi
        if mise run bundle -- verify --target "$c" >/dev/null 2>&1; then
          log "the root of $c verifies, so the repair does not publish it again"
          continue
        fi
        require_approver
        log "the removed key signed the root of $c, so the repair publishes it again as $POC_APPROVER"
        if ! mise run bundle -- publish --target "$c" --wait; then
          mgmtkey_left=1
          left+=("the publish of $c failed. Run: mise run bundle -- publish --target $c --wait")
        fi
      done
    fi
    if [[ -z "$mgmtkey_left" ]]; then rm -f "$mgmtkey_marker"; fi
  fi
fi

# Step 6: held cluster keys, then the API server of dev-cell-1.
held="$(held_cells)" || exit 1
if [[ -f "$held_marker" ]]; then
  : >"$held_marker.new"
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    if grep -qxF -- "$line" <<<"$held"; then
      printf '%s\n' "$line" >>"$held_marker.new"
    else
      log "build/gate/m11-held names '$line', and mgmtd holds no such keys, so the script removes the line"
    fi
  done <"$held_marker"
  mv "$held_marker.new" "$held_marker"
fi
while read -r c sha; do
  [[ -n "$c" && "$c" != dev-cell-1 ]] || continue
  recorded_hold "$c" "$sha" || continue
  require_approver
  log "approving the cluster keys of $c that an M11 test recorded, as $POC_APPROVER"
  mise run approve -- keys --cell "$c" --expect-sha "$sha" --yes >/dev/null || die "mise run approve -- keys for $c failed"
  grep -vxF -- "$c $sha" "$held_marker" >"$held_marker.new" || true
  mv "$held_marker.new" "$held_marker"
done <<<"$held"
if grep -q '^dev-cell-1 ' <<<"$held" || ! m2_traces >/dev/null; then
  "$ROOT/scripts/gate-m2-repair.sh" || die "gate-m2-repair.sh failed"
fi
held="$(held_cells)" || exit 1
while read -r c sha; do
  [[ -n "$c" ]] || continue
  held_left=1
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

# Step 8: harness:status. The host service takes the recovery set that mgmtd holds first.
mgmtd_ready() {
  [[ "$(kubectl --context kind-management -n mgmt-system get pod mgmtd-0 -o 'jsonpath={.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null || true)" == True ]]
}
wait_until "$wait_seconds" "mgmtd-0 is Ready" mgmtd_ready || die "mgmtd-0 is not Ready after ${wait_seconds}s, so the host service cannot read the recovery set"
mise run hostsvc:serve -- sync || die "mise run hostsvc:serve -- sync failed"
harness_status_settled || die "harness:status reports a bad value after the repair. Read its problems"
if [[ -e "$BUILD_ROOT/gate/m10-targets" ]]; then
  log "build/gate/m10-targets exists, so a test left the bundle state of a target. Run: mise run gate:m10:repair"
fi
if ((${#left[@]} > 0)); then
  printf 'error: %s\n' "${left[@]}" >&2
  what=()
  [[ -z "$held_left" ]] || what+=("held cluster keys")
  [[ -z "$forced_left" ]] || what+=("forced key set classes")
  [[ -z "$root_left" ]] || what+=("a retire that waits for the acknowledgement of a cell")
  [[ -z "$mgmtkey_left" ]] || what+=("a rotation of the mgmtd key that needs the owner")
  joined=""
  for i in "${!what[@]}"; do
    if ((i == 0)); then joined="${what[i]}"; elif ((i == ${#what[@]} - 1)); then joined="$joined and ${what[i]}"; else joined="$joined, ${what[i]}"; fi
  done
  die "the repair left $joined"
fi
log "every trace of a run of gate:m11 is repaired"
