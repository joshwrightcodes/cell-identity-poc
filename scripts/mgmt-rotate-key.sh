#!/usr/bin/env bash
# Rotate the signing key of the management plane: mise run mgmt -- rotate-signing-key [--emergency | --step <name>] [--force].
#
# The default run is the overlap rotation. Each cell trusts both keys while it rolls, so an operation that mgmtd signed under
# either key applies. The steps run in this order:
#   1. stage:   mgmtd ctl rotate-key --stage makes the next key and publishes it as next.pub in ConfigMap
#               mgmt-system/mgmt-signing-pub. The signing key does not change.
#   2. The script waits until that ConfigMap holds next.pub. Then hostsvc:serve -- sync gives next.pub to the host service, and
#      CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up gives it to the cell controller.
#   3. cells:   CELL=<cell> mise run cell:up for each live cell (the cells of harness/topology.yaml with the cell-identity set whose
#               cluster exists). mgmt-op-key then holds the live key and the staged key, and each celld pod restarts with both.
#   4. commit:  mgmtd ctl rotate-key --commit makes the staged key the signing key, re-signs the spec, every record and every
#               open operation at the first revision of the next epoch, and publishes the new key as spec.pub.
#   5. The script waits until that ConfigMap holds the new key. Then hostsvc:serve -- sync gives the new key to the host service,
#      which removes next.pub, because no key is staged.
#   6. planes:  CELL=dev-cp HARNESS_ONLY=envd mise run cell:up and CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up render
#               the new key into envd and the cell controller first, so a step that mgmtd re-signed reaches the host service
#               without waiting for the full render. CELL=dev-cp mise run cell:up renders the new key into the cell gateway and
#               the SPIRE server of dev-cp as well. CELL=management mise run cell:link renders it into the link components of
#               management.
#   7. cells:   the cell passes run again. mgmt-op-key then holds the new key alone, and each celld pod restarts with it.
#   8. The script waits until celld of each cluster has finished its rollout. Then cell:verify runs for management and for dev-cp.
# Between the commit and the second cell pass, cell:verify of each cell fails, because mgmt-op-key holds an old key that is neither
# the live key nor a staged key. CELL=<cell> mise run cell:up repairs that.
# When mgmtd holds a mgmt-keys key set, the cells take the new key through the key set, so no step runs a cell pass and cell:verify has
# no step. The steps then run in this order, and the commands that a person runs are the ones in the error line:
#   1. stage:   as above. mgmtd also proposes the planned set that holds the old and the new key. The script waits for next.pub, runs the
#               two syncs of step 2, and then each of two platform approvers signs the set (mise run keysets -- approve --as <id>), which
#               makes mgmtd adopt it. The approvers are --approvers a,b, or POC_ROTATE_APPROVERS in .envrc.local. --yes passes --yes to
#               each approve, which skips the question on the terminal. The script checks that the pending set holds exactly the old and
#               the new key before it asks for a signature.
#   2. acks:    the script waits until each cell acknowledged that set (mise run keysets -- show). mgmtd refuses the commit before that.
#   3. commit, publish, sync and planes as above. The commit makes mgmtd propose the retire set with the new key alone, signed by the
#      new key. The planes step renders the new key into envd, the cell controller, the cell gateway and the link components.
#   4. retire:  the two approvers sign the retire set, and the script waits until each cell acknowledged it. The old key then signs
#               nothing that a cell accepts. Then the script publishes the signed sets again under the new key, for dev-cp and each cell
#               with a bundle role whose bundle state has source signed. For each of them it runs CELL=<cell> mise run cell:hydrate and
#               mise run bundle -- publish --target <cell> --wait. The commit leaves each done set with the attestation of the old key.
#               Only an open set holds an attestation of the new key. So bundle -- cosign and the signed-root check of
#               harness:status fail until the publish. The publish waits for celld, so it follows the acknowledgements. The script skips
#               a cluster with source bootstrap and a cluster with no state. It also skips a cluster whose state is healthy with the
#               current key. A rerun of --step retire is safe. A failed publish stops the run and names that rerun. The publish deploys the current
#               render of this checkout, and a cell set needs POC_APPROVER, which the script checks before the first step.
# With --emergency and a held set, mgmtd stages a new key and proposes the quorum set that holds it alone. The script checks that
# set, and three recovery signers (POC_RECOVERY_SIGNERS) sign exactly the payload that it checked, each in its own seed pipe. mgmtd
# switches the key when it adopts the set. The script waits for no acknowledgement, and a cell in an island applies the set before its
# first claim when it reconnects. The steps are emergency, quorum, publish, hostsvc-sync-new and the planes. An answer with no spec.pub
# is the pending set, not a failure. With a plane that signs nothing (reason signing_key_not_in_set) the script stops and names
# mise run mgmt:resume.
# --step stage|commit|planes|retire runs one step when a set is held, and --step cells is refused then. The step retire includes the
# signatures and then the publish of the signed sets. The step planes publishes nothing, because an emergency rotation also runs it, and that
# rotation leaves the publish to the owner.
# --emergency makes a new key at once and skips the stage and the first cell pass: rotate-key --emergency, the wait, the sync, the
# planes, the cell pass and the verify. A staged key moves aside, and the sync removes next.pub from the host service. A cell that refuses an operation meanwhile keeps it queued until the cell
# rolls.
# --step stage|cells|commit|planes runs one step. cells and planes run no verify, so a test can hold a cell down between them.
# stage and commit include their wait and their sync.
# The cell passes and the planes take the lock of their clusters, and an admit stage holds the lock of dev-cp. So the script refuses to
# start while hostsvc:serve -- stages shows a step that runs a stage, or when it cannot read the steps. --force skips that check and
# sets CLUSTER_LOCK_WAIT=900 for each cell command, so that it waits for the lock of the stage.
#
# The script prints one JSON line on standard output: the SHA-256 fingerprints of the old and the new key (of the public key, in
# hex), the new epoch and the run time in seconds. After --emergency it adds the field republish: one mise run bundle -- publish --target <cell> --wait
# for dev-cp and each live cell, because the removed key signed the roots of the cells. bundle -- verify refuses such a root until the owner reviews the cell
# and publishes. The script publishes nothing. A failure prints one JSON error line on standard output instead, with the failed
# step, rotated (true once the commit or the emergency rotation went through), the fingerprints and the commands that are left. The
# same commands go to standard error as text. Run them in order.
# MGMT_ROTATE_KEY_WAIT bounds each wait in seconds (default 180). Only public key material leaves mgmtd.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/recovery-seed.sh"
source "$ROOT/scripts/keysets-lib.sh"
source "$ROOT/scripts/rotation-lib.sh"

fail() { json_fail mgmt-rotate-key "$@"; }

wait_seconds="${MGMT_ROTATE_KEY_WAIT:-180}"
[[ "$wait_seconds" =~ ^[0-9]+$ ]] || die "MGMT_ROTATE_KEY_WAIT takes a number of seconds"

mode=default
one_step=""
force=0
yes=0
approvers_arg=""
rest=()
while (($#)); do
  case "$1" in
    --yes) yes=1; shift ;;
    --approvers) approvers_arg="${2:-}"; [[ -n "$approvers_arg" ]] || die "--approvers takes two approver IDs, as a comma list"; shift 2 ;;
    *) rest+=("$1"); shift ;;
  esac
done
set -- ${rest[@]+"${rest[@]}"}
args=("$@")
if ((${#args[@]} > 0)) && [[ "${args[${#args[@]}-1]}" == --force ]]; then
  force=1
  unset 'args[${#args[@]}-1]'
elif ((${#args[@]} > 0)) && [[ "${args[0]}" == --force ]]; then
  force=1
  args=("${args[@]:1}")
fi
set -- ${args[@]+"${args[@]}"}
case "${1:-}" in
  "") ;;
  --emergency)
    mode=emergency
    (($# == 1)) || die "--emergency takes no other argument"
    ;;
  --step)
    mode=step
    one_step="${2:-}"
    case "$one_step" in stage | cells | commit | planes | retire) ;; *) die "--step takes stage, cells, commit, planes or retire" ;; esac
    (($# == 2)) || die "--step takes one name"
    ;;
  *) die "usage: mgmt-rotate-key.sh [--emergency | --step stage|cells|commit|planes|retire] [--force] [--yes] [--approvers a,b]" ;;
esac
cd "$ROOT"
started=$SECONDS
if ((force)); then
  export CLUSTER_LOCK_WAIT="${CLUSTER_LOCK_WAIT:-900}"
else
  # hostsvc:serve -- stages prints one line "<id> <cell> <state>" for each step that runs a stage. The mise task header goes to
  # standard error, so only standard output counts.
  stages_err="$(mktemp)"
  if ! running="$(mise run hostsvc:serve -- stages 2>"$stages_err")"; then
    reason="$(tr '\n' ' ' <"$stages_err")"
    rm -f "$stages_err"
    json_fail mgmt-rotate-key "cannot tell whether a step runs a stage, because the read failed: ${reason:-no output}. Read it with: mise run hostsvc:serve -- steps. To go on anyway, add --force"
  fi
  rm -f "$stages_err"
  [[ -z "$running" ]] \
    || json_fail mgmt-rotate-key "a step runs a stage: ${running//$'\n'/; }. Wait until it ends, or cancel it with: mise run hostsvc:serve -- cancel --step <id>. To go on anyway, add --force"
fi

fingerprint() { printf '%s' "$1" | base64 -d | shasum -a 256 | cut -d' ' -f1; }

# A plane that holds a mgmt-keys set gives the key to the cells through the set, and the run has no cell pass.
set_mode=0
keysets_view || json_fail mgmt-rotate-key "mgmtd did not answer the read of its key sets, so the run cannot tell how the cells take the key. Run: mise run harness:status"
if [[ -n "$(printf '%s' "$VIEW" | jq -r '.classes["mgmt-keys"].envelope // empty | tostring')" ]]; then set_mode=1; fi
cells=() republish_clusters=()
if ((set_mode)); then
  [[ "$mode" != step || "$one_step" != cells ]] \
    || json_fail mgmt-rotate-key "mgmtd holds a mgmt-keys set, so the cells take the key through the set and no cell pass exists. Run: mise run mgmt -- rotate-signing-key"
else
  [[ "$mode" != step || "$one_step" != retire ]] \
    || json_fail mgmt-rotate-key "mgmtd holds no mgmt-keys set, so no retire step exists. Run: mise run mgmt -- rotate-signing-key"
  # The live cells run celld, so each needs both cell passes. A cell that does not exist gets no pass, and its next cell:up pins the live key.
  live="$(live_cells)" || json_fail mgmt-rotate-key "kind does not answer, so the live cells are unknown"
  while IFS= read -r c; do
    [[ -z "$c" ]] || cells+=("$c")
  done <<<"$live"
fi
approvers=()
need_approvers() {
  local list="${approvers_arg:-${POC_ROTATE_APPROVERS:-}}" id
  if [[ -z "$list" ]]; then
    load_local_settings POC_ROTATE_APPROVERS
    list="${POC_ROTATE_APPROVERS:-}"
  fi
  [[ -n "$list" ]] || fail "a planned rotation needs two platform approvers. Give --approvers <id>,<id>, or set POC_ROTATE_APPROVERS in .envrc.local"
  [[ "$list" =~ ^[^,]+,[^,]+$ ]] || fail "the approvers are exactly two IDs as a comma list"
  IFS=, read -ra approvers < <(printf '%s\n' "$list")
  [[ "${approvers[0]}" != "${approvers[1]}" ]] || fail "the two approvers must differ"
  for id in "${approvers[@]}"; do
    id_valid "$id" || fail "the approver '$id' is not a valid ID"
    grep -q "^APPROVER_$(printf '%s' "$id" | tr 'a-z-' 'A-Z_')_NAME=" "$BUILD_ROOT/approvers/keys.env" 2>/dev/null \
      || fail "build/approvers/keys.env holds no key of $id. Check it with: mise run approver:check-key"
  done
}
if ((set_mode)); then
  make_work
  if [[ "$mode" == default || ( "$mode" == step && ( "$one_step" == stage || "$one_step" == retire ) ) ]]; then need_approvers; fi
  if [[ "$mode" == emergency ]]; then
    need_settings POC_SECRET_READ_CMD
    pick_signers
  fi
fi

before="$(mise run mgmt -- pubkey)" || json_fail mgmt-rotate-key "could not read the current public key of mgmtd"
old_pub="$(jq -er '."spec.pub"' <<<"$before")" || json_fail mgmt-rotate-key "mgmtd ctl pubkey printed no spec.pub: $before"
old_fp="$(fingerprint "$old_pub")"
new_pub="" new_fp="" next_pub="" epoch=0 rotated_flag=false STEP_REASON="" PENDING_VERSION="" ADOPTED=0

# The steps of the run: a name, the command that a person runs by hand, and the function that runs it.
names=() cmds=() funcs=()
add() { names+=("$1"); cmds+=("$2"); funcs+=("$3"); }

cell_up() { CELL="$1" mise run cell:up >&2; }
cell_up_only() { CELL=dev-cp HARNESS_ONLY="$1" mise run cell:up >&2; }
hostsvc_sync() { mise run hostsvc:serve -- sync >&2; }
cell_link() { CELL=management LINK_ISLANDS_OK=1 mise run cell:link >&2; }
cell_verify() { CELL="$1" mise run cell:verify >&2; }
rollout() { kubectl --context "kind-$1" -n cell-identity-system rollout status deployment/celld --timeout=300s >&2; }

add_cells() {
  local c
  for c in "${cells[@]}"; do add "cell:up-$c" "CELL=$c mise run cell:up" "cell_up $c"; done
}
# add_staged_sync gives the staged key to the host service and the cell controller, so each trusts next.pub before the commit.
add_staged_sync() {
  add hostsvc-sync-staged "mise run hostsvc:serve -- sync" hostsvc_sync
  add cell-controller-next "CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up" "cell_up_only cell-controller"
}
# add_planes renders the new key into envd and the cell controller before the full render of dev-cp, because a step that mgmtd
# re-signed reaches the host service only after envd and the cell controller hold the new key, and the host service holds a re-signed
# step at a stage boundary for 10 minutes at most.
add_planes() {
  add envd-render "CELL=dev-cp HARNESS_ONLY=envd mise run cell:up" "cell_up_only envd"
  add cell-controller-render "CELL=dev-cp HARNESS_ONLY=cell-controller mise run cell:up" "cell_up_only cell-controller"
  add cell:up-dev-cp "CELL=dev-cp mise run cell:up" "cell_up dev-cp"
  add cell:link-management "CELL=management mise run cell:link" cell_link
}
# add_rollout waits until celld of each cluster has finished its rollout, so that cell:verify does not race the new pods.
add_rollout() {
  local c
  for c in "${cells[@]}"; do
    add "rollout-$c" "mise x -- kubectl --context kind-$c -n cell-identity-system rollout status deployment/celld --timeout=300s" "rollout $c"
  done
}
add_verify() {
  add cell:verify-management "CELL=management mise run cell:verify" "cell_verify management"
  add cell:verify-dev-cp "CELL=dev-cp mise run cell:verify" "cell_verify dev-cp"
}
# add_republish adds one step for each existing cluster with a bundle role. A cluster with no role gets none.
add_republish() {
  local c role clusters rerun="mise run mgmt -- rotate-signing-key --yes --step retire"
  clusters="$(existing_clusters)" || json_fail mgmt-rotate-key "kind does not answer, so the clusters that hold a signed set are unknown"
  [[ -z "$approvers_arg" ]] || rerun+=" --approvers $approvers_arg"
  for c in $clusters; do
    role="$(bundle_role_of "$c" 2>&1)" || {
      [[ "$role" == *"no cluster $c with components"* ]] && continue
      json_fail mgmt-rotate-key "could not read the bundle role of $c: $role"
    }
    [[ "$role" != open ]] || continue
    add "republish-$c" "$rerun" "republish_signed $c"
    republish_clusters+=("$c")
  done
}
wait_cmd() {
  printf 'mise x -- kubectl --context kind-management -n mgmt-system get configmap mgmt-signing-pub -o jsonpath={.data.%s}' "$1"
}

# add_approvals <staged|retire> adds the two approver signatures of the pending set and the wait for the acknowledgements.
add_approvals() {
  local id
  for id in "${approvers[@]}"; do add "approve-$1-$id" "mise run keysets -- approve --as $id" "do_approve $id $1"; done
  add "acks-$1" "mise run keysets -- show" "wait_set_acks $1"
}

if ((set_mode)); then
  case "$mode" in
    default)
      add stage "mise run mgmt -- rotate-key --stage" do_stage
      add next-published "$(wait_cmd 'next\.pub')" wait_next
      add_staged_sync
      add_approvals staged
      add commit "mise run mgmt -- rotate-key --commit" "do_rotate --commit"
      add publish "$(wait_cmd 'spec\.pub')" wait_new
      add hostsvc-sync-new "mise run hostsvc:serve -- sync" hostsvc_sync
      add_planes
      add_approvals retire
      add_republish
      ;;
    emergency)
      add emergency "mise run mgmt -- rotate-signing-key --emergency" do_emergency_set
      add quorum "mise run keysets -- show" do_quorum
      add publish "$(wait_cmd 'spec\.pub')" wait_new
      add hostsvc-sync-new "mise run hostsvc:serve -- sync" hostsvc_sync
      add_planes
      ;;
    step)
      case "$one_step" in
        stage)
          add stage "mise run mgmt -- rotate-key --stage" do_stage
          add next-published "$(wait_cmd 'next\.pub')" wait_next
          add_staged_sync
          add_approvals staged
          ;;
        commit)
          add commit "mise run mgmt -- rotate-key --commit" "do_rotate --commit"
          add publish "$(wait_cmd 'spec\.pub')" wait_new
          add hostsvc-sync-new "mise run hostsvc:serve -- sync" hostsvc_sync
          ;;
        planes) add_planes ;;
        retire) add_approvals retire; add_republish ;;
      esac
      ;;
  esac
else
case "$mode" in
  default)
    add stage "mise run mgmt -- rotate-key --stage" do_stage
    add next-published "$(wait_cmd 'next\.pub')" wait_next
    add_staged_sync
    add_cells
    add commit "mise run mgmt -- rotate-key --commit" "do_rotate --commit"
    add publish "$(wait_cmd 'spec\.pub')" wait_new
    add hostsvc-sync-new "mise run hostsvc:serve -- sync" hostsvc_sync
    add_planes
    add_cells
    add_rollout
    add_verify
    ;;
  emergency)
    add emergency "mise run mgmt -- rotate-key --emergency" "do_rotate --emergency"
    add publish "$(wait_cmd 'spec\.pub')" wait_new
    add hostsvc-sync-new "mise run hostsvc:serve -- sync" hostsvc_sync
    add_planes
    add_cells
    add_rollout
    add_verify
    ;;
  step)
    case "$one_step" in
      stage)
        add stage "mise run mgmt -- rotate-key --stage" do_stage
        add next-published "$(wait_cmd 'next\.pub')" wait_next
        add_staged_sync
        ;;
      cells) add_cells ;;
      commit)
        add commit "mise run mgmt -- rotate-key --commit" "do_rotate --commit"
        add publish "$(wait_cmd 'spec\.pub')" wait_new
        add hostsvc-sync-new "mise run hostsvc:serve -- sync" hostsvc_sync
        ;;
      planes) add_planes ;;
    esac
    ;;
esac
fi

# stop <index> <reason> reports a failure: the commands that are left as text on standard error, and one JSON error line on standard
# output with the failed step and the fingerprints. It exits with status 1.
stop() {
  local i="$1" reason="$2" lead left=() j prev=""
  for ((j = i; j < ${#cmds[@]}; j++)); do
    [[ "${cmds[j]}" != "$prev" ]] || continue
    left+=("${cmds[j]}")
    prev="${cmds[j]}"
  done
  if [[ "$rotated_flag" == true ]]; then lead="the signing key rotated, but $reason"; else lead="the signing key did not rotate, because $reason"; fi
  printf 'error: %s. Run these commands in order:\n' "$lead" >&2
  printf '  %s\n' "${left[@]}" >&2
  jq -nc --arg time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg error "$lead" --arg step "${names[i]}" \
    --arg old "$old_fp" --arg new "$new_fp" --argjson rotated "$rotated_flag" --arg cmds "$(printf '%s\n' "${left[@]}")" \
    '{time: $time, level: "ERROR", msg: "mgmt-rotate-key failed", error: $error, rotated: $rotated, step: $step, old_key_sha256: $old, new_key_sha256: $new,
      remaining: ($cmds | split("\n") | map(select(length > 0)))}'
  exit 1
}

# do_stage makes the next key. It sets next_pub, and fails the step when mgmtd prints no next.pub.
do_stage() {
  local out
  out="$(mise run mgmt -- rotate-key --stage)" || { STEP_REASON="mgmtd ctl rotate-key --stage failed: ${out:-no output}"; return 1; }
  next_pub="$(jq -er '."next.pub"' <<<"$out")" || { STEP_REASON="mgmtd ctl rotate-key --stage printed no next.pub: $out"; return 1; }
  new_fp="$(fingerprint "$next_pub")"
  log "mgmtd staged a key with the SHA-256 $new_fp"
}

# poll_pub <jsonpath key> <value> waits until a key of ConfigMap mgmt-signing-pub equals the value, within wait_seconds.
poll_pub() {
  local key="$1" want="$2" end=$((SECONDS + wait_seconds)) got
  until got="$(kubectl --context kind-management -n mgmt-system get configmap mgmt-signing-pub -o "jsonpath={.data.$key}" 2>/dev/null)" && [[ "$got" == "$want" ]]; do
    ((SECONDS < end)) || { STEP_REASON="ConfigMap mgmt-signing-pub does not hold the expected key after ${wait_seconds}s"; return 1; }
    sleep 2
  done
}

wait_next() {
  [[ -n "$next_pub" ]] || { STEP_REASON="mgmtd staged no key"; return 1; }
  poll_pub 'next\.pub' "$next_pub" || return 1
  log "mgmt-signing-pub holds the staged key"
}

wait_new() {
  poll_pub 'spec\.pub' "$new_pub" || return 1
  log "mgmt-signing-pub holds the new key"
}

# do_rotate <--commit|--emergency> runs mgmtd ctl rotate-key. The call can fail with nothing changed, or after the key rotated: the ctl
# error line then says rotated:true, or the answer of the exec was lost. So after any failure the script reads the public key again. A
# key that differs from the old one means the key rotated. Its public half may not have published, and mgmtd retries the publish, so
# the script goes on with the wait.
do_rotate() {
  local flag="$1" out after said_rotated=0
  if out="$(mise run mgmt -- rotate-key "$flag")"; then
    new_pub="$(jq -er '."spec.pub"' <<<"$out")" || { STEP_REASON="mgmtd ctl rotate-key printed no spec.pub: $out"; return 1; }
    epoch="$(jq -er '.signed.epoch' <<<"$out")" || { STEP_REASON="mgmtd ctl rotate-key printed no signed epoch: $out"; return 1; }
  else
    after="$(mise run mgmt -- pubkey)" && new_pub="$(jq -er '."spec.pub"' <<<"$after")" || new_pub=""
    jq -e '.rotated == true' <<<"$out" >/dev/null 2>&1 && said_rotated=1
    if ((said_rotated)) || { [[ -n "$new_pub" ]] && [[ "$new_pub" != "$old_pub" ]]; }; then
      rotated_flag=true
      if [[ -z "$new_pub" ]]; then
        jq -nc --arg time "$(date -u +%Y-%m-%dT%H:%M:%SZ)" --arg error "mgmtd ctl rotate-key rotated the key, and the new public key could not be read. Run: mise run mgmt -- pubkey" \
          '{time: $time, level: "ERROR", msg: "mgmt-rotate-key failed", error: $error, rotated: true}'
        exit 1
      fi
      epoch="$(mise run mgmt -- status | jq -er '.signed.epoch')" || epoch=0
      log "mgmtd rotated the key, but the answer or the publish of its public half did not arrive: $(jq -r '.error // ""' <<<"$out" 2>/dev/null || true)"
    else
      STEP_REASON="mgmtd ctl rotate-key $flag failed: ${out:-no output}"
      return 1
    fi
  fi
  if [[ "$new_pub" == "$old_pub" ]]; then
    rotated_flag=false
    STEP_REASON="the key did not change"
    return 1
  fi
  rotated_flag=true
  new_fp="$(fingerprint "$new_pub")"
  if [[ "$flag" == --commit && -n "$next_pub" && "$new_pub" != "$next_pub" ]]; then
    STEP_REASON="the key that mgmtd committed is not the key that this run staged"
    return 1
  fi
  log "mgmtd signs with a new key at epoch $epoch"
}

# held_keys_equal <staged|retire> succeeds when the held mgmt-keys set already holds the keys of the step, which means that the
# approvers signed it earlier. It then sets ADOPTED=1 and PENDING_VERSION to the held version, so the run goes on to the wait.
held_keys_equal() {
  local want got
  if [[ "$1" == staged ]]; then
    [[ -n "$next_pub" ]] || return 1
    want="$(printf '%s\n%s\n' "$old_pub" "$next_pub" | sort)"
  else
    want="$(mise run mgmt -- pubkey | jq -er '."spec.pub"')" || return 1
  fi
  got="$(printf '%s' "$VIEW" | jq -r '.classes["mgmt-keys"].envelope.payload | @base64d | fromjson | .keys[].data' | sort)"
  [[ "$got" == "$(printf '%s\n' "$want" | sort)" ]] || return 1
  PENDING_VERSION="$(printf '%s' "$VIEW" | jq -r '.classes["mgmt-keys"].version | "\(.epoch).\(.counter)"')"
  ADOPTED=1
}

# check_pending <staged|retire> checks the pending mgmt-keys set before a person signs it, and sets PENDING_VERSION. A staged set holds
# exactly the old and the staged key. A retire set holds exactly the key that signs now. Each links to the held set. The checks stop a
# set that mgmtd did not propose in this run from getting a signature.
check_pending() {
  local pend want got held_sha prev
  keysets_view || { STEP_REASON="mgmtd did not answer the read of its key sets. Run: mise run harness:status"; return 1; }
  pend="$(printf '%s' "$VIEW" | jq -c '.pending["mgmt-keys"] // empty')"
  if [[ -z "$pend" ]]; then
    ADOPTED=0
    held_keys_equal "$1" && return 0
    STEP_REASON="mgmtd holds no pending mgmt-keys set"
    return 1
  fi
  ADOPTED=0
  if [[ "$1" == staged ]]; then
    [[ -n "$next_pub" ]] || { STEP_REASON="no staged key is known, so the pending set cannot be checked"; return 1; }
    want="$(printf '%s\n%s\n' "$old_pub" "$next_pub" | sort)"
  else
    want="$(mise run mgmt -- pubkey | jq -er '."spec.pub"')" || { STEP_REASON="could not read the current public key of mgmtd"; return 1; }
  fi
  got="$(printf '%s' "$pend" | jq -r '.payload | @base64d | fromjson | .keys[].data' | sort)"
  [[ "$got" == "$(printf '%s\n' "$want" | sort)" ]] \
    || { STEP_REASON="the pending mgmt-keys set does not hold the keys of this step, so nothing was signed. Look at: mise run keysets -- show"; return 1; }
  held_sha="$(printf '%s' "$VIEW" | jq -j '.classes["mgmt-keys"].envelope.payload | @base64d' | shasum -a 256 | cut -d' ' -f1)"
  prev="$(printf '%s' "$pend" | jq -r '.payload | @base64d | fromjson | .previousSHA256')"
  [[ "$prev" == "$held_sha" ]] || { STEP_REASON="the pending mgmt-keys set does not link to the held set, so nothing was signed"; return 1; }
  [[ "$(printf '%s' "$VIEW" | jq -r '.quorumOnly["mgmt-keys"] // false')" != true ]] \
    || { STEP_REASON="the pending mgmt-keys set needs the recovery quorum, and an approver signature counts for nothing"; return 1; }
  PENDING_VERSION="$(printf '%s' "$pend" | jq -r '.payload | @base64d | fromjson | .version | "\(.epoch).\(.counter)"')"
  printf '%s' "$pend" | jq -j '.payload | @base64d' >"$WORK/expect-approve.json"
}

# bundle_state_of <cluster> prints state.json of ConfigMap bundle-state, and nothing when the cluster has none.
bundle_state_of() {
  local role ns
  role="$(bundle_role_of "$1" 2>/dev/null)" || return 0
  ns="$(bundle_state_ns "$role")" || return 1
  [[ -n "$ns" ]] || return 0
  kubectl --context "kind-$1" -n "$ns" get configmap bundle-state --ignore-not-found -o 'jsonpath={.data.state\.json}'
}

# republish_signed <cluster> hydrates the cluster and publishes its signed set again under the key that mgmtd signs with now. It skips a
# cluster with source bootstrap or no state, and one whose state is healthy with the current key.
republish_signed() {
  local c="$1" raw now
  raw="$(bundle_state_of "$c")" || { STEP_REASON="could not read the bundle state of $c"; return 1; }
  [[ -n "$raw" ]] || { log "$c has no bundle state, so its set stays"; return 0; }
  jq -e '.source == "signed"' <<<"$raw" >/dev/null 2>&1 || { log "the bundle state of $c has no source signed, so its set stays"; return 0; }
  now="$(mise run mgmt -- pubkey | jq -er '."spec.pub"')" || { STEP_REASON="could not read the current public key of mgmtd"; return 1; }
  if jq -e --arg key "$(fingerprint "$now")" '.keySHA256 == $key and .state == "healthy"' <<<"$raw" >/dev/null 2>&1; then
    log "the state of $c is healthy with the current key already"
    return 0
  fi
  log "publishing the signed set of $c again under the new key"
  CELL="$c" mise run cell:hydrate >&2 || { STEP_REASON="cell:hydrate of $c failed. By hand: CELL=$c mise run cell:hydrate, then mise run bundle -- publish --target $c --wait"; return 1; }
  mise run bundle -- publish --target "$c" --wait >&2 \
    || { STEP_REASON="the publish of the signed set of $c failed. By hand: CELL=$c mise run cell:hydrate, then mise run bundle -- publish --target $c --wait"; return 1; }
}

# preflight_republish makes sure that POC_APPROVER is set when a cell needs a signed publish, before the first step runs.
preflight_republish() {
  local c raw
  for c in "${republish_clusters[@]}"; do
    raw="$(bundle_state_of "$c")" || json_fail mgmt-rotate-key "could not read the bundle state of $c"
    jq -e '.source == "signed"' <<<"$raw" >/dev/null 2>&1 || continue
    [[ "$(bundle_role_of "$c")" == cell ]] || continue
    load_local_settings POC_APPROVER
    [[ -n "${POC_APPROVER:-}" ]] || json_fail mgmt-rotate-key "the signed set of $c needs an approver for its publish. Set POC_APPROVER in .envrc.local"
    return 0
  done
}

# do_approve <approver> <staged|retire> signs the pending set as one approver, through keys of the approver only.
do_approve() {
  local flags=()
  check_pending "$2" || return 1
  if ((ADOPTED)); then log "the held mgmt-keys set holds the keys of this step already, so $1 signs nothing"; return 0; fi
  if ((yes)); then flags+=(--yes); fi
  mise run keysets -- approve --as "$1" --expect "$WORK/expect-approve.json" ${flags[@]+"${flags[@]}"} >&2 || { STEP_REASON="the approval of $1 failed. Look at: mise run keysets -- show"; return 1; }
}

# wait_set_acks <staged|retire> waits until mgmtd adopted the set that the approvers signed, and each cell acknowledged it.
wait_set_acks() {
  [[ -n "$PENDING_VERSION" ]] || { STEP_REASON="no set version is known, so the wait has nothing to wait for"; return 1; }
  WAIT_REASON=""
  wait_acks mgmt-keys "$PENDING_VERSION" "$wait_seconds" || { STEP_REASON="the cells did not acknowledge the $1 mgmt-keys set $PENDING_VERSION: $WAIT_REASON"; return 1; }
  log "each cell acknowledged the $1 mgmt-keys set $PENDING_VERSION"
}

# do_emergency_set stages a new key and has mgmtd propose the quorum set that holds it alone. The answer has next.pub and no spec.pub,
# because the key switches when mgmtd adopts the set.
do_emergency_set() {
  local out
  if ! out="$(mise run mgmt -- rotate-key --emergency)"; then
    case "$(error_of "$out")" in
      *signing_key_not_in_set*) STEP_REASON="the held mgmt-keys set does not hold the signing key of mgmtd, so mgmtd signs nothing. Run: mise run mgmt:resume" ;;
      *) STEP_REASON="mgmtd ctl rotate-key --emergency failed: ${out:-no output}" ;;
    esac
    return 1
  fi
  next_pub="$(jq -er '."next.pub"' <<<"$out")" || { STEP_REASON="mgmtd ctl rotate-key --emergency printed no next.pub: $out"; return 1; }
  new_pub="$next_pub"
  new_fp="$(fingerprint "$new_pub")"
  log "mgmtd proposed the quorum set that holds the new key with the SHA-256 $new_fp"
}

# do_quorum checks the pending quorum set, then has three recovery signers sign exactly the payload that it checked. mgmtd switches the
# key when it adopts the set.
do_quorum() {
  local pend got held_sha prev now
  keysets_view || { STEP_REASON="mgmtd did not answer the read of its key sets. Run: mise run harness:status"; return 1; }
  pend="$(printf '%s' "$VIEW" | jq -c '.pending["mgmt-keys"] // empty')"
  [[ -n "$pend" ]] || { STEP_REASON="mgmtd holds no pending mgmt-keys set"; return 1; }
  got="$(printf '%s' "$pend" | jq -r '.payload | @base64d | fromjson | .keys[].data')"
  [[ "$got" == "$new_pub" ]] || { STEP_REASON="the pending mgmt-keys set does not hold the new key alone, so nothing was signed. Look at: mise run keysets -- show"; return 1; }
  held_sha="$(printf '%s' "$VIEW" | jq -j '.classes["mgmt-keys"].envelope.payload | @base64d' | shasum -a 256 | cut -d' ' -f1)"
  prev="$(printf '%s' "$pend" | jq -r '.payload | @base64d | fromjson | .previousSHA256')"
  [[ "$prev" == "$held_sha" ]] || { STEP_REASON="the pending mgmt-keys set does not link to the held set, so nothing was signed"; return 1; }
  [[ "$(printf '%s' "$VIEW" | jq -r '.quorumOnly["mgmt-keys"] // false')" == true ]] \
    || { STEP_REASON="the pending mgmt-keys set is not a quorum set, so nothing was signed"; return 1; }
  printf '%s' "$pend" | jq -j '.payload | @base64d' >"$WORK/expect-mgmt.json"
  quorum_sign mgmt-keys "$WORK/expect-mgmt.json"
  now="$(mise run mgmt -- pubkey | jq -er '."spec.pub"')" || { STEP_REASON="could not read the public key of mgmtd after the signatures"; return 1; }
  [[ "$now" == "$new_pub" ]] || { STEP_REASON="mgmtd does not sign with the new key after three signatures. Look at: mise run keysets -- show"; return 1; }
  epoch="$(mise run mgmt -- status | jq -er '.signed.epoch')" || epoch=0
  rotated_flag=true
  log "the quorum adopted the new key at epoch $epoch"
}

# A run of the commit step alone has no stage step before it: read the staged key, so that the commit can check it. The key must hash
# to stagedKey of mgmtd, as the cell render requires, or the commit stops before it changes anything.
if [[ "$mode" == step && "$one_step" == commit ]]; then
  next_pub="$(kubectl --context kind-management -n mgmt-system get configmap mgmt-signing-pub -o 'jsonpath={.data.next\.pub}' 2>/dev/null)" || next_pub=""
  [[ -n "$next_pub" ]] || json_fail mgmt-rotate-key "ConfigMap mgmt-signing-pub holds no next.pub, so no key is staged. Run: mise run mgmt -- rotate-signing-key --step stage"
  staged_hash="$(mise run mgmt -- status | jq -er '.stagedKey // ""')" || json_fail mgmt-rotate-key "could not read stagedKey from mise run mgmt -- status"
  [[ "$(fingerprint "$next_pub")" == "$staged_hash" ]] \
    || json_fail mgmt-rotate-key "next.pub of mgmt-signing-pub has the SHA-256 $(fingerprint "$next_pub"), and mgmtd shows the staged key '${staged_hash:-none}'. Run: mise run mgmt -- status"
  new_fp="$(fingerprint "$next_pub")"
fi
# A run of the cells or the planes step alone changes no key.
if [[ "$mode" == step && ( "$one_step" == cells || "$one_step" == planes || "$one_step" == retire ) ]]; then
  new_fp="$old_fp"
fi
if ((set_mode)) && [[ "$mode" == step && "$one_step" == retire ]]; then
  staged_now="$(mise run mgmt -- status 2>/dev/null | jq -r '.stagedKey // ""')" || staged_now="unknown"
  [[ -n "$staged_now" ]] || rotated_flag=true
fi
if ((${#republish_clusters[@]} > 0)); then preflight_republish; fi

for i in "${!funcs[@]}"; do
  STEP_REASON=""
  # shellcheck disable=SC2086
  if ! ${funcs[i]}; then
    stop "$i" "${STEP_REASON:-${names[i]} failed}"
  fi
done

secs=$((SECONDS - started))
if [[ "$mode" == step && "$one_step" == stage ]]; then
  stage_epoch="$(mise run mgmt -- status | jq -er '.signed.epoch')" || json_fail mgmt-rotate-key "the key is staged, but the epoch could not be read from mise run mgmt -- status" staged:=true
  jq -nc --arg old "$old_fp" --arg new "$new_fp" --argjson epoch "$stage_epoch" --argjson seconds "$secs" \
    '{rotated: false, staged: true, old_key_sha256: $old, new_key_sha256: $new, epoch: $epoch, seconds: $seconds}'
elif [[ "$mode" == step && ( "$one_step" == cells || "$one_step" == planes || "$one_step" == retire ) ]]; then
  jq -nc --arg key "$old_fp" --arg step "$one_step" --argjson seconds "$secs" --argjson rotated "$rotated_flag" '{rotated: $rotated, step: $step, key_sha256: $key, seconds: $seconds}'
else
  republish="[]"
  if [[ "$mode" == emergency ]]; then
    if ! live="$(live_cells 2>/dev/null)"; then live="$(catalog_cells)" || live=""; fi
    existing="$(existing_clusters 2>/dev/null)" || existing=""
    if grep -qx dev-cp <<<"$existing"; then live="dev-cp"$'\n'"$live"; fi
    republish="$(while IFS= read -r c; do
      [[ -z "$c" ]] || printf 'mise run bundle -- publish --target %s --wait\n' "$c"
    done <<<"$live" | jq -Rsc 'split("\n") | map(select(length > 0))')"
    if [[ "$republish" != "[]" ]]; then
      log "the removed key signed the roots of the cells. After a review of what each cell runs, republish:"
      jq -r '.[]' <<<"$republish" | sed 's/^/  /' >&2
    fi
  fi
  jq -nc --arg old "$old_fp" --arg new "$new_fp" --argjson epoch "$epoch" --argjson seconds "$secs" --argjson republish "$republish" \
    '{rotated: true, old_key_sha256: $old, new_key_sha256: $new, epoch: $epoch, seconds: $seconds} + (if $republish == [] then {} else {republish: $republish} end)'
fi
