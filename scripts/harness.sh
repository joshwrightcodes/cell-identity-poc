#!/usr/bin/env bash
# Create or delete all five clusters. The up command first needs kmsd with a KEK for each cluster with admission. It starts the registry
# alone, builds the images, creates management, dev-cp and rogue through the host service and sets up the base cell on every other cluster that has components in harness/topology.yaml, in topology order. A
# cluster with the cell-identity set (a cell) gets no cell:up: the host service creates a cell only for a signed step, so
# the portal request asks for every cell and the portal wait polls until each one is valid. A request for a cell that is already
# requested counts as a success, so the two commands are safe to run again. cell:up of dev-cp also connects its secret store, as
# scripts/up.sh says.
# A cluster with link components (management) comes first with the link phase skipped, because its links need the other clusters.
# Its first link step runs only mgmt-api, right after its cell:up and before dev-cp. The same step runs again right after the
# cell:up of dev-cp, which adds the dev-cp root that mgmtd needs to accept envd. The full link phase runs last, with cell:link,
# after the cells are valid. The last step publishes a signed bundle set to dev-cp and to each cell (bundle -- publish --wait). When a step
# fails, the script prints that step and every later one. harness:down stops the host service first.
# A new mgmtd holds no approver directory, and a cell that the portal creates pins the directory of mgmtd. So the step before the portal request
# reads the directory of mgmtd. While it holds none, the step runs approvers -- restore, which reads build/approvers/directory.json (public data).
# With no cache, the script stops before the portal step and names the owner action. It never takes a directory from a cell on its own, because a
# writer of the approval state of a cell could plant one. A person can choose that source with: mise run approvers -- restore.
source "$(dirname "$0")/lib.sh"

cd "$ROOT"
topology="$ROOT/harness/topology.yaml"

case "${1:-}" in
  up)
    msg="$(kmsd_check --keys)" || die "$msg"
    # A cluster with admission runs encryption init at create, and the init pulls the kms-plugin image. So the registry starts first, then the
    # images, and only then the host service creates the clusters. The dev-cp render also reads the plugin images from the local registry.
    mise run hostsvc -- registry
    mise run images
    mise run hostsvc -- up
    if [[ -z "${OTEL_EXPORTER_OTLP_ENDPOINT:-}" && "$(${KMS_SERVE:-$ROOT/scripts/kms.sh} serve status 2>/dev/null | jq -r '.forward.running // false' 2>/dev/null)" != true ]]; then
      log "kmsd runs without its telemetry forward to management. Now that management exists, run: mise run kms:serve -- restart"
    fi
    names="$(yq -r '.clusters[] | select(.components | length > 0) | .name' "$topology")"
    [[ -n "$names" ]] || die "no cluster in $topology has components"
    read -r -a order <<<"$(echo $names)"
    cells="$(catalog_cells)" || die "could not read the cells of $topology"
    linked=() early=() again=() cellargs=() targetargs=()
    for name in "${order[@]}"; do
      comps="$(CELL="$name" bash -c 'source "$1/scripts/lib.sh"; printf "%s\n" ${LINK_COMPONENTS[@]+"${LINK_COMPONENTS[@]%%:*}"}' _ "$ROOT")" \
        || die "could not read the component sets of $name"
      [[ -z "$comps" ]] || linked+=("$name")
      # mgmt-api runs right after the cluster is up, before dev-cp exists, because dev-cp reads its key.
      if grep -qx mgmt-api <<<"$comps"; then
        early+=("$name")
        # The cluster that holds the SPIRE server whose root mgmt-api needs, as <cluster>:<link cluster>.
        vcp="$(CELL="$name" bash -c 'source "$1/scripts/lib.sh"; printf "%s" "${VIEW_CONTROL_PLANE:-}"' _ "$ROOT")" \
          || die "could not read VIEW_CONTROL_PLANE of $name"
        [[ -z "$vcp" ]] || again+=("$vcp:$name")
      fi
    done
    # steps holds the commands of the order, as <environment>|<arguments of mise run>.
    steps=()
    for name in "${order[@]}"; do
      # A cell exists only through its signed step, so cell:up of a cell would refuse. The portal steps follow the loop.
      if grep -qx -- "$name" <<<"$cells"; then
        cellargs+=(--cell "$name")
        targetargs+=(--target "$name")
        continue
      fi
      if [[ " ${linked[*]-} " == *" $name "* ]]; then
        steps+=("CELL_UP_SKIP_LINK=1 CELL=$name|cell:up")
      else
        steps+=("CELL=$name|cell:up")
      fi
      [[ " ${early[*]-} " != *" $name "* ]] || steps+=("CELL=$name LINK_ONLY=mgmt-api|cell:link")
      for pair in ${again[@]+"${again[@]}"}; do
        [[ "${pair%%:*}" != "$name" ]] || steps+=("CELL=${pair#*:} LINK_ONLY=mgmt-api|cell:link")
      done
    done
    # The request skips a cell that mgmtd holds already, and the wait ends when each cell is valid, so a second run
    # of harness:up, or a rerun after a failed step, reaches the same end.
    if ((${#cellargs[@]} > 0)); then
      steps+=("@directory" "|portal -- request ${cellargs[*]}" "|portal -- wait ${cellargs[*]}")
    fi
    for name in ${linked[@]+"${linked[@]}"}; do steps+=("CELL=$name|cell:link"); done
    # Every cluster with a bundle role applies its own signed set. The last step signs one set for each of them and waits until each is healthy.
    # dev-cp comes first, because the cells attest through the plane policies that envd holds there.
    cps="$(yq -r '.clusters[] | select(.components | contains(["envd"])) | .name' "$topology")" || die "could not read the clusters with envd in $topology"
    publish_targets=()
    for name in $cps; do publish_targets+=(--target "$name"); done
    publish_targets+=(${targetargs[@]+"${targetargs[@]}"})
    if ((${#publish_targets[@]} > 0)); then
      steps+=("|bundle -- publish ${publish_targets[*]} --wait")
    fi
    # show_step <entry> prints the command of a step as a person types it.
    show_step() {
      if [[ "$1" == @directory ]]; then printf 'mise run approvers -- restore'; return; fi
      local env="${1%%|*}"; printf '%smise run %s' "${env:+$env }" "${1#*|}"
    }
    # ensure_directory succeeds when mgmtd holds an approver directory. With none, it restores one from the cache or from a live cell.
    ensure_directory() {
      local out
      if out="$(CELL=management mise run mgmt -- approvers get 2>&1)"; then return 0; fi
      if [[ "$out" != *no_directory* ]]; then
        printf '%s\n' "$out" >&2
        log "mgmtd did not answer the read of its approver directory. Run: mise run harness:status"
        return 1
      fi
      if [[ -s "$BUILD_ROOT/approvers/directory.json" ]]; then
        log "mgmtd holds no approver directory, so approvers -- restore restores it from build/approvers/directory.json"
        CELL=management mise run approvers -- restore >&2 && return 0
        printf 'error: mgmtd refused the directory of build/approvers/directory.json. Read the error above, then run the commands below\n' >&2
        return 1
      fi
      printf 'error: mgmtd holds no approver directory, and build/approvers/directory.json does not exist. The owner makes the directory once: mise run approver:create-key -- --id <id> --role <role> for each approver, then mise run approvers -- init. To take the directory from the approval state of a live cell instead, a person runs: mise run approvers -- restore. Then run the commands below\n' >&2
      return 1
    }
    for i in "${!steps[@]}"; do
      log "step $((i + 1)) of ${#steps[@]}: $(show_step "${steps[$i]}")"
      run_ok=0
      if [[ "${steps[$i]}" == @directory ]]; then
        ensure_directory || run_ok=1
      else
        # The arguments of mise run are words, so they split here on purpose.
        # shellcheck disable=SC2086
        env ${steps[$i]%%|*} mise run ${steps[$i]#*|} || run_ok=1
      fi
      if ((run_ok != 0)); then
        log "$(show_step "${steps[$i]}") failed. Fix the cause, then run these commands in this order:"
        for ((j = i; j < ${#steps[@]}; j++)); do
          printf '  %s\n' "$(show_step "${steps[$j]}")" >&2
        done
        exit 1
      fi
    done
    ;;
  down)
    # The host service runs the steps that create and admit cells. Stop it first, so that no stage runs while the
    # clusters go, and no step re-creates a cell that this command deletes.
    "${HOSTSVC_SERVE:-$ROOT/scripts/hostsvc-serve.sh}" stop
    mise run hostsvc -- down
    # The journal, the step logs and the stored spec name clusters that go now. The log of the service and its key files stay.
    rm -rf "${BUILD_ROOT:?}/hostsvc/steps"
    # The marker of gate:m6:provision names cells that go now, and gate:m6:repair would take a healthy new harness for an interrupted run.
    rm -f "${BUILD_ROOT:?}/gate/m6-provision"
    names="$(yq -r '.clusters[].name' "$topology")"
    [[ -n "$names" ]] || die "no cluster in $topology"
    for name in $names; do
      rm -rf "${BUILD_ROOT:?}/${name:?}"
    done
    ;;
  *) die "usage: harness.sh up|down" ;;
esac
