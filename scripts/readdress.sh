#!/usr/bin/env bash
# Repair the harness after the kind node containers get new addresses on the Docker network, for example after a restart of the VM.
# NetworkPolicies hold node addresses as ipBlock /32 rules, so a move leaves rules that name the old addresses.
#
# Usage: readdress.sh [--check [--advise]]
#   --check    reads the node address of each cluster (docker inspect of <cluster>-control-plane), compares it with build/<cluster>/facts.env, and lists
#              every live NetworkPolicy ipBlock /32 that names an address that is not a current node address (scripts/readdress-lib.sh). It prints one
#              JSON line {moved, stale, foreign}, exits 1 when a cluster moved or a policy is stale, and changes nothing.
#              With --advise it also prints the repair command on standard error, and always exits 0.
#   (no flag)  repairs, in this order. Each step is safe to run again.
#     1. mise run images, when the image stamp is older than the code (ko_image of scripts/ko-image.sh).
#     2. management: facts and a full render, kubectl apply of the NetworkPolicy objects of the render only, then cell:up and cell:link.
#     3. dev-cp: facts, the render of the late harness components, harness_apply of each, then cell:up.
#     4. each live cell: facts, then render and harness_apply of each harness component. Their renders read the node address of
#        SPIRE_SERVER_CLUSTER (dev-cp) from the host service, as components/cell-identity, argocd-agent, mesh-view and otel-uplink do.
#     5. mise run harness:status.
# The script reads no secret, approves nothing and changes no key set. The NetworkPolicies that a cell receives in its signed set change only with
# a publish: bundle -- publish --target <cell>.
export CELL=management
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/ko-image.sh"
source "$ROOT/scripts/readdress-lib.sh"

check=0 advise=0
for arg in "$@"; do
  case "$arg" in
    --check) check=1 ;;
    --advise) advise=1 ;;
    *) die "usage: readdress.sh [--check [--advise]]" ;;
  esac
done
((!advise || check)) || die "--advise goes with --check"
repair="mise run harness:readdress"

if ((check)); then
  if ! scan="$(readdress_scan)"; then
    ((advise)) && exit 0
    json_fail harness:readdress "could not read the node addresses or the NetworkPolicies. Run: mise run harness:status"
  fi
  printf '%s\n' "$scan"
  if jq -e '(.moved | length) > 0 or (.stale | length) > 0' >/dev/null <<<"$scan"; then
    if ((advise)); then
      log "the node addresses moved, and the NetworkPolicies name old ones. Run: $repair"
      exit 0
    fi
    exit 1
  fi
  exit 0
fi

# images_stale succeeds when an image in build/images.env fails the check of ko_image.
images_stale() {
  local file="$BUILD_ROOT/images.env" var name
  [[ -f "$file" ]] || return 0
  while IFS= read -r var; do
    name="$(tr 'A-Z_' 'a-z-' <<<"${var#IMAGE_}")"
    ko_image "$name" >/dev/null 2>&1 || return 0
  done < <(sed -n 's/^\(IMAGE_[A-Z0-9_]*\)=.*/\1/p' "$file")
  return 1
}

# cluster_harness <cluster> [late] prints the harness components of the cluster, one on each line. With late, only the late ones.
cluster_harness() {
  ( export CELL="$1"; source "$ROOT/scripts/lib.sh"
    for entry in ${HARNESS_COMPONENTS[@]+"${HARNESS_COMPONENTS[@]}"}; do
      if [[ -z "${2:-}" || " ${LATE_HARNESS[*]} " == *" ${entry%%:*} "* ]]; then echo "${entry%%:*}"; fi
    done )
}

# apply_cluster_harness <cluster> <component>... runs harness_apply for each component in the context of the cluster.
apply_cluster_harness() {
  local cluster="$1" comp
  shift
  for comp in "$@"; do
    ( export CELL="$cluster"; source "$ROOT/scripts/lib.sh"; harness_apply "$comp" )
  done
}

existing="$(existing_clusters)" || die "could not list the clusters. Run: docker ps"
cluster_exists() { grep -qx -- "$1" <<<"$existing"; }

log "step 1: images"
if images_stale; then
  mise run images
else
  log "the image stamp is current"
fi

if cluster_exists management; then
  log "step 2: management"
  CELL=management "$ROOT/scripts/facts.sh"
  CELL=management "$ROOT/scripts/hydrate.sh"
  policies="$(for f in "$BUILD_ROOT"/management/bundles/*/manifests.yaml; do [[ -f "$f" ]] && yq 'select(.kind == "NetworkPolicy")' "$f"; done)"
  [[ -n "$policies" ]] || die "the render of management holds no NetworkPolicy"
  kubectl --context kind-management apply --server-side --force-conflicts -f - >/dev/null <<<"$policies"
  log "applied the NetworkPolicies of the render of management"
  CELL=management mise run cell:up
  CELL=management mise run cell:link
fi

if cluster_exists dev-cp; then
  log "step 3: dev-cp"
  CELL=dev-cp "$ROOT/scripts/facts.sh"
  late="$(cluster_harness dev-cp late)"
  CELL=dev-cp HYDRATE_ONLY=late "$ROOT/scripts/hydrate.sh"
  # shellcheck disable=SC2086
  apply_cluster_harness dev-cp $late
  CELL=dev-cp mise run cell:up
fi

log "step 4: the live cells"
live="$(live_cells)" || die "could not list the live cells. Run: docker ps"
for cell in $live; do
  harness="$(cluster_harness "$cell")"
  [[ -n "$harness" ]] || continue
  log "refreshing the harness components of $cell"
  CELL="$cell" "$ROOT/scripts/facts.sh"
  for comp in $harness; do
    CELL="$cell" HARNESS_ONLY="$comp" "$ROOT/scripts/hydrate.sh"
    apply_cluster_harness "$cell" "$comp"
  done
done

log "step 5: harness:status"
mise run harness:status
