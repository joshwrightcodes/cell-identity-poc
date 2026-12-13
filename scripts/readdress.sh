#!/usr/bin/env bash
# Repair the harness after the kind node containers get new addresses on the Docker network, for example after a restart of the VM.
# NetworkPolicies hold node addresses as ipBlock /32 rules, so a move leaves rules that name the old addresses. The rule of N50 for the node DNS forward
# holds two ports that change at each start of the node container, and --check reports a live policy that holds other ports.
#
# Usage: readdress.sh [--check [--advise]]
#   --check    reads the node address of each cluster (docker inspect of <cluster>-control-plane), compares it with build/<cluster>/facts.env, and lists
#              every live NetworkPolicy ipBlock /32 that names an address that is not a current node address (scripts/readdress-lib.sh). It prints one
#              JSON line {moved, dns, stale, foreign}, exits 1 when a cluster moved, the live NetworkPolicy kube-system/coredns holds other DNS ports than
#              the node (dns, after a restart of a node container), or a policy is stale, and changes nothing.
#              With --advise it also prints the repair command on standard error, and always exits 0. When it cannot read the policies, it still
#              advises when a node moved.
#   (no flag)  repairs, in this order. Each step is safe to run again. It first records the old address of each moved cluster in
#              build/status/readdress-moved.json, and it removes the record when a scan finds no stale rule.
#     1. mise run images, when the image stamp is older than the code (ko_image of scripts/ko-image.sh).
#     2. management: facts and a render, cell:publish (role open), kubectl apply of the NetworkPolicy objects of the bundles of the render, then cell:up,
#        which runs the link phase.
#     3. dev-cp: cell:up with HARNESS_ONLY for each late harness component, then cell:up.
#     4. each live cell: cell:up with HARNESS_ONLY for each harness component. Their renders read the node address of SPIRE_SERVER_CLUSTER (dev-cp)
#        from the host service, as components/cell-identity, argocd-agent, mesh-view and otel-uplink do.
#     5. mise run harness:status, then the owner command for each cluster that takes its NetworkPolicies only in a signed set.
# Every cell:up runs with no secret manager command (POC_SECRET_TOKEN_CMD unset and POC_ENVRC_LOCAL=/dev/null, as a step of the host service does).
# A cell:up that needs the secret store then fails, and the script prints the command for the owner.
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
    if ((advise)); then
      if addrs="$(readdress_addrs 2>/dev/null)" && moved="$(readdress_moved "$addrs" 2>/dev/null)" && [[ "$(jq length <<<"$moved")" -gt 0 ]]; then
        log "the node of $(jq -r 'map(.cluster) | join(" and ")' <<<"$moved") moved. Run: $repair"
      else
        log "the node addresses and the NetworkPolicies could not be read. Later, run: $repair --check"
      fi
      exit 0
    fi
    json_fail harness:readdress "could not read the node addresses or the NetworkPolicies. Run: mise run harness:status"
  fi
  printf '%s\n' "$scan"
  if jq -e '(.moved | length) > 0 or (.dns | length) > 0 or (.stale | length) > 0' >/dev/null <<<"$scan"; then
    if ((advise)); then
      if jq -e '(.moved | length) == 0 and (.stale | length) == 0' >/dev/null <<<"$scan"; then
        log "the DNS ports of the node of $(jq -r '[.dns[].cluster] | join(" and ")' <<<"$scan") changed, and the NetworkPolicy coredns names old ones. Run: $repair"
      else
        log "the node addresses or DNS ports moved, and the NetworkPolicies name old ones. Run: $repair"
      fi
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

# cell_up <cluster> [component] runs cell:up of the cluster, for one harness component when it is named, with no secret manager command.
cell_up() {
  local cluster="$1" only=() command="CELL=$1 mise run cell:up" hint=""
  if [[ -n "${2:-}" ]]; then
    only=(HARNESS_ONLY="$2")
    command="CELL=$1 HARNESS_ONLY=$2 mise run cell:up"
  elif [[ "$cluster" == dev-cp ]]; then
    hint=" When dev-cp itself moved, its own Argo CD can hold an old rule for its API server, and the signed set can wait up to 900 s for it."
  fi
  env -u POC_SECRET_TOKEN_CMD POC_ENVRC_LOCAL=/dev/null CELL="$cluster" ${only[@]+"${only[@]}"} mise run cell:up \
    || die "cell:up of $cluster failed${2:+ for $2}, and the repair stops. If the secret store needs a token, run secrets:connect first.$hint Run: $command"
}

existing="$(existing_clusters)" || die "could not list the clusters. Run: docker ps"
cluster_exists() { grep -qx -- "$1" <<<"$existing"; }

addrs="$(readdress_addrs)" || die "could not read the node addresses. Run: docker ps"
moved="$(readdress_moved "$addrs")" || die "could not read build/<cluster>/facts.env"
readdress_record "$moved" || die "could not write $READDRESS_RECORD"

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
  files=()
  for entry in "${COMPONENTS[@]}"; do
    [[ -f "$BUILD_ROOT/management/bundles/${entry%%:*}/manifests.yaml" ]] && files+=("$BUILD_ROOT/management/bundles/${entry%%:*}/manifests.yaml")
  done
  ((${#files[@]} > 0)) || die "the render of management holds no bundle"
  policies=""
  for f in "${files[@]}"; do
    chunk="$(yq 'select(.kind == "NetworkPolicy")' "$f")"
    [[ -z "$chunk" ]] || policies+="---"$'\n'"$chunk"$'\n'
  done
  [[ -n "$policies" ]] || die "the render of management holds no NetworkPolicy"
  env -u POC_SECRET_TOKEN_CMD POC_ENVRC_LOCAL=/dev/null CELL=management mise run cell:publish \
    || die "cell:publish of management failed, and the repair stops. Fix the cause, then run: $repair"
  kubectl --context kind-management apply --server-side --force-conflicts -f - >/dev/null <<<"$policies"
  log "applied the NetworkPolicies of the render of management"
  cell_up management
fi

if cluster_exists dev-cp; then
  log "step 3: dev-cp"
  for comp in $(cluster_harness dev-cp late); do
    cell_up dev-cp "$comp"
  done
  cell_up dev-cp
fi

log "step 4: the live cells"
live="$(live_cells)" || die "could not list the live cells. Run: docker ps"
for cell in $live; do
  for comp in $(cluster_harness "$cell"); do
    cell_up "$cell" "$comp"
  done
done

log "step 5: harness:status"
status=0
mise run harness:status || status=$?

published=0
if scan="$(readdress_scan)"; then
  while IFS=$'\t' read -r role cluster; do
    [[ "$role" != open ]] || continue
    log "the NetworkPolicies of $cluster change only in a signed set. $(readdress_fix "$role" "$cluster")"
    published=1
  done < <(jq -r '[.stale[] | [.role, .cluster]] | unique[] | @tsv' <<<"$scan")
  if jq -e '(.moved | length) == 0 and (.dns | length) == 0 and (.stale | length) == 0' >/dev/null <<<"$scan"; then
    rm -f "$READDRESS_RECORD"
  elif ((published)); then
    log "After the publish, run $repair again. A run that finds no stale rule removes build/status/readdress-moved.json"
  fi
else
  log "the final scan could not read the NetworkPolicies. Run: $repair --check"
fi
exit "$status"
