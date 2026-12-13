#!/usr/bin/env bash
# Restart the Deployments and StatefulSets of every harness and link component of the cluster $CELL, and
# wait until each has new Ready pods. Only the workloads with the harness label of the component
# count, because a harness component can share its namespace with Argo CD objects. They must be
# exactly the workloads that the bundle of the component renders. A restarted celld pod gets a
# new pod UID, so its SPIRE agent attests again.
# In a cluster with the spire-server component set, restart the SPIRE server pod. It keeps its
# datastore. With an upstream authority (dev-cp), the new server signs a new CA through it. Without
# one (management), the server loads its CA key from the data volume, so the root stays the same
# and every peer copy of it stays valid.
# The script deletes the pods and lets the controller replace them. It does not change the
# Deployment or the StatefulSet, so their field managers stay the same.
# RESTART_SCOPE=server restarts only the SPIRE server, and RESTART_SCOPE=harness restarts only the harness and link workloads. Another
# value fails. pki:rotate-intermediate and pki:rotate-root use the two scopes in turn, so that the check of the active authority runs
# between them.
# HARNESS_ONLY=<component> restarts only the workloads of that harness component, and leaves the SPIRE server and the other
# components alone. An unknown name fails.
# STORE_TOKENS=1 also restarts bundle-store-0 and argocd-repo-server, first the store and then the repo server. Their pods hold
# projected tokens for the bundle store, and a new pod gets new tokens. With the harness workloads, this rotates every store token.
source "$(dirname "$0")/lib.sh"

runs_spire_server=0
for entry in "${COMPONENTS[@]}"; do
  [[ "${entry%%:*}" == spire-server ]] && runs_spire_server=1
done
restart_entries=(${HARNESS_COMPONENTS[@]+"${HARNESS_COMPONENTS[@]}"} ${LINK_COMPONENTS[@]+"${LINK_COMPONENTS[@]}"})
if [[ -n "${HARNESS_ONLY:-}" ]]; then
  restart_entries=("$(harness_only_entry)") || exit 1
  runs_spire_server=0
fi
case "${RESTART_SCOPE:-}" in
  "") ;;
  server) restart_entries=() ;;
  harness) runs_spire_server=0 ;;
  *) die "RESTART_SCOPE is server or harness, and '$RESTART_SCOPE' is neither" ;;
esac
((${#restart_entries[@]} > 0 || runs_spire_server)) || [[ "${STORE_TOKENS:-}" == 1 ]] \
  || die "cluster $CELL_NAME has no harness or link component and no SPIRE server in harness/topology.yaml, so cell:restart has nothing to restart"

# rollout_hint <namespace> <deployment> prints the commands that show why a rollout failed.
rollout_hint() {
  printf 'Read the events: mise x -- kubectl --context kind-%s -n %s describe %s\n' "$CELL_NAME" "$1" "$2"
  printf 'Read the logs: mise x -- kubectl --context kind-%s -n %s logs %s --all-containers\n' "$CELL_NAME" "$1" "$2"
}

if ((runs_spire_server)); then
  selector=app.kubernetes.io/name=spire-server
  old="$(k -n spire-system get pods -l "$selector" -o jsonpath='{.items[*].metadata.uid}')"
  stopped=$SECONDS
  k -n spire-system delete pods -l "$selector" --wait=true --timeout=120s >/dev/null || die "could not delete the SPIRE server pod in spire-system"
  end=$((SECONDS + 300))
  until uids="$(new_ready_pods spire-system "$selector" "$old")" && [[ -n "$uids" ]]; do
    if ((SECONDS >= end)); then
      rollout_hint spire-system statefulset/spire-server >&2
      die "statefulset/spire-server in spire-system has no new Ready pod after 300s"
    fi
    sleep 2
  done
  log "restarted the SPIRE server in spire-system. It answered no agent for $((SECONDS - stopped))s"
fi

# restart_workload <namespace> <workload> deletes the pods of a Deployment or StatefulSet, waits for new Ready pods and for
# the rollout. The workload is written as <kind>.apps/<name>.
restart_workload() {
  local ns="$1" workload="$2" selector old uids end
  selector="$(k -n "$ns" get "$workload" -o json \
    | jq -r '.spec.selector.matchLabels | to_entries | map("\(.key)=\(.value)") | join(",")')"
  [[ -n "$selector" ]] || die "$workload in $ns has no label selector"
  old="$(k -n "$ns" get pods -l "$selector" -o jsonpath='{.items[*].metadata.uid}')"
  k -n "$ns" delete pods -l "$selector" --wait=true --timeout=120s >/dev/null || die "could not delete the pods of $workload in $ns"
  end=$((SECONDS + 300))
  until uids="$(new_ready_pods "$ns" "$selector" "$old")" && [[ -n "$uids" ]]; do
    if ((SECONDS >= end)); then
      rollout_hint "$ns" "$workload" >&2
      die "$workload in $ns has no new Ready pod after 300s"
    fi
    sleep 2
  done
  k -n "$ns" rollout status "$workload" --timeout=300s >/dev/null || { rollout_hint "$ns" "$workload" >&2; die "$workload in $ns did not finish its rollout"; }
  log "restarted $workload in $ns"
}

if [[ "${STORE_TOKENS:-}" == 1 ]]; then
  restart_workload cell-system statefulset.apps/bundle-store
  restart_workload argocd deployment.apps/argocd-repo-server
fi

for entry in ${restart_entries[@]+"${restart_entries[@]}"}; do
  ns="${entry#*:}"
  workloads="$(harness_workloads "${entry%%:*}" "$ns")" || exit 1
  for workload in $workloads; do
    restart_workload "$ns" "$workload"
  done
done
