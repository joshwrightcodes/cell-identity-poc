#!/usr/bin/env bash
# Wait for the first attestation of celld in one cell, stage by stage, so a failure names the stage.
# Usage: attest-wait.sh <cell>
#
# cell:up runs it for the cell-identity component in place of the plain rollout wait. When
# `mise run mgmt -- status` does not answer, the management plane is not up. The script then prints the
# link command as a warning and exits 0 without a wait, because no bind can happen.
# Otherwise it runs four stages, each with its own limit:
#   bound     mgmt -- status shows the cell bound, within 120 s. A failure prints the last bind refusal of the gateway
#             for the cell (gw -- status) and the last refusal of mgmtd for the cell. After source_mismatch or
#             cell_unknown it prints CELL=<server cluster> mise run cell:up as the first next command.
#   applied   ConfigMap cell-records in the SPIRE server cluster holds the spec revision of the record
#             of the cell, within 60 s. A failure prints the link command of mgmt-api first when mgmtd has no
#             peer-root for the SPIRE server cluster, or envd logs a TLS refusal.
#   reloaded  the plugin of each SPIRE server pod holds the record of the cell, within 150 s: its log has
#             "records reloaded" with the cell, or its last "configured" line counts as many records as
#             the ConfigMap holds. An agent can attest to any server, so each plugin must load the record. The kubelet syncs the ConfigMap volume, and the plugin reloads it every 10 s.
#   ready     the rollout of celld finishes, within 300 s. A spire-agent container in CrashLoopBackOff at the
#             start of this stage gets its pod deleted once, because the back-off grows with each crash.
# Each stage prints its time. A failing stage prints its name, the reason and the next command, and
# the script exits 1. ATTEST_BOUND_WAIT, ATTEST_APPLIED_WAIT, ATTEST_RELOADED_WAIT, ATTEST_READY_WAIT and
# ATTEST_POLL (seconds) change the limits and the poll interval, for the tests.
source "$(dirname "$0")/lib.sh"

cell="${1:-$CELL_NAME}"
[[ "$cell" == "$CELL_NAME" ]] || die "attest-wait.sh got the cell $cell, and CELL is $CELL_NAME"
server_cluster="${SPIRE_SERVER_CLUSTER:-dev-cp}"
poll="${ATTEST_POLL:-3}"
link="CELL=management LINK_ONLY=mgmt-api mise run cell:link"

# mgmt_status prints the status of mgmtd. It fails when the command fails or prints no JSON object.
mgmt_status() {
  local out
  out="$(cd "$ROOT" && mise run mgmt -- status 2>/dev/null)" || return 1
  jq -e 'type == "object"' <<<"$out" >/dev/null 2>&1 || return 1
  printf '%s\n' "$out"
}
ctx() { kubectl --context "kind-$1" "${@:2}"; }

fail() {
  local stage="$1" reason="$2" next="$3"
  printf 'error: attest-wait %s: stage %s failed: %s\n' "$cell" "$stage" "$reason" >&2
  printf 'Next: %s\n' "$next" >&2
  exit 1
}

# poll_until <limit seconds> <command...> runs the command until it succeeds or the limit passes.
poll_until() {
  local limit="$1" end=$((SECONDS + $1))
  shift
  until "$@"; do
    ((SECONDS < end)) || return 1
    sleep "$poll"
  done
}

# live_kids prints the sorted key IDs that the API server of the cell publishes now, from the host service
# (the source of check_agent_cells_current).
live_kids() {
  (cd "$ROOT" && mise run hostsvc -- facts --cluster "$cell" 2>/dev/null) | jq -r '[.jwks.keys[]?.kid] | sort | join(" ")'
}

# cell_bound succeeds when mgmtd shows the cell as bound with the keys that the cell publishes now. A status
# from before a rebuild of the cell shows the old key IDs.
status_json=""
cell_bound() {
  local kids live
  status_json="$(mgmt_status)" || return 1
  jq -e --arg cell "$cell" 'any(.cells[]?; .name == $cell and .bound == true)' <<<"$status_json" >/dev/null || return 1
  kids="$(jq -r --arg cell "$cell" '[.cells[] | select(.name == $cell)][0].kids // [] | sort | join(" ")' <<<"$status_json")"
  live="$(live_kids)" || return 1
  [[ -n "$live" && "$kids" == "$live" ]]
}

if ! status_json="$(mgmt_status)"; then
  printf 'warning: attest-wait %s: mise run mgmt -- status does not answer, so no bind can happen and the wait is skipped. Run: %s\n' "$cell" "$link" >&2
  # The one line on standard output tells cell:up that nothing was waited for.
  echo skipped
  exit 0
fi

stage_start=$SECONDS
# The gateway writes the time of a refusal from the clock of the VM, so the start of the stage comes from a node, as in gate.sh. With no
# time, no refusal counts as new, and the hint to run cell:up is left out.
stage_iso="$(node_now_iso 2>/dev/null || true)"
if ! poll_until "${ATTEST_BOUND_WAIT:-120}" cell_bound; then
  celld_line="$(ctx "$cell" -n cell-identity-system logs deploy/celld -c celld --tail=200 2>&1 | grep -i bind | tail -n 1 || true)"
  # Two sources name the cause. The gateway keeps the last bind refusal for the cell, and mgmtd keeps the last refused
  # report item of the cell. A bind from a cell with another source address or an unknown cell needs a new gateway start.
  gw_refusal="$(cd "$ROOT" && mise run gw -- status 2>/dev/null | jq -c --arg c "$cell" '.lastBindRefusal[$c] // "none"' 2>/dev/null)" || gw_refusal=""
  mgmt_refusal="$(jq -c --arg c "$cell" '[.cells[]? | select(.name == $c)][0].lastRefusal // "none"' <<<"$(mgmt_status || echo '{}')" 2>/dev/null)" || mgmt_refusal=""
  next="mise x -- kubectl --context kind-$cell -n cell-identity-system logs deploy/celld -c celld, and mise run mgmt -- status"
  # Only a refusal from this stage counts, so an old one does not send the reader to cell:up.
  if jq -e --arg since "$stage_iso" '(.reason == "source_mismatch" or .reason == "cell_unknown")
      and ((.at // "1970-01-01T00:00:00Z") | sub("\\.[0-9]+Z$"; "Z") | fromdateiso8601) >= ($since | fromdateiso8601)' <<<"${gw_refusal:-null}" >/dev/null 2>&1; then
    next="CELL=$server_cluster mise run cell:up, then $next"
  fi
  fail bound "mgmtd does not show $cell as bound after $((SECONDS - stage_start))s. Last celld bind log line: ${celld_line:-none}. Last gateway bind refusal for $cell: ${gw_refusal:-unknown}. Last mgmtd refusal for $cell: ${mgmt_refusal:-unknown}" "$next"
fi
log "attest-wait $cell: stage bound took $((SECONDS - stage_start))s"

# The record of the cell has a spec revision. The ConfigMap must hold that revision or a later one.
want_epoch="$(jq -r --arg cell "$cell" '[.cells[] | select(.name == $cell)][0].record.epoch' <<<"$status_json")"
want_counter="$(jq -r --arg cell "$cell" '[.cells[] | select(.name == $cell)][0].record.counter' <<<"$status_json")"
records_applied() {
  local cm epoch counter
  cm="$(ctx "$server_cluster" -n spire-system get configmap cell-records -o json 2>/dev/null)" || return 1
  epoch="$(jq -r '.metadata.annotations["poc.internal/spec-epoch"] // "0"' <<<"$cm")"
  counter="$(jq -r '.metadata.annotations["poc.internal/spec-counter"] // "0"' <<<"$cm")"
  ((epoch > want_epoch || (epoch == want_epoch && counter >= want_counter)))
}
stage_start=$SECONDS
if ! poll_until "${ATTEST_APPLIED_WAIT:-60}" records_applied; then
  now="$(mgmt_status || true)"
  refusal="$(jq -c '.lastRefusal // "none"' <<<"${now:-null}" 2>/dev/null || echo none)"
  store_error="$(jq -r '.storeError // "none"' <<<"${now:-null}" 2>/dev/null || echo none)"
  next="mise x -- kubectl --context kind-$server_cluster -n envd-system logs deploy/envd -c envd, and mise run mgmt -- status"
  # mgmtd admits envd only under the roots of ConfigMap peer-root, which the link of mgmt-api renders after dev-cp has a SPIRE server.
  peer_root="$(ctx management -n mgmt-system get configmap peer-root --ignore-not-found -o name 2>/dev/null || true)"
  tls_line="$(ctx "$server_cluster" -n envd-system logs deploy/envd -c envd --tail=100 2>&1 | grep -iE 'tls|certificate|x509' | tail -n 1 || true)"
  if [[ -z "$peer_root" || -n "$tls_line" ]]; then
    next="$link, then $next"
    store_error+=". mgmtd has no root of $server_cluster in ConfigMap mgmt-system/peer-root, or refuses the mTLS of envd (${tls_line:-no envd log line}), so envd cannot pull the spec"
  fi
  fail applied "ConfigMap cell-records in $server_cluster does not reach the revision $want_epoch/$want_counter of the record of $cell after $((SECONDS - stage_start))s. lastRefusal: $refusal. storeError: $store_error" "$next"
fi
log "attest-wait $cell: stage applied took $((SECONDS - stage_start))s"

# records_reloaded succeeds when the plugin of each server pod holds the record of the cell, and pod_reloaded <pod> checks one pod.
records_reloaded() {
  local pods pod
  pods="$(spire_server_pods "$server_cluster")" || return 1
  for pod in $pods; do
    pod_reloaded "$pod" || return 1
  done
}
# pod_reloaded <pod> succeeds when the plugin of the server pod holds the record of the cell at the revision that
# stage applied waited for or a later one. The plugin logs "records reloaded" with the cells and the spec
# revision only when a record changes, and "configured" with the spec revision and the number of records at
# start. A line below the revision is old and does not count. When those lines have rotated out of the pod log,
# the stage passes if no write to the ConfigMap is as new as the start of the pod and the log has an "attested"
# line of an agent of the cell. The kubelet fills the ConfigMap volume when the pod starts, so the plugin
# loaded the wanted revision at start, and the line shows that it serves the record of the cell. The pod start
# is the bound, because a restart of the container alone does not refresh the volume. The line has no revision.
pod_reloaded() {
  local logs cm want
  logs="$(ctx "$server_cluster" -n spire-system logs "$1" -c spire-server 2>/dev/null)" || return 1
  if jq -R -e --arg cell "$cell" --argjson e "$want_epoch" --argjson c "$want_counter" 'fromjson? | select(.msg == "records reloaded"
      and ((.cells // []) | index($cell)) != null and ((.spec_epoch // -1) > $e or ((.spec_epoch // -1) == $e and (.spec_counter // -1) >= $c)))' <<<"$logs" >/dev/null; then
    return 0
  fi
  cm="$(ctx "$server_cluster" -n spire-system get configmap cell-records -o json --show-managed-fields 2>/dev/null)" || return 1
  jq -e --arg key "$cell.dsse.json" '.data[$key] != null' <<<"$cm" >/dev/null || return 1
  want="$(jq -r '[.data | keys[] | select(endswith(".dsse.json"))] | length' <<<"$cm")"
  if jq -R -s -e --argjson want "$want" --argjson e "$want_epoch" --argjson c "$want_counter" '[split("\n")[] | fromjson? | select(.msg == "configured")] | last
      | select(. != null and (.records // -1) >= $want and ((.spec_epoch // -1) > $e or ((.spec_epoch // -1) == $e and (.spec_counter // -1) >= $c)))' <<<"$logs" >/dev/null; then
    return 0
  fi
  unchanged_since_start "$1" "$cm" && jq -R -e --arg cell "$cell" 'fromjson? | select(.msg == "attested" and .cell == $cell)' <<<"$logs" >/dev/null
}
# unchanged_since_start <pod> <ConfigMap JSON> succeeds when the container of the server pod runs and every write to the ConfigMap is
# older than the start of the pod.
unchanged_since_start() {
  local pod started
  pod="$(ctx "$server_cluster" -n spire-system get pod "$1" -o json 2>/dev/null)" || return 1
  started="$(jq -r '. as $p | if any($p.status.containerStatuses[]?; .name == "spire-server" and .state.running != null) then $p.status.startTime // empty else empty end' <<<"$pod")"
  [[ -n "$started" ]] || return 1
  jq -e --arg started "$started" '[.metadata.managedFields[]? | .time] as $w
      | ($w | length) > 0 and all($w[]; . != null) and (($w | map(fromdateiso8601) | max) < ($started | fromdateiso8601))' <<<"$2" >/dev/null
}
stage_start=$SECONDS
if ! poll_until "${ATTEST_RELOADED_WAIT:-150}" records_reloaded; then
  fail reloaded "the plugin of a SPIRE server pod in $server_cluster does not hold the record of $cell at the revision $want_epoch/$want_counter (no 'records reloaded' with it, no 'configured' line with enough records, and no pass of the fallback: no write to the ConfigMap since the start of the pod, with an 'attested' line of the cell, which carries no revision) after $((SECONDS - stage_start))s. The kubelet syncs the ConfigMap volume of the server pod before the plugin reloads it (verify row 1: the time from the write to the log line; row 5: a volume that was absent at pod start). A log that has rotated away fails here unless the ConfigMap is older than the pod and the log has an 'attested' line of the cell" \
    "mise x -- kubectl --context kind-$server_cluster -n spire-system logs -l app.kubernetes.io/name=spire-server -c spire-server --tail=100 --prefix, then CELL=$server_cluster mise run cell:restart"
fi
log "attest-wait $cell: stage reloaded took $((SECONDS - stage_start))s"

stage_start=$SECONDS
crashing="$(k -n cell-identity-system get pods -l app.kubernetes.io/name=celld -o json 2>/dev/null \
  | jq -r '.items[] | select(any(.status.containerStatuses[]?; .name == "spire-agent" and .state.waiting.reason == "CrashLoopBackOff")) | .metadata.name')" || crashing=""
for pod in $crashing; do
  log "attest-wait $cell: spire-agent in $pod is in CrashLoopBackOff, so the pod is deleted once (verify row 2)"
  k -n cell-identity-system delete pod "$pod" --wait=false >/dev/null || fail ready "could not delete the pod $pod" "mise x -- kubectl --context kind-$cell -n cell-identity-system delete pod $pod"
  # The rollout status of the Deployment can still show the old pod as the one that counts, so wait until it is gone.
  k -n cell-identity-system wait --for=delete "pod/$pod" --timeout=120s >/dev/null 2>&1 || fail ready "the pod $pod did not go away in 120s" "mise x -- kubectl --context kind-$cell -n cell-identity-system describe pod $pod"
done
if ! k -n cell-identity-system rollout status deployment/celld --timeout="${ATTEST_READY_WAIT:-300}s" >/dev/null 2>&1; then
  fail ready "deployment/celld in $cell did not finish its rollout in ${ATTEST_READY_WAIT:-300}s" \
    "mise x -- kubectl --context kind-$cell -n cell-identity-system describe deployment/celld, and logs deploy/celld --all-containers"
fi
log "attest-wait $cell: stage ready took $((SECONDS - stage_start))s"
