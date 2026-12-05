#!/usr/bin/env bash
# Restore the queue store of the cell gateway from a backup on its volume: mise run gw:restore -- --from <name>.
# Take <name> from: mise run gw -- backups. The image has no shell, so the move runs as a Job. The steps run in this order:
#   1. Check that gw -- backups lists <name>. An unknown name stops the script before it scales anything.
#   2. Scale cell-gateway to 0 and wait until cell-gateway-0 is gone.
#   3. Run a one-shot Job with the cellgw image. Its command cellgw restore-store moves queue.db and its -wal and -shm files to
#      queue.db.replaced-<UTC time> and copies the backup to queue.db. It deletes nothing.
#   4. Delete the Job, scale cell-gateway to 1 and wait until cell-gateway-0 is Ready.
# A restored store answers each hello with restoring until the next sync of envd. Nothing else is left to run.
# The script prints one JSON line with the moved files. A failure prints one JSON error line on standard output.
# After a failure and after an interrupt, the script scales cell-gateway back to 1. GW_RESTORE_WAIT bounds each wait in seconds (default 180).
export CELL=dev-cp
source "$(dirname "$0")/lib.sh"

wait_seconds="${GW_RESTORE_WAIT:-180}"
[[ "$wait_seconds" =~ ^[0-9]+$ ]] || json_fail gw-restore "GW_RESTORE_WAIT takes a number of seconds" step=read-wait next=""
ns=gateway-system

fail() {
  local step="$1" reason="$2" hint="${3:-}"
  json_fail gw-restore "$reason" step="$step" next="$hint"
}

from=""
while (($#)); do
  case "$1" in
    --from) from="${2:-}"; shift 2 || fail read-args "--from needs a value" ;;
    --from=*) from="${1#--from=}"; shift ;;
    *) fail read-args "usage: mise run gw:restore -- --from <name>. List the names with: mise run gw -- backups" ;;
  esac
done
[[ -n "$from" ]] || fail read-args "usage: mise run gw:restore -- --from <name>. List the names with: mise run gw -- backups" "mise run gw -- backups"
[[ "$from" =~ ^queue\.db\.backup-[0-9A-Za-z.-]+$ ]] || fail read-args "'$from' is not the name of a store backup. List the names with: mise run gw -- backups" "mise run gw -- backups"

if [[ "$(k -n "$ns" get pod cell-gateway-0 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == True ]]; then
  list="$("$ROOT/scripts/gw.sh" backups 2>/dev/null)" || list=""
  jq -e --arg n "$from" 'type == "array" and any(.[]; .name == $n)' >/dev/null 2>&1 <<<"$list" ||
    fail check-name "gw -- backups does not list $from. Nothing moved" "mise run gw -- backups"
else
  log "pod cell-gateway-0 is not Ready, so the Job checks the name of the backup"
fi

job="cell-gateway-restore-store-$(date +%s)"
scale() { "$ROOT/scripts/harness-replicas.sh" "$CELL_NAME" "$ns" statefulset/cell-gateway "$1" >/dev/null; }
poll() {
  local end=$((SECONDS + $1))
  shift
  until "$@" >/dev/null 2>&1; do
    ((SECONDS < end)) || return 1
    sleep 2
  done
}
pod_gone() {
  local out
  out="$(k -n "$ns" get pod cell-gateway-0 --ignore-not-found -o name 2>/dev/null)" || return 1
  [[ -z "$out" ]]
}
pod_ready() { [[ "$(k -n "$ns" get pod cell-gateway-0 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == True ]]; }

down=0 job_created=0 restore_msg=""
job_pods_gone() {
  local out
  out="$(k -n "$ns" get pod -l "job-name=$job" --ignore-not-found -o name 2>/dev/null)" || return 1
  [[ -z "$out" ]]
}
# stop_job deletes the Job and waits until its pods are gone. On a timeout the workload stays at 0 and the script prints the commands for the hand work.
stop_job() {
  k -n "$ns" delete job "$job" --ignore-not-found --wait=true --cascade=foreground >/dev/null 2>&1 || true
  if poll "$wait_seconds" job_pods_gone; then
    job_created=0
    return 0
  fi
  down=0 job_created=0
  json_fail gw-restore "the pods of Job $job did not stop in ${wait_seconds}s, so cell-gateway stays at 0. Check with: kubectl --context kind-$CELL_NAME -n $ns get pod -l job-name=$job. When none is left, run: kubectl --context kind-$CELL_NAME -n $ns scale statefulset/cell-gateway --replicas=1" step=stop-job next="kubectl --context kind-$CELL_NAME -n $ns get pod -l job-name=$job"
}
restore() {
  if ((job_created)); then stop_job; fi
  if scale 1; then
    down=0
    restore_msg="cell-gateway is scaled back to 1"
  else
    restore_msg="could not scale cell-gateway back to 1. Run: mise run gate:m5:repair"
  fi
}
cleanup() {
  trap - EXIT
  if ((job_created)); then stop_job; fi
  if ((down)); then scale 1 || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

image="$(k -n "$ns" get statefulset cell-gateway -o jsonpath='{.spec.template.spec.containers[?(@.name=="cellgw")].image}' 2>/dev/null)" || image=""
[[ -n "$image" ]] || fail read-image "could not read the cellgw image from StatefulSet cell-gateway. Run: CELL=dev-cp mise run cell:up"

log "scale cell-gateway to 0"
down=1
scale 0 || { restore; fail scale-down "could not scale cell-gateway to 0. $restore_msg" "mise run harness:status"; }
poll "$wait_seconds" pod_gone || { restore; fail wait-stop "cell-gateway-0 did not stop in ${wait_seconds}s. Nothing moved. $restore_msg" "mise run harness:status"; }

log "restore $from with Job $job"
job_created=1
kubectl --context "kind-$CELL_NAME" -n "$ns" create -f - >/dev/null <<YAML || { restore; fail create-job "could not create the Job. $restore_msg"; }
apiVersion: batch/v1
kind: Job
metadata:
  name: $job
  namespace: $ns
  labels:
    app.kubernetes.io/name: cell-gateway-restore-store
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 600
  template:
    metadata:
      labels:
        app.kubernetes.io/name: cell-gateway-restore-store
    spec:
      restartPolicy: Never
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        fsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: restore
          image: "$image"
          args: [restore-store, "--from=$from", --dir=/var/lib/cellgw]
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: [ALL]
          resources:
            requests:
              cpu: 10m
              memory: 32Mi
            limits:
              memory: 256Mi
          volumeMounts:
            - name: store
              mountPath: /var/lib/cellgw
            - name: tmp
              mountPath: /tmp
      volumes:
        - name: tmp
          emptyDir:
            sizeLimit: 64Mi
        - name: store
          persistentVolumeClaim:
            claimName: store-cell-gateway-0
YAML

job_state() { k -n "$ns" get job "$job" -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true; }
end=$((SECONDS + wait_seconds))
until [[ "$(job_state)" == 1/* || "$(job_state)" == */1 ]]; do
  if ((SECONDS >= end)); then
    restore
    fail run-job "the Job did not finish in ${wait_seconds}s. The files can be partly moved. $restore_msg" "mise run gw -- status"
  fi
  sleep 2
done
result="$(k -n "$ns" logs "job/$job" 2>/dev/null | tail -n 1)"
succeeded="$(job_state)"
stop_job
if [[ "$succeeded" != 1/* ]]; then
  restore
  fail run-job "the Job failed: ${result:-no output}. $restore_msg" "mise run gw -- status"
fi
moved="$(jq -ce 'select(.restored != null)' <<<"$result")" || { restore; fail run-job "the Job printed no moved file: ${result:-no output}. $restore_msg" "mise run gw -- status"; }

log "scale cell-gateway to 1"
scale 1 || fail scale-up "could not scale cell-gateway to 1. The store is restored" "mise run gate:m5:repair"
down=0
poll "$wait_seconds" pod_ready ||
  fail wait-ready "cell-gateway-0 is not Ready. The store is restored" "mise run harness:status"

jq -nc --argjson moved "$moved" '{restored: true, moved: $moved, next: []}'
