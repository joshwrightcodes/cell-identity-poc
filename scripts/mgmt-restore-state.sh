#!/usr/bin/env bash
# Restore the state of mgmtd from a backup on its volume: mise run mgmt:restore-state -- --from <name>.
# Take <name> from: mise run mgmt -- backups. The image has no shell, so the move runs as a Job. The steps run in this order:
#   1. Check that mgmt -- backups lists <name>. An unknown name stops the script before it scales anything.
#   2. Scale mgmtd to 0 and wait until mgmtd-0 is gone.
#   3. Run a one-shot Job with the mgmtd image. Its command mgmtd restore-state moves state.json to state.json.replaced-<UTC time>
#      and copies the backup to state.json. It deletes nothing and moves no key file.
#   4. Delete the Job, scale mgmtd to 1 and wait until mgmtd-0 is Ready.
# After --from, a restored mgmtd starts behind and signs nothing until: mise run mgmt:resume.
# mise run mgmt:restore-state -- --undo-reset <base64 public key> undoes one reset-state. Step 1 is skipped. The Job command mgmtd restore-state --undo-reset finds the one
# ed25519.key.reset-<time> with that public key, moves the live state.json, ed25519.key and ed25519.next.key to <name>.replaced-<UTC time>, and moves the reset files back.
# It deletes nothing. The state and the key are the ones from before the reset, so mgmtd does not start behind because of the restore and the answer lists no next command.
# The script prints one JSON line with the moved files and the next command. A failure prints one JSON error line on standard output.
# After a failure and after an interrupt, the script scales mgmtd back to 1. MGMT_RESTORE_WAIT bounds each wait in seconds (default 180).
export CELL=management
source "$(dirname "$0")/lib.sh"

wait_seconds="${MGMT_RESTORE_WAIT:-180}"
[[ "$wait_seconds" =~ ^[0-9]+$ ]] || json_fail mgmt-restore-state "MGMT_RESTORE_WAIT takes a number of seconds" step=read-wait next=""
ns=mgmt-system

fail() {
  local step="$1" reason="$2" hint="${3:-}"
  json_fail mgmt-restore-state "$reason" step="$step" next="$hint"
}

from="" undo_key=""
usage="usage: mise run mgmt:restore-state -- --from <name> | --undo-reset <base64 public key>. List the names with: mise run mgmt -- backups"
while (($#)); do
  case "$1" in
    --undo-reset) undo_key="${2:-}"; shift 2 || fail read-args "--undo-reset needs a public key" ;;
    --undo-reset=*) undo_key="${1#--undo-reset=}"; shift ;;
    --from) from="${2:-}"; shift 2 || fail read-args "--from needs a value" ;;
    --from=*) from="${1#--from=}"; shift ;;
    *) fail read-args "$usage" ;;
  esac
done
if [[ -n "$undo_key" ]]; then
  [[ -z "$from" ]] || fail read-args "--undo-reset and --from exclude each other"
  [[ "$undo_key" =~ ^[A-Za-z0-9+/]{43}=$ ]] || fail read-args "--undo-reset takes the base64 public key of the signing key before the reset (44 characters)"
  job_args="--undo-reset, \"--key=$undo_key\""
  what="undo of the reset for key $undo_key"
else
  [[ -n "$from" ]] || fail read-args "$usage" "mise run mgmt -- backups"
  [[ "$from" =~ ^state\.json\.backup-[0-9A-Za-z.-]+$ ]] || fail read-args "'$from' is not the name of a state backup. List the names with: mise run mgmt -- backups" "mise run mgmt -- backups"
  job_args="\"--from=$from\""
  what="$from"
fi

if [[ -n "$undo_key" ]]; then
  log "pod mgmtd-0 may be down or blocked, so the Job checks the key"
elif [[ "$(k -n "$ns" get pod mgmtd-0 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == True ]]; then
  list="$("$ROOT/scripts/mgmt.sh" backups 2>/dev/null)" || list=""
  jq -e --arg n "$from" 'type == "array" and any(.[]; .name == $n)' >/dev/null 2>&1 <<<"$list" ||
    fail check-name "mgmt -- backups does not list $from. Nothing moved" "mise run mgmt -- backups"
else
  log "pod mgmtd-0 is not Ready, so the Job checks the name of the backup"
fi

job="mgmtd-restore-state-$(date +%s)"
scale() { "$ROOT/scripts/harness-replicas.sh" "$CELL_NAME" "$ns" statefulset/mgmtd "$1" >/dev/null; }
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
  out="$(k -n "$ns" get pod mgmtd-0 --ignore-not-found -o name 2>/dev/null)" || return 1
  [[ -z "$out" ]]
}
pod_ready() { [[ "$(k -n "$ns" get pod mgmtd-0 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" == True ]]; }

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
  json_fail mgmt-restore-state "the pods of Job $job did not stop in ${wait_seconds}s, so mgmtd stays at 0. Check with: kubectl --context kind-$CELL_NAME -n $ns get pod -l job-name=$job. When none is left, run: kubectl --context kind-$CELL_NAME -n $ns scale statefulset/mgmtd --replicas=1" step=stop-job next="kubectl --context kind-$CELL_NAME -n $ns get pod -l job-name=$job"
}
restore() {
  if ((job_created)); then stop_job; fi
  if scale 1; then
    down=0
    restore_msg="mgmtd is scaled back to 1"
  else
    restore_msg="could not scale mgmtd back to 1. Run: mise run gate:m4:repair"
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

image="$(k -n "$ns" get statefulset mgmtd -o jsonpath='{.spec.template.spec.containers[?(@.name=="mgmtd")].image}' 2>/dev/null)" || image=""
[[ -n "$image" ]] || fail read-image "could not read the mgmtd image from StatefulSet mgmtd. Run: CELL=management LINK_ONLY=mgmt-api mise run cell:link"

log "scale mgmtd to 0"
down=1
scale 0 || { restore; fail scale-down "could not scale mgmtd to 0. $restore_msg" "mise run harness:status"; }
poll "$wait_seconds" pod_gone || { restore; fail wait-stop "mgmtd-0 did not stop in ${wait_seconds}s. Nothing moved. $restore_msg" "mise run harness:status"; }

log "restore $what with Job $job"
job_created=1
kubectl --context "kind-$CELL_NAME" -n "$ns" create -f - >/dev/null <<YAML || { restore; fail create-job "could not create the Job. $restore_msg"; }
apiVersion: batch/v1
kind: Job
metadata:
  name: $job
  namespace: $ns
  labels:
    app.kubernetes.io/name: mgmtd-restore-state
spec:
  backoffLimit: 0
  ttlSecondsAfterFinished: 600
  template:
    metadata:
      labels:
        app.kubernetes.io/name: mgmtd-restore-state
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
          args: [restore-state, $job_args, --dir=/var/lib/mgmtd]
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
              memory: 512Mi
          volumeMounts:
            - name: state
              mountPath: /var/lib/mgmtd
      volumes:
        - name: state
          persistentVolumeClaim:
            claimName: state-mgmtd-0
YAML

job_state() { k -n "$ns" get job "$job" -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true; }
end=$((SECONDS + wait_seconds))
until [[ "$(job_state)" == 1/* || "$(job_state)" == */1 ]]; do
  if ((SECONDS >= end)); then
    restore
    fail run-job "the Job did not finish in ${wait_seconds}s. The files can be partly moved. $restore_msg" "mise run mgmt -- status"
  fi
  sleep 2
done
result="$(k -n "$ns" logs "job/$job" 2>/dev/null | tail -n 1)"
succeeded="$(job_state)"
stop_job
if [[ "$succeeded" != 1/* ]]; then
  restore
  fail run-job "the Job failed: ${result:-no output}. $restore_msg" "mise run mgmt -- status"
fi
moved="$(jq -ce 'select(.restored != null)' <<<"$result")" || { restore; fail run-job "the Job printed no moved file: ${result:-no output}. $restore_msg" "mise run mgmt -- status"; }

log "scale mgmtd to 1"
scale 1 || fail scale-up "could not scale mgmtd to 1. The state is restored" "mise run gate:m4:repair"
down=0
poll "$wait_seconds" pod_ready ||
  fail wait-ready "mgmtd-0 is not Ready. The state is restored" "mise run harness:status"

if [[ -n "$undo_key" ]]; then
  jq -nc --argjson moved "$moved" '{restored: true, moved: $moved, next: []}'
else
  jq -nc --argjson moved "$moved" '{restored: true, moved: $moved, next: ["mise run mgmt:resume"]}'
fi
