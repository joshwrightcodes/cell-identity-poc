#!/usr/bin/env bash
# Scan the logs of the M5 to M12 components for a token. Usage: gate-token-scan.sh <start time, RFC 3339 UTC>
# In each cluster with components, it reads the log of every container that runs the image cellgw, envd, mgmtd, celld, cell-proxy,
# cell-controller or kms-plugin since the start time, and the previous log of a container that restarted. It reads each step log of the host service
# (build/hostsvc/steps/*.log, or the files in HOSTSVC_STEPS_DIR) in full, because a stage prints the output of a harness task. A line that
# holds a compact JWS (eyJ..., a dot, eyJ..., a dot), the text PRIVATE KEY----- or a seed prefix, OPERATOR-ED25519-SEED:,
# APPROVER-ED25519-SEED:, RECOVERY-ED25519-SEED:, KMS-KEK: or KMS-TLS:, is a token or a key: the script prints the cluster, the pod, the container and the line number, or the step log and the line number, never
# the line, and exits 1. It also reads the log of kmsd (build/kms/serve.log and serve.log.*), which must never hold a KEK or a TLS key.
# It also reads each container named store-proxy or store-token, whatever its image, because they carry the bundle store tokens of M8, and each file
# build/gate/m8-* that a gate:m8 run leaves. The standard
# base64 of any JSON object starts with eyJ, so a bare eyJ is no token. The logs of a pod that a test deleted are gone, and so is the log of a middle
# instance of a container that restarted twice. The scan cannot read either.
source "$(dirname "$0")/lib.sh"
source "$ROOT/scripts/steps-lib.sh"

since="${1:?usage: gate-token-scan.sh <start time, RFC 3339 UTC>}"
shape='eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]*\.|PRIVATE KEY-----|OPERATOR-ED25519-SEED:|APPROVER-ED25519-SEED:|RECOVERY-ED25519-SEED:|KMS-KEK:|KMS-TLS:'
status=0

# A cell has no cluster until its step creates it, so the scan reads the clusters that exist.
existing="$(existing_clusters)" || die "could not list the clusters"
for cluster in $(yq -r '.clusters[] | select(.components | length > 0) | .name' "$ROOT/harness/topology.yaml"); do
  grep -qx -- "$cluster" <<<"$existing" || continue
  targets="$(kubectl --context "kind-$cluster" get pods -A -o json | jq -r '.items[] | . as $p
    | $p.spec.containers[] | select((.image | test("/(cellgw|envd|mgmtd|celld|cell-proxy|cell-controller|kms-plugin)(@|:|$)")) or .name == "store-proxy" or .name == "store-token") | .name as $c
    | "\($p.metadata.namespace) \($p.metadata.name) \($c) \(([$p.status.containerStatuses[]? | select(.name == $c) | .restartCount] | first) // 0)"')" \
    || die "could not list the pods of $cluster"
  while read -r ns pod container restarts; do
    [[ -n "$pod" ]] || continue
    for previous in "" --previous; do
      [[ -z "$previous" || "$restarts" -gt 0 ]] || continue
      # The previous log of a container can be gone, so a failed read of it is no failure.
      if ! log="$(kubectl --context "kind-$cluster" -n "$ns" logs "$pod" -c "$container" --since-time="$since" ${previous:+"$previous"} 2>&1)"; then
        [[ -n "$previous" ]] || die "could not read the log of $ns/$pod $container in $cluster: $log"
        continue
      fi
      lines="$(grep -nE "$shape" <<<"$log" | cut -d: -f1 || true)"
      for n in $lines; do
        echo "a token is in the log: $cluster $ns/$pod $container line $n${previous:+ (previous log)}"
        status=1
      done
    done
  done <<<"$targets"
done

# The step logs of the host service are on this Mac.
steps="$(steps_dir)"
for file in "$steps"/*.log; do
  [[ -e "$file" ]] || continue
  lines="$(grep -nE "$shape" "$file" | cut -d: -f1 || true)"
  for n in $lines; do
    echo "a token or a key is in a step log: $file line $n"
    status=1
  done
done

# The log of kmsd and each rotated log (kms.sh moves serve.log to serve.log.1 at each start) lie on this Mac.
for file in "$BUILD_ROOT"/kms/serve.log "$BUILD_ROOT"/kms/serve.log.*; do
  [[ -e "$file" ]] || continue
  rc=0
  found="$(grep -nE "$shape" "$file" 2>/dev/null)" || rc=$?
  if ((rc > 1)); then
    echo "cannot read build/kms/${file##*/}, so the scan cannot tell whether it holds a key"
    status=1
    continue
  fi
  lines="$(cut -d: -f1 <<<"$found")"
  for n in $lines; do
    echo "a key is in the log of kmsd: build/kms/${file##*/} line $n"
    status=1
  done
done

# A file of a gate:m8 run lies in build/gate on this Mac.
for file in "$BUILD_ROOT"/gate/m8-*; do
  [[ -f "$file" ]] || continue
  if [[ ! -r "$file" ]]; then
    echo "cannot read build/gate/${file##*/}, so the scan cannot tell whether it holds a token"
    status=1
    continue
  fi
  lines="$(grep -nE "$shape" "$file" | cut -d: -f1 || true)"
  for n in $lines; do
    echo "a token or a key is in a gate file: build/gate/${file##*/} line $n"
    status=1
  done
done
exit "$status"
