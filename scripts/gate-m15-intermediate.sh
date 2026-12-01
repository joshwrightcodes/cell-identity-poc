#!/usr/bin/env bash
# Stop the M15 tests when the intermediate CA of dev-cp has under 7 days left, so that the alert rule A3 reads no real alert.
# gate.sh m15 runs this script before it starts the clock of the budget.
# The script reads no secret. It reads the time left from Prometheus in lgtm-0. When under GATE_M15_ROTATE_DAYS days (default 7) are left,
# it exits 1 and names the days left and the command that the owner runs: CELL=dev-cp mise run pki:rotate-intermediate.
# That command reads the root CA key, so only the owner starts it. The script runs no rotation and writes no marker.
# It changes nothing when enough time is left, or when Prometheus holds no intermediate CA series.
export CELL=management
source "$(dirname "$0")/lib.sh"

days="${GATE_M15_ROTATE_DAYS:-7}"
query='min(last_over_time(trust_ca_not_after_seconds{ca="intermediate", service_name!="m15-synthetic"}[2m])) - time()'

answer="$(kubectl --context kind-management -n observability-system exec lgtm-0 -c lgtm -- \
  curl -sG --max-time 20 http://127.0.0.1:9090/api/v1/query --data-urlencode "query=$query")" \
  || die "could not read the intermediate CA from Prometheus in lgtm-0. Run: mise run harness:status"
left="$(jq -r '.data.result[0].value[1] // empty' <<<"$answer")" || die "Prometheus gave no readable answer: $answer"
if [[ -z "$left" ]]; then
  log "Prometheus holds no intermediate CA series, so the rotation check is skipped"
  exit 0
fi
if jq -en --arg left "$left" --argjson days "$days" '($left | tonumber) >= $days * 86400' >/dev/null; then
  log "the intermediate CA has $(jq -rn --arg left "$left" '($left | tonumber) / 86400 | floor') days left, so it needs no rotation"
  exit 0
fi

whole_days="$(jq -rn --arg left "$left" '($left | tonumber) / 86400 | floor')"
die "the intermediate CA of dev-cp has $whole_days days left, which is under $days. The owner runs: CELL=dev-cp mise run pki:rotate-intermediate. Then run the gate again"
