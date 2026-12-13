# Finds NetworkPolicy rules that name a node address which no longer belongs to the cluster the rule was rendered for. Source it after scripts/lib.sh.
# It reads docker, kind and the NetworkPolicies of the clusters. Only readdress_record writes a file.

# READDRESS_RECORD holds the old addresses of the clusters that moved, as {"<old address>": {"cluster": "<name>", "to": "<new address>", "at": "<time>"}}. A repair
# writes it at its start, so a later render of facts.env does not hide the move. A rule that names a recorded address is stale until the policy is written
# after "at". A move that facts.env shows wins over the record. A repair that finds no stale rule removes the record.
READDRESS_RECORD="$BUILD_ROOT/status/readdress-moved.json"

# readdress_addrs prints {"<cluster>": "<node address>"} for each existing kind cluster. It returns 1 with the reason on standard error when a read fails.
readdress_addrs() {
  local existing c ip addrs='{}'
  existing="$(existing_clusters)" || return 1
  for c in $existing; do
    ip="$(partition_peer_ip "$c-control-plane" 4)" || return 1
    [[ -n "$ip" ]] || continue
    addrs="$(jq -c --arg c "$c" --arg ip "$ip" '. + {($c): $ip}' <<<"$addrs")"
  done
  printf '%s\n' "$addrs"
}

# readdress_moved <addrs> prints [{cluster, from, to}] for each cluster whose address differs from NODE_IPS in build/<cluster>/facts.env.
readdress_moved() {
  local c ip facts old moved='[]'
  while IFS=$'\t' read -r c ip; do
    [[ -n "$c" ]] || continue
    facts="$BUILD_ROOT/$c/facts.env"
    [[ -f "$facts" ]] || continue
    old="$(source "$facts" && printf '%s' "${NODE_IPS:-}")" || { echo "error: could not read $facts" >&2; return 1; }
    [[ -z "$old" || "$old" == "$ip" ]] || moved="$(jq -c --arg c "$c" --arg f "$old" --arg t "$ip" '. + [{cluster: $c, from: $f, to: $t}]' <<<"$moved")"
  done < <(jq -r 'to_entries[] | "\(.key)\t\(.value)"' <<<"$1")
  printf '%s\n' "$moved"
}

# readdress_record <moved> adds each move to READDRESS_RECORD. An entry with the same cluster and the same new address keeps its time, because a repair that
# runs again continues the same incident. Any other entry for the address gets the new time. It returns 1 when no node answers for the time.
readdress_record() {
  local at old='{}'
  [[ "$(jq 'length' <<<"$1")" -gt 0 ]] || return 0
  at="$(node_now_iso)" || { echo "error: no node answers for the time of the record" >&2; return 1; }
  [[ ! -s "$READDRESS_RECORD" ]] || old="$(jq -c . "$READDRESS_RECORD")" || return 1
  mkdir -p "$(dirname "$READDRESS_RECORD")" || return 1
  jq -c --arg at "$at" --argjson m "$1" 'reduce $m[] as $e (.; .[$e.from] as $o
    | if $o != null and $o.cluster == $e.cluster and $o.to == $e.to then . else .[$e.from] = {cluster: $e.cluster, to: $e.to, at: $at} end)' <<<"$old" >"$READDRESS_RECORD.new" \
    && mv "$READDRESS_RECORD.new" "$READDRESS_RECORD"
}

# readdress_scan prints one JSON object:
#   dns      [{cluster, from, to}]: the egress rule of the live NetworkPolicy kube-system/coredns (label cell.poc.internal/harness=admission) to 127.0.0.11/32 holds
#            other ports than the node DNS ports (node_dns_ports), each pair as "<udp>/<tcp>" and "none" for an absent port. A cluster with no such policy is skipped.
#   moved    [{cluster, from, to}]: the node address of a cluster differs from NODE_IPS in build/<cluster>/facts.env
#   stale    [{cluster, role, namespace, policy, address, reason, holder}]: an ipBlock /32 of a cluster with components that names
#            - an old address of a cluster that moved, from facts.env or from READDRESS_RECORD, in a policy that was written before the record (reason moved),
#            - the address of a kind cluster that has no components, such as rogue (reason foreign), or
#            - an address on the kind network that no node and no registry mirror holds (reason unheld).
#            holder is the cluster that holds the address now, or null. role is the bundle role of the cluster.
#   foreign  [{address, cluster}]: the stale addresses that another cluster holds now
# The reason unheld needs the address of the registry mirror, and it is skipped when docker does not answer for it.
# It returns 1 with the reason on standard error when a read fails.
readdress_scan() {
  local dns='[]' live new existing comps_json c out addrs moved record='{}' stale='[]' reg="" reg_known=false policies role
  existing="$(existing_clusters)" || return 1
  comps_json="$(yq -o=json -I=0 '[.clusters[] | select(.components | length > 0) | .name]' "$ROOT/harness/topology.yaml")" || return 1
  addrs="$(readdress_addrs)" || return 1
  moved="$(readdress_moved "$addrs")" || return 1
  [[ ! -s "$READDRESS_RECORD" ]] || record="$(jq -c . "$READDRESS_RECORD")" || { echo "error: could not read $READDRESS_RECORD" >&2; return 1; }
  if out="$(docker container inspect -f '{{with index .NetworkSettings.Networks "kind"}}{{.IPAddress}}{{end}}' registry-mirror 2>/dev/null)" && [[ "${out//[[:space:]]/}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    reg="${out//[[:space:]]/}" reg_known=true
  fi
  for c in $existing; do
    jq -e --arg c "$c" 'index($c) != null' >/dev/null <<<"$comps_json" || continue
    role="$(bundle_role_of "$c" 2>/dev/null)" || role=open
    policies="$(kubectl --context "kind-$c" --request-timeout=20s get networkpolicy -A -o json --show-managed-fields)" || { echo "error: could not read the NetworkPolicies of $c" >&2; return 1; }
    live="$(jq -r '(first(.items[]? | select(.metadata.namespace == "kube-system" and .metadata.name == "coredns"
        and .metadata.labels["cell.poc.internal/harness"] == "admission")) // null) as $p
      | if $p == null then "absent" else
        [$p.spec.egress[]? | select(any(.to[]?; .ipBlock.cidr? == "127.0.0.11/32")) | .ports[]?] as $ports
        | "\(([$ports[] | select(.protocol == "UDP") | .port] | first) // "none")/\(([$ports[] | select(.protocol == "TCP") | .port] | first) // "none")" end' <<<"$policies")" || return 1
    if [[ "$live" != absent ]]; then
      new="$(node_dns_ports "$c")" || return 1
      new="${new% *}/${new#* }"
      [[ "$live" == "$new" ]] || dns="$(jq -c --arg c "$c" --arg f "$live" --arg t "$new" '. + [{cluster: $c, from: $f, to: $t}]' <<<"$dns")"
    fi
    stale="$(jq -c --arg c "$c" --arg role "$role" --argjson addrs "$addrs" --argjson comps "$comps_json" --argjson moved "$moved" --argjson record "$record" \
      --arg reg "$reg" --argjson regKnown "$reg_known" --argjson acc "$stale" '
      ($addrs | to_entries | map({key: .value, value: .key}) | from_entries) as $holder
      | (($record | with_entries(select($addrs[.value.cluster] != .key))) + ($moved | map({key: .from, value: {cluster, at: null}}) | from_entries)) as $was
      | ([$addrs[]] | map(split(".")[0:2] | join(".")) | unique) as $nets
      | $acc + [.items[]? | .metadata as $m
        | ([($m.managedFields[]?.time // empty), ($m.creationTimestamp // empty)] | max // "") as $written
        | ([(.spec.ingress[]?.from[]?), (.spec.egress[]?.to[]?)] | map(.ipBlock.cidr? // empty | select(endswith("/32")) | rtrimstr("/32")) | unique[]) as $ip
        | ($holder[$ip] // null) as $h
        | (if $was[$ip] != null and ($was[$ip].at == null or $written == "" or $written < $was[$ip].at) then "moved"
           elif $h != null and ($comps | index($h)) == null then "foreign"
           elif $h == null and $regKnown and $ip != $reg and ($nets | index($ip | split(".")[0:2] | join("."))) != null then "unheld"
           else null end) as $why
        | select($why != null)
        | {cluster: $c, role: $role, namespace: $m.namespace, policy: $m.name, address: $ip, reason: $why, holder: $h}]' <<<"$policies")" || return 1
  done
  jq -nc --argjson moved "$moved" --argjson stale "$stale" --argjson dns "$dns" '{moved: $moved, dns: $dns, stale: $stale,
    foreign: ([$stale[] | select(.holder != null) | {address, cluster: .holder}] | unique)}'
}

# readdress_fix <role> <cluster> prints the sentence that names the command which repairs a stale rule of the cluster. A cluster with a signed bundle set takes
# the rule only through a signed publish, and a cell needs an approver for it.
readdress_fix() {
  case "$1" in
    cp) echo "Run: CELL=$2 mise run cell:hydrate && mise run bundle -- publish --target $2 --wait" ;;
    cell) echo "Run with POC_APPROVER set: CELL=$2 mise run cell:hydrate && mise run bundle -- publish --target $2 --wait" ;;
    *) echo "Run: mise run harness:readdress" ;;
  esac
}

# readdress_problems prints the problems of readdress_scan as a JSON array of {cluster, problem}. A read that fails gives one problem.
readdress_problems() {
  local scan err out role cl text fix
  err="$(mktemp)" || return 1
  if ! scan="$(readdress_scan 2>"$err")"; then
    jq -nc --arg e "$(tail -n 1 "$err")" '[{cluster: "management", problem: "the node addresses and the NetworkPolicies could not be read\(if $e != "" then ": " + $e else "" end). Run: mise run harness:readdress --check"}]'
    rm -f "$err"
    return 0
  fi
  rm -f "$err"
  out="$(jq -c '[.moved[] | {cluster, problem: "the node of \(.cluster) moved from \(.from) to \(.to). Run: mise run harness:readdress"}]
    + [.dns[]? | {cluster, problem: "the DNS ports of the node of \(.cluster) changed from \(.from) to \(.to), so the NetworkPolicy kube-system/coredns is stale. Run: mise run harness:readdress"}]' <<<"$scan")"
  while IFS=$'\t' read -r role cl text; do
    [[ -n "$cl" ]] || continue
    fix="$(readdress_fix "$role" "$cl")"
    out="$(jq -c --arg c "$cl" --arg p "$text. $fix" '. + [{cluster: $c, problem: $p}]' <<<"$out")"
  done < <(jq -r '.stale[] | [.role, .cluster, "NetworkPolicy \(.namespace)/\(.policy) of \(.cluster) admits \(.address), which \(
      if .reason == "moved" then "was the node address of a cluster that moved" + (if .holder != null then " and is now held by " + .holder else "" end)
      elif .reason == "foreign" then "now belongs to \(.holder), a cluster with no components"
      else "no node holds" end)"] | @tsv' <<<"$scan")
  printf '%s\n' "$out"
}
