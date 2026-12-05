# Finds NetworkPolicy rules that name a node address which no longer belongs to the cluster the rule was rendered for. Source it after scripts/lib.sh.
# It reads docker, kind and the NetworkPolicies of the clusters, and changes nothing.

# readdress_scan prints one JSON object:
#   moved    [{cluster, from, to}]: the node address of a cluster differs from NODE_IPS in build/<cluster>/facts.env
#   stale    [{cluster, namespace, policy, address, reason, holder}]: an ipBlock /32 of a cluster with components that names
#            - the old address of a moved cluster (reason moved),
#            - the address of a kind cluster that has no components, such as rogue (reason foreign), or
#            - an address on the kind network that no node and no registry mirror holds (reason unheld).
#            holder is the cluster that holds the address now, or null.
#   foreign  [{address, cluster}]: the stale addresses that another cluster holds now
# The reason unheld needs the address of the registry mirror, and it is skipped when docker does not answer for it.
# It returns 1 with the reason on standard error when a read fails.
readdress_scan() {
  local existing comps_json c ip out facts old addrs='{}' moved='[]' stale='[]' reg="" reg_known=false policies
  existing="$(existing_clusters)" || return 1
  comps_json="$(yq -o=json -I=0 '[.clusters[] | select(.components | length > 0) | .name]' "$ROOT/harness/topology.yaml")" || return 1
  for c in $existing; do
    ip="$(partition_peer_ip "$c-control-plane" 4)" || return 1
    [[ -n "$ip" ]] || continue
    addrs="$(jq -c --arg c "$c" --arg ip "$ip" '. + {($c): $ip}' <<<"$addrs")"
    facts="$BUILD_ROOT/$c/facts.env"
    [[ -f "$facts" ]] || continue
    old="$(source "$facts" && printf '%s' "${NODE_IPS:-}")" || { echo "error: could not read $facts" >&2; return 1; }
    [[ -z "$old" || "$old" == "$ip" ]] || moved="$(jq -c --arg c "$c" --arg f "$old" --arg t "$ip" '. + [{cluster: $c, from: $f, to: $t}]' <<<"$moved")"
  done
  if out="$(docker container inspect -f '{{with index .NetworkSettings.Networks "kind"}}{{.IPAddress}}{{end}}' registry-mirror 2>/dev/null)" && [[ "${out//[[:space:]]/}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    reg="${out//[[:space:]]/}" reg_known=true
  fi
  for c in $existing; do
    jq -e --arg c "$c" 'index($c) != null' >/dev/null <<<"$comps_json" || continue
    policies="$(kubectl --context "kind-$c" --request-timeout=20s get networkpolicy -A -o json)" || { echo "error: could not read the NetworkPolicies of $c" >&2; return 1; }
    stale="$(jq -c --arg c "$c" --argjson addrs "$addrs" --argjson comps "$comps_json" --argjson moved "$moved" --arg reg "$reg" --argjson regKnown "$reg_known" --argjson acc "$stale" '
      ($addrs | to_entries | map({key: .value, value: .key}) | from_entries) as $holder
      | ($moved | map({key: .from, value: .cluster}) | from_entries) as $was
      | ([$addrs[]] | map(split(".")[0:2] | join(".")) | unique) as $nets
      | $acc + [.items[]? | .metadata as $m
        | ([(.spec.ingress[]?.from[]?), (.spec.egress[]?.to[]?)] | map(.ipBlock.cidr? // empty | select(endswith("/32")) | rtrimstr("/32")) | unique[]) as $ip
        | ($holder[$ip] // null) as $h
        | (if $was[$ip] != null then "moved"
           elif $h != null and ($comps | index($h)) == null then "foreign"
           elif $h == null and $regKnown and $ip != $reg and ($nets | index($ip | split(".")[0:2] | join("."))) != null then "unheld"
           else null end) as $why
        | select($why != null)
        | {cluster: $c, namespace: $m.namespace, policy: $m.name, address: $ip, reason: $why, holder: $h}]' <<<"$policies")" || return 1
  done
  jq -nc --argjson moved "$moved" --argjson stale "$stale" '{moved: $moved, stale: $stale,
    foreign: ([$stale[] | select(.holder != null) | {address, cluster: .holder}] | unique)}'
}

# readdress_problems prints the problems of readdress_scan as a JSON array of {cluster, problem}. A read that fails gives an empty array.
readdress_problems() {
  local scan
  scan="$(readdress_scan 2>/dev/null)" || { echo '[]'; return 0; }
  jq -c '[.moved[] | {cluster, problem: "the node of \(.cluster) moved from \(.from) to \(.to). Run: mise run harness:readdress"}]
    + [.stale[] | {cluster, problem: "NetworkPolicy \(.namespace)/\(.policy) of \(.cluster) admits \(.address), which \(
      if .reason == "moved" then "was the node address of a cluster that moved" + (if .holder != null then " and is now held by " + .holder else "" end)
      elif .reason == "foreign" then "now belongs to \(.holder), a cluster with no components"
      else "no node holds" end). Run: mise run harness:readdress"}]' <<<"$scan"
}
