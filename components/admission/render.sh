#!/usr/bin/env bash
# Render admission, a harness component in namespace kube-system. It holds the ValidatingAdmissionPolicies and bindings that
# `bundlectl admission` prints for the bundle role of the cluster, and the NetworkPolicies of default deny outside our
# namespaces:
#   - default-deny in default, kube-public, kube-node-lease, kube-system and local-path-storage.
#   - kube-system/coredns: flow N49 (every pod to CoreDNS on 53), N50 (CoreDNS to the Lima host resolver 192.168.5.2 on 53, and to
#     the Docker DNS forward of the node on 127.0.0.11, where the node DNATs 192.168.5.2 before the policy engine sees the packet),
#     N51 (CoreDNS to the API server) and N52 (the node addresses to CoreDNS on the probe ports 8080 and 8181). Port 9153 has no rule.
#   - local-path-storage/local-path-provisioner: flow N51 for the provisioner.
# The role comes from the topology (bundle_role_of). A cell env file has no SPIRE_CELL_SUBJECTS, so a render of role cell reads
# it from cells/$SPIRE_SERVER_CLUSTER.env. ADMISSION_WARN_ONLY=1 binds the policies with Warn.
# The N51 and N52 rules hold node /32 addresses, and the second N50 rule holds the DNS ports of the node, which change at each start of
# the node container. So harness:readdress renders this component again after either changes.
# Inputs: CELL_NAME, and the cluster facts NODE_IPS, API_SERVER_IPS, API_SERVER_PORT, NODE_DNS_UDP_PORT and NODE_DNS_TCP_PORT.
set -euo pipefail
: "${CELL_NAME:?}" "${NODE_IPS:?}" "${API_SERVER_IPS:?}" "${API_SERVER_PORT:?}"

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
component=admission
host_resolver=192.168.5.2
docker_dns=127.0.0.11

die() { printf 'error: admission render: %s\n' "$*" >&2; exit 1; }

source "$root/components/lib/addresses.sh"
source "$root/components/lib/bundle-role.sh"

for port in NODE_DNS_UDP_PORT NODE_DNS_TCP_PORT; do
  [[ -n "${!port:-}" ]] || die "$port is not set in build/$CELL_NAME/facts.env. Run: CELL=$CELL_NAME mise run cell:up, which writes it"
done
for port in API_SERVER_PORT NODE_DNS_UDP_PORT NODE_DNS_TCP_PORT; do
  [[ "${!port}" =~ ^[0-9]+$ ]] && ((${!port} >= 1 && ${!port} <= 65535)) || die "$port '${!port}' is not a port number"
done
node_ips="$(ipv4_list NODE_IPS)" || exit 1
api_ips="$(ipv4_list API_SERVER_IPS)" || exit 1
role="$(bundle_role_of "$CELL_NAME")" || exit 1

if [[ "$role" == cell ]]; then
  : "${SPIRE_SERVER_CLUSTER:?}"
  [[ -f "$root/cells/$SPIRE_SERVER_CLUSTER.env" ]] || die "no cell settings cells/$SPIRE_SERVER_CLUSTER.env for SPIRE_SERVER_CLUSTER"
  SPIRE_CELL_SUBJECTS="$(set -a; source "$root/cells/$SPIRE_SERVER_CLUSTER.env"; echo "${SPIRE_CELL_SUBJECTS:-}")"
  [[ -n "$SPIRE_CELL_SUBJECTS" ]] || die "cells/$SPIRE_SERVER_CLUSTER.env names no SPIRE_CELL_SUBJECTS"
  export SPIRE_CELL_SUBJECTS
fi

warn=()
[[ "${ADMISSION_WARN_ONLY:-}" != 1 ]] || warn=(--warn-only)
admission="$(cd "$root" && mise run bundlectl -- admission --role "$role" --cluster "$CELL_NAME" ${warn[@]+"${warn[@]}"})" \
  || die "bundlectl admission --role $role failed"
[[ -n "$admission" ]] || die "bundlectl printed no object for role $role"

peers() { for ip in "$@"; do printf '{"ipBlock":{"cidr":"%s/32"}}\n' "$ip"; done | jq -cs .; }
dns_ports='[{"protocol":"UDP","port":53},{"protocol":"TCP","port":53}]'
policies="$(jq -n --argjson nodes "$(peers $node_ips)" --argjson api "$(peers $api_ips)" --argjson apiport "$API_SERVER_PORT" \
  --argjson resolver "$(peers "$host_resolver")" --argjson forward "$(peers "$docker_dns")" --argjson dns "$dns_ports" \
  --argjson fwdports "[{\"protocol\":\"UDP\",\"port\":$NODE_DNS_UDP_PORT},{\"protocol\":\"TCP\",\"port\":$NODE_DNS_TCP_PORT}]" '
  def deny($ns; $sel): {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "default-deny", namespace: $ns},
    spec: {podSelector: $sel, policyTypes: ["Ingress", "Egress"]}};
  [("default", "kube-public", "kube-node-lease", "local-path-storage") | deny(.; {})]
  + [deny("kube-system"; {matchExpressions: [{key: "tier", operator: "DoesNotExist"}, {key: "k8s-app", operator: "NotIn", values: ["kube-proxy"]}]})]
  + [{apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "coredns", namespace: "kube-system"},
      spec: {podSelector: {matchLabels: {"k8s-app": "kube-dns"}}, policyTypes: ["Ingress", "Egress"],
        ingress: [
          {from: [{namespaceSelector: {}}], ports: $dns},
          {from: $nodes, ports: [{protocol: "TCP", port: 8080}, {protocol: "TCP", port: 8181}]}],
        egress: [
          {to: $resolver, ports: $dns},
          {to: $forward, ports: $fwdports},
          {to: $api, ports: [{protocol: "TCP", port: $apiport}]}]}},
     {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "local-path-provisioner", namespace: "local-path-storage"},
      spec: {podSelector: {matchLabels: {app: "local-path-provisioner"}}, policyTypes: ["Egress"],
        egress: [{to: $api, ports: [{protocol: "TCP", port: $apiport}]}]}}]' | yq -P '.[] | split_doc')"

{
  echo "$admission"
  echo "---"
  echo "$policies"
} | COMP="$component" yq 'select(.kind != null) | .metadata.labels["cell.poc.internal/harness"] = strenv(COMP)'
