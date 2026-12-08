#!/usr/bin/env bash
# Render admission, a harness component in namespace kube-system. It holds the ValidatingAdmissionPolicies and bindings that
# `bundlectl admission` prints for the bundle role of the cluster, and the NetworkPolicies of default deny outside our
# namespaces:
#   - default-deny in default, kube-public, kube-node-lease, kube-system and local-path-storage.
#   - kube-system/coredns: flow N49 (every pod to CoreDNS on 53), N50 (CoreDNS to the Lima host resolver on 53), N51 (CoreDNS
#     to the API server) and N52 (the node addresses to CoreDNS on the probe ports 8080 and 8181). Port 9153 has no rule.
#   - local-path-storage/local-path-provisioner: flow N51 for the provisioner.
# The role comes from the topology (bundle_role_of). A cell env file has no SPIRE_CELL_SUBJECTS, so a render of role cell reads
# it from cells/$SPIRE_SERVER_CLUSTER.env. ADMISSION_WARN_ONLY=1 binds the policies with Warn.
# The N50 to N52 rules hold node /32 addresses, so harness:readdress renders this component again after a node moves.
# Inputs: CELL_NAME, and the cluster facts NODE_IPS, API_SERVER_IPS and API_SERVER_PORT.
set -euo pipefail
: "${CELL_NAME:?}" "${NODE_IPS:?}" "${API_SERVER_IPS:?}" "${API_SERVER_PORT:?}"

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
component=admission
host_resolver=192.168.5.2

die() { printf 'error: admission render: %s\n' "$*" >&2; exit 1; }

source "$root/components/lib/addresses.sh"
source "$root/components/lib/bundle-role.sh"

[[ "$API_SERVER_PORT" =~ ^[0-9]+$ ]] || die "API_SERVER_PORT '$API_SERVER_PORT' is not a port number"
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
  --argjson resolver "$(peers "$host_resolver")" --argjson dns "$dns_ports" '
  def deny($ns): {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "default-deny", namespace: $ns},
    spec: {podSelector: {}, policyTypes: ["Ingress", "Egress"]}};
  [("default", "kube-public", "kube-node-lease", "kube-system", "local-path-storage") | deny(.)]
  + [{apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "coredns", namespace: "kube-system"},
      spec: {podSelector: {matchLabels: {"k8s-app": "kube-dns"}}, policyTypes: ["Ingress", "Egress"],
        ingress: [
          {from: [{namespaceSelector: {}}], ports: $dns},
          {from: $nodes, ports: [{protocol: "TCP", port: 8080}, {protocol: "TCP", port: 8181}]}],
        egress: [
          {to: $resolver, ports: $dns},
          {to: $api, ports: [{protocol: "TCP", port: $apiport}]}]}},
     {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "local-path-provisioner", namespace: "local-path-storage"},
      spec: {podSelector: {matchLabels: {app: "local-path-provisioner"}}, policyTypes: ["Egress"],
        egress: [{to: $api, ports: [{protocol: "TCP", port: $apiport}]}]}}]' | yq -P '.[] | split_doc')"

{
  echo "$admission"
  echo "---"
  echo "$policies"
} | COMP="$component" yq 'select(.kind != null) | .metadata.labels["cell.poc.internal/harness"] = strenv(COMP)'
