#!/usr/bin/env bash
# Render envd, the environment executor of dev-cp, a harness component in namespace envd-system.
#
# The bundle holds Namespace envd-system, ServiceAccount envd, Deployment envd with the k8s_psat SPIRE
# agent sidecar, ConfigMaps peer-root, mgmt-spec-key, operator-key and (with a recovery genesis) recovery-pin, Role and RoleBinding envd-revocations, the objects of
# the sidecar, the
# NetworkPolicies default-deny, allow-dns and envd (flows N30, N31, N35, N39, N8, N11 and N23), and Role
# and RoleBinding envd-records in spire-system. The Role lets envd write ConfigMap
# spire-system/cell-records and read ConfigMap spire-system/attest-hints, and nothing else. Every object
# carries the harness label of the component. The step flags name ConfigMaps cell-steps and step-status in
# cell-controller-system. The cell controller render holds the Role envd-steps for them, and its component comes
# first in the topology.
#
# envd applies the signed bundle sets of dev-cp, so the bundle also holds Role envd-argocd in argocd (it may patch root
# and the Applications of the components of role cp, from components/lib/bundle-apps.sh), ClusterRole and binding
# envd-netpol-read, Role and RoleBinding envd-bundle-state, the egress rules of flows N48 (the registry mirror) and
# N46 (the bundle store), and the guard bundles-spare-harness (components/lib/bundle-guard.sh, role cp).
#
# The bundle also holds the harness plane policies of role cp. Each one admits a plane flow for every pod of its
# namespace, so a bundle cannot move a pod out of the policy by a label:
#   - cell-system/plane-envd-store: envd to the bundle store, TCP 5000 (flow N46).
#   - spire-system/plane-envd: envd to the SPIRE server, on the port of spire_api_port (components/lib/spire-api-port.sh):
#     8082, the attest gate, with a live cell, and 8081 with none. The egress rule of envd to the server uses the same port.
#   - spire-system/plane-workloads: the other local plane workloads of SPIRE_LOCAL_WORKLOADS (the pods of each service
#     account) to the SPIRE server, on that port.
#   - spire-system/plane-cells: the node address of each live cell to the SPIRE server, on that port.
#   - relay-system/plane-cells: the node address of each live cell to the relay routes, TCP on each container port of
#     RELAY_VIEW_ROUTES and RELAY_TELEMETRY_ROUTES.
#   - relay-system/plane-upstream: the relay to the node of RELAY_TARGET, TCP on each target port of those routes.
# A live cell is a cluster of SPIRE_AGENT_CELLS whose node has an address (live_cells in components/lib/live-cells.sh). With
# no live cell, both plane-cells policies are absent. A live cell whose facts do not read stops the render, because a cell
# that the render left out would lose its place in the admit lists.
#
# The render reads these facts from outside the cluster, so the harness runs it after the waves:
#   - the node address of the management cluster, from the host service. The envd arguments and the
#     egress rule of flow N30 hold it, with the API node port of mgmtd.
#   - the root of the management trust domain, from the live SPIRE server of management, as
#     ConfigMap peer-root.
#   - the public signing key of mgmtd, from ConfigMap mgmt-signing-pub in management, as ConfigMap
#     mgmt-spec-key. The SPIRE server of this cluster pins the same key.
#   - the operator keys, from ConfigMap mgmt-system/operator-pub in management, as key keys.pub of ConfigMap operator-key,
#     one key on each line. The pin guard operator_pub_keys (components/lib/operator-key.sh) refuses a change of a live pin
#     unless OPERATOR_KEY_ACCEPT_CHANGE=1, and stops the render while operator-pub is absent. The cell gateway and the
#     SPIRE server of this cluster pin the same keys.
#   - the recovery genesis, the version 1.1 recovery set of key recovery.json of ConfigMap keysets in management, or the 1.1 link of
#     build/keysets/recovery.chain.json when the chain holds the newest set too. The keys of the newest set must equal build/recovery/keys.env.
#     The render prints it as key recovery.json of ConfigMap recovery-pin and passes
#     --recovery-pin to envd. While management holds no genesis, the render logs one line and passes no flag.
#   - the current recovery set, key recovery.json of ConfigMap keysets in management, when it is above the genesis. Its keys equal
#     build/recovery/keys.env, as the render checks for the genesis. The render prints it as key current.json of ConfigMap recovery-pin
#     and passes --recovery-current. envd starts from it while its own store holds no recovery set or one that does not chain.
#   - the root of the environment trust domain, from the live SPIRE server of this cluster, for the
#     trust bundle of the sidecar.
#   - the address of the registry mirror on the kind network, from the host service (facts --registry). envd reads the
#     signed bundle sets from it (flow N48), and the policy of envd admits only that address on port 5000.
#   - the node address of each live cell, from the host service.
#   - the envd image that `mise run images` built, by digest.
# The pod template carries the SHA-256 of the peer root, of the key and of the recovery pins, so a change restarts the pod. envd reads the operator
# keys again on each use.
# mgmtd and the cell gateway refuse a member of an envd report that they do not know. A new envd that holds a local
# revocation entry reports it, so roll mgmtd and the cell gateway before envd each time.
# Inputs: POC_ENV, SPIRE_TRUST_DOMAIN, RELAY_TARGET, SPIRE_AGENT_CELLS, RELAY_VIEW_ROUTES and RELAY_TELEMETRY_ROUTES from the
# cell settings, and the cluster facts from build/<cluster>/facts.env.
set -euo pipefail
: "${CELL_NAME:?}" "${POC_ENV:?}" "${SPIRE_TRUST_DOMAIN:?}" "${RELAY_TARGET:?}"
: "${SPIRE_AGENT_CELLS:?}" "${RELAY_VIEW_ROUTES:?}" "${RELAY_TELEMETRY_ROUTES:?}" "${SPIRE_LOCAL_WORKLOADS:?}"
: "${NODE_IPS:?}" "${API_SERVER_IPS:?}" "${API_SERVER_PORT:?}" "${API_SERVICE_IP:?}" "${DNS_SERVICE_IP:?}"

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
namespace=envd-system
component=envd
mgmt_td=mgmt.poc.internal
api_port=31446

die() { printf 'error: envd render: %s\n' "$*" >&2; exit 1; }

source "$root/scripts/ko-image.sh"
source "$root/components/lib/addresses.sh"
source "$root/components/lib/peer-root.sh"
source "$root/components/lib/mgmt-key.sh"
source "$root/components/lib/keysets.sh"
source "$root/components/lib/operator-key.sh"
source "$root/components/lib/spire-sidecar.sh"
source "$root/components/lib/live-cells.sh"
source "$root/components/lib/spire-api-port.sh"
source "$root/components/lib/bundle-apps.sh"
guard="$root/components/lib/bundle-guard.sh"

[[ "$POC_ENV" =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]] || die "POC_ENV '$POC_ENV' is not a short DNS label"
[[ "$SPIRE_TRUST_DOMAIN" == dev.env.poc.internal ]] || die "SPIRE_TRUST_DOMAIN '$SPIRE_TRUST_DOMAIN' is not dev.env.poc.internal, the domain of the envd ID"
ipv4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
[[ "$DNS_SERVICE_IP" =~ $ipv4 && "$API_SERVICE_IP" =~ $ipv4 ]] || die "DNS_SERVICE_IP or API_SERVICE_IP is not an IPv4 address"
[[ "$API_SERVER_PORT" =~ ^[0-9]+$ ]] || die "API_SERVER_PORT '$API_SERVER_PORT' is not a port number"
node_ips="$(ipv4_list NODE_IPS)" || exit 1
api_ips="$(ipv4_list API_SERVER_IPS)" || exit 1

if ! facts="$(cd "$root" && mise run hostsvc -- facts --cluster "$RELAY_TARGET" 2>/dev/null)"; then
  die "no host service facts for $RELAY_TARGET: ${facts:-no output}. Run: CELL=$RELAY_TARGET mise run cell:up"
fi
mgmt_ip="$(jq -r '.nodeIP // ""' <<<"$facts")"
[[ "$mgmt_ip" =~ $ipv4 ]] || die "node address of $RELAY_TARGET is '$mgmt_ip', not an IPv4 address"

if ! registry="$(cd "$root" && mise run hostsvc -- facts --registry 2>/dev/null)"; then
  die "no registry mirror address from the host service: ${registry:-no output}. Run: mise run harness:status"
fi
registry_ip="$(jq -r '.address // ""' <<<"$registry")"
registry_port="$(jq -r '.port // 0' <<<"$registry")"
[[ "$registry_ip" =~ $ipv4 ]] || die "no registry mirror address: the address of the mirror is '$registry_ip', not an IPv4 address"
[[ "$registry_port" == 5000 ]] || die "the registry mirror port is '$registry_port', and the NetworkPolicy of envd admits port 5000"

# The live cells of the catalog, with the node address of each.
read -r -a catalog <<<"$SPIRE_AGENT_CELLS"
((${#catalog[@]} > 0)) || die "SPIRE_AGENT_CELLS names no cell, so no cell could reach the SPIRE server or the relay"
for cell in "${catalog[@]}"; do
  [[ "$cell" != "$RELAY_TARGET" ]] || die "SPIRE_AGENT_CELLS names the relay target $RELAY_TARGET"
done
live_all="$(live_cells)" || die "could not list the live cells"
spire_port="$(spire_api_port)" || die "could not list the live cells"
cell_ips=()
for cell in $live_all; do
  [[ " ${catalog[*]} " == *" $cell "* ]] || continue
  if ! cell_facts="$(cd "$root" && mise run hostsvc -- facts --cluster "$cell" 2>/dev/null)"; then
    die "no host service facts for the live cell $cell: ${cell_facts:-no output}. Read them: mise run hostsvc -- facts --cluster $cell"
  fi
  cell_ip="$(jq -r '.nodeIP // ""' <<<"$cell_facts")"
  [[ "$cell_ip" =~ $ipv4 ]] || die "node address of $cell is '$cell_ip', not an IPv4 address"
  cell_ips+=("$cell_ip")
done

# The routes of the relay. A route is <node port>:<container port>=<target node port>. The cells reach the container ports, and
# the relay reaches the target ports of RELAY_TARGET. The node ports and container ports are unique across both lists.
route_ports='[]' target_ports='[]'
seen_node=" " seen_container=" "
for list in RELAY_VIEW_ROUTES RELAY_TELEMETRY_ROUTES; do
  read -r -a routes <<<"${!list}"
  ((${#routes[@]} > 0)) || die "${list} has no route"
  for route in "${routes[@]}"; do
    [[ "$route" =~ ^([0-9]{5}):([0-9]{1,5})=([0-9]{5})$ ]] || die "route '$route' of $list is not <node port>:<container port>=<target node port>"
    node="${BASH_REMATCH[1]}" container="${BASH_REMATCH[2]}" target="${BASH_REMATCH[3]}"
    ((container >= 1024 && container <= 65535 && container != 8080)) || die "route '$route' of $list has the container port $container, want 1024 to 65535 and not the health port 8080"
    [[ "$seen_node" != *" $node "* && "$seen_container" != *" $container "* ]] || die "route '$route' of $list repeats a node port or a container port"
    seen_node+="$node " seen_container+="$container "
    route_ports="$(jq -c --argjson p "$container" '. + [{protocol: "TCP", port: $p}]' <<<"$route_ports")"
    target_ports="$(jq -c --argjson p "$target" 'if any(.[]; .port == $p) then . else . + [{protocol: "TCP", port: $p}] end' <<<"$target_ports")"
  done
done

# The local plane workloads other than envd, as peers: each is <spiffe path>=<namespace>/<service account>, and its pods carry
# the label app.kubernetes.io/name=<service account>.
workload_peers='[]'
read -r -a local_workloads <<<"$SPIRE_LOCAL_WORKLOADS"
for w in "${local_workloads[@]}"; do
  [[ "$w" =~ ^[a-z0-9-]+(/[a-z0-9-]+)*=([a-z0-9-]+)/([a-z0-9-]+)$ ]] || die "SPIRE_LOCAL_WORKLOADS entry '$w' is not <spiffe path>=<namespace>/<service account>"
  [[ "${BASH_REMATCH[2]}/${BASH_REMATCH[3]}" != envd-system/envd ]] || continue
  workload_peers="$(jq -c --arg ns "${BASH_REMATCH[2]}" --arg sa "${BASH_REMATCH[3]}" '. + [{
    namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": $ns}},
    podSelector: {matchLabels: {"app.kubernetes.io/name": $sa}}}]' <<<"$workload_peers")"
done

peer_root="$(peer_root_configmap peer-root "$namespace" "$RELAY_TARGET" "$mgmt_td")" || exit 1
peer_sum="$(yq -r '.metadata.annotations["poc.internal/peer-root-sha256"]' <<<"$peer_root")"
[[ "$peer_sum" =~ ^[0-9a-f]{64}$ ]] || die "the peer root has no checksum"
spec_pub="$(mgmt_signing_pub)" || exit 1
spec_sum="$(printf '%s' "$spec_pub" | sha256)"
spec_key="$(NS="$namespace" PUB="$spec_pub" SUM="$spec_sum" yq -n '
  .apiVersion = "v1" | .kind = "ConfigMap" | .metadata.name = "mgmt-spec-key" | .metadata.namespace = strenv(NS)
  | .metadata.annotations["poc.internal/spec-key-sha256"] = strenv(SUM)
  | .data["spec.pub"] = strenv(PUB)')"
operator_keys="$(operator_pub_keys "$CELL_NAME")" || exit 1
operator_key="$(NS="$namespace" KEYS="$operator_keys" yq -n '
  .apiVersion = "v1" | .kind = "ConfigMap" | .metadata.name = "operator-key" | .metadata.namespace = strenv(NS)
  | .data["keys.pub"] = strenv(KEYS) + "\n" | .data["keys.pub"] style="literal"')"
mgmt_keysets_load || exit 1
mgmt_recovery_genesis "$POC_ENV" || exit 1
recovery_pin="" recovery_current=""
if [[ -n "$RECOVERY_GENESIS" ]]; then
  recovery_pin="$(NS="$namespace" PIN="$RECOVERY_GENESIS" yq -n '
    .apiVersion = "v1" | .kind = "ConfigMap" | .metadata.name = "recovery-pin" | .metadata.namespace = strenv(NS)
    | .data["recovery.json"] = strenv(PIN)')"
  if [[ "$KEYSET_PIN" != "$RECOVERY_GENESIS" ]]; then
    recovery_current="$KEYSET_PIN"
    recovery_pin="$(CUR="$recovery_current" yq '.data["current.json"] = strenv(CUR)' <<<"$recovery_pin")"
  fi
elif [[ -n "$KEYSET_SKIP" ]]; then
  printf 'envd render: %s, so envd gets no recovery pin. The owner creates the recovery keys with: mise run recovery:create-key\n' "$KEYSET_SKIP" >&2
else
  printf 'envd render: management holds no recovery genesis (the version 1.1 recovery set), so envd gets no recovery pin. The owner creates the key sets with: mise run keysets -- init\n' >&2
fi
pin_sum=none
[[ -z "$recovery_pin" ]] || pin_sum="$(printf '%s\n%s' "$RECOVERY_GENESIS" "$recovery_current" | sha256)"
own_bundle="$(peer_root_pem "$CELL_NAME" "$SPIRE_TRUST_DOMAIN")" || exit 1
envd_image="$(ko_image envd)" || die "no envd image"

argo_apps="$(bundle_argo_apps cp)" || die "no Applications of role cp in the allow list"
manifests="$(sed -e "s|@ENVD_IMAGE@|$envd_image|" -e "s|@PEER_ROOT_SHA256@|$peer_sum|" -e "s|@SPEC_KEY_SHA256@|$spec_sum|" -e "s|@RECOVERY_PIN_SHA256@|$pin_sum|" \
  -e "s|@UPSTREAM@|$mgmt_ip:$api_port|" -e "s|@CLUSTER@|$CELL_NAME|" -e "s|@REGISTRY_ADDRESS@|$registry_ip:$registry_port|" -e "s|@MGMT_TRUST_DOMAIN@|$mgmt_td|g" -e "s|@POC_ENV@|$POC_ENV|" -e "s|@POC_TRUST_DOMAIN@|$SPIRE_TRUST_DOMAIN|g" "$here/manifests.yaml" \
  | APPS="$argo_apps" yq '(select(.kind == "Role" and .metadata.name == "envd-argocd") | .rules[] | select(.resourceNames == "@ARGOCD_APPS@")
    | .resourceNames) = (env(APPS) | ... style="flow")')"
grep -q '@[A-Z_]*@' <<<"$manifests" && die "the manifests keep a token that the render does not replace"

if [[ -n "$recovery_pin" ]]; then
  has_current=0
  [[ -z "$recovery_current" ]] || has_current=1
  manifests="$(HAS_CURRENT="$has_current" yq '
    (select(.kind == "Deployment") | .spec.template.spec.containers[] | select(.name == "envd")) |= (
      .args += ["--recovery-pin=/run/envd/recovery-pin/recovery.json"]
      | (if env(HAS_CURRENT) == "1" then .args += ["--recovery-current=/run/envd/recovery-pin/current.json"] else . end)
      | .volumeMounts += [{"name": "recovery-pin", "mountPath": "/run/envd/recovery-pin", "readOnly": true}])
    | (select(.kind == "Deployment") | .spec.template.spec.volumes) += [{"name": "recovery-pin", "configMap": {"name": "recovery-pin"}}]' <<<"$manifests")"
fi

deployment="$(yq 'select(.kind == "Deployment")' <<<"$manifests" \
  | SPIRE_SIDECAR_SERVER_ADDRESS=spire-server.spire-system.svc.cluster.local SPIRE_SIDECAR_SERVER_PORT=8081 \
    SPIRE_SIDECAR_TRUST_DOMAIN="$SPIRE_TRUST_DOMAIN" SPIRE_SIDECAR_BUNDLE="$own_bundle" SPIRE_SIDECAR_CLUSTER="$CELL_NAME" \
    spire_sidecar envd k8s_psat)" || die "the SPIRE sidecar of envd failed"

# The envd policy. Flow N30 reaches the API node port of mgmtd. Flow N31 reaches the API server for
# ConfigMap cell-records: its node address, and the ClusterIP of its Service on 443. Flow N39 reaches the cell
# gateway on 8452. Flow N35 is allow-dns, which the namespace has apart from this policy. Flow N8 reaches the
# SPIRE server for the sidecar, and N11 the collector. Flow N23 admits the node addresses on the health
# port for the kubelet probes. Flow N48 reaches the registry mirror on 5000, and flow N46 the bundle store on 5000.
peers() { for ip in "$@"; do printf '{"ipBlock":{"cidr":"%s/32"}}\n' "$ip"; done | jq -cs .; }
policy="$(jq -n --arg ns "$namespace" --argjson mgmt "$(peers "$mgmt_ip")" --argjson mgmtport "$api_port" \
  --argjson api "$(peers $api_ips)" --argjson apiport "$API_SERVER_PORT" --argjson apisvc "$(peers "$API_SERVICE_IP")" \
  --argjson nodes "$(peers $node_ips)" --argjson mirror "$(peers "$registry_ip")" --argjson spire "$spire_port" '
  {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: "envd", namespace: $ns},
   spec: {podSelector: {matchLabels: {"app.kubernetes.io/name": "envd"}}, policyTypes: ["Ingress", "Egress"],
     ingress: [{from: $nodes, ports: [{protocol: "TCP", port: 8080}]}],
     egress: [
       {to: $mgmt, ports: [{protocol: "TCP", port: $mgmtport}]},
       {to: $api, ports: [{protocol: "TCP", port: $apiport}]},
       {to: $apisvc, ports: [{protocol: "TCP", port: 443}]},
       {to: [{namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "spire-system"}},
              podSelector: {matchLabels: {"app.kubernetes.io/name": "spire-server"}}}],
        ports: [{protocol: "TCP", port: $spire}]},
       {to: [{namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "gateway-system"}},
              podSelector: {matchLabels: {"app.kubernetes.io/name": "cell-gateway"}}}],
        ports: [{protocol: "TCP", port: 8452}]},
       {to: [{namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "observability-system"}},
              podSelector: {matchLabels: {"app.kubernetes.io/name": "otel-collector"}}}],
        ports: [{protocol: "TCP", port: 4317}]},
       {to: $mirror, ports: [{protocol: "TCP", port: 5000}]},
       {to: [{namespaceSelector: {matchLabels: {"kubernetes.io/metadata.name": "cell-system"}},
              podSelector: {matchLabels: {"app.kubernetes.io/name": "bundle-store"}}}],
        ports: [{protocol: "TCP", port: 5000}]}]}}' | yq -P '.')"

# The harness plane policies of role cp. Each selects every pod of its namespace. The ports and peers are the ones that the
# rules of the SPIRE server and relay bundles held before these policies took the flows.
envd_peer='{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"envd-system"}},"podSelector":{"matchLabels":{"app.kubernetes.io/name":"envd"}}}'
planes="$(jq -n --argjson envd "[$envd_peer]" --argjson cells "$(peers ${cell_ips[@]+"${cell_ips[@]}"})" --argjson routes "$route_ports" \
  --argjson mgmt "$(peers "$mgmt_ip")" --argjson targets "$target_ports" --argjson workloads "$workload_peers" --argjson spire "$spire_port" '
  def plane($ns; $name; $types; $rules):
    {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy", metadata: {name: $name, namespace: $ns},
     spec: ({podSelector: {}, policyTypes: $types} + (if $types == ["Ingress"] then {ingress: $rules} else {egress: $rules} end))};
  [plane("cell-system"; "plane-envd-store"; ["Ingress"]; [{from: $envd, ports: [{protocol: "TCP", port: 5000}]}]),
   plane("spire-system"; "plane-envd"; ["Ingress"]; [{from: $envd, ports: [{protocol: "TCP", port: $spire}]}]),
   (if ($workloads | length) > 0 then
     plane("spire-system"; "plane-workloads"; ["Ingress"]; [{from: $workloads, ports: [{protocol: "TCP", port: $spire}]}])
   else empty end),
   (if ($cells | length) > 0 then
     plane("spire-system"; "plane-cells"; ["Ingress"]; [{from: $cells, ports: [{protocol: "TCP", port: $spire}]}]),
     plane("relay-system"; "plane-cells"; ["Ingress"]; [{from: $cells, ports: $routes}])
   else empty end),
   plane("relay-system"; "plane-upstream"; ["Egress"]; [{to: $mgmt, ports: $targets}])]' | yq -P '.[] | split_doc')"

guards="$("$guard" cp)" || die "the bundle guard failed"

dns="$(cat <<EOF2
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny
  namespace: $namespace
spec:
  podSelector: {}
  policyTypes: [Ingress, Egress]
---
# Flow N35: every pod of the namespace resolves names through the cluster DNS.
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: $namespace
spec:
  podSelector: {}
  policyTypes: [Egress]
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
        - ipBlock:
            cidr: $DNS_SERVICE_IP/32
      ports:
        - protocol: UDP
          port: 53
        - protocol: TCP
          port: 53
EOF2
)"

# Every object carries the harness label of the component, and the pod template too, so cell:verify
# can tie each pod of the plane ServiceAccount to its workload.
{
  yq 'select(.kind != "Deployment")' <<<"$manifests"
  echo "---"
  echo "$deployment"
  echo "---"
  echo "$peer_root"
  echo "---"
  echo "$spec_key"
  echo "---"
  echo "$operator_key"
  echo "---"
  if [[ -n "$recovery_pin" ]]; then
    echo "$recovery_pin"
    echo "---"
  fi
  echo "$policy"
  echo "---"
  echo "$dns"
  echo "---"
  echo "$planes"
  echo "---"
  echo "$guards"
} | COMP="$component" yq 'select(.kind != null)
    | .metadata.labels["cell.poc.internal/harness"] = strenv(COMP)
    | with(select(.spec.template.metadata != null); .spec.template.metadata.labels["cell.poc.internal/harness"] = strenv(COMP))'
