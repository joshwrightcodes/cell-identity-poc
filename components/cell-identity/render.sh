#!/usr/bin/env bash
# Render celld and its SPIRE agent sidecar for one cell.
#
# The render reads three facts from outside the cell:
#   - the node address of SPIRE_SERVER_CLUSTER, from the host service. The agent connects to it,
#     and the NetworkPolicy allows only that address on the SPIRE node port.
#   - the trust bundle of the SPIRE server, from the server in SPIRE_SERVER_CLUSTER, through
#     components/lib/peer-root.sh. It becomes ConfigMap spire-trust-bundle. The bundle holds only
#     public certificates.
#   - the public signing key of mgmtd, from ConfigMap mgmt-signing-pub in management, as ConfigMap
#     mgmt-op-key (key op.pub), and, while mgmtd has a staged key, the staged key next.pub as key op.next.pub
#     (components/lib/mgmt-key.sh checks it against `mgmt -- status`). celld trusts an operation only when one of these keys signed it. celld dials the
#     stream port 30450 and the bind port 30451 of the cell gateway on the node of SPIRE_SERVER_CLUSTER.
#     The pod template carries the SHA-256 of the trust bundle and of the key, so a change restarts the pod. celld loads the
#     operation keys at start, and the SPIRE agent sidecar reads the trust bundle at start.
#   - the address of the registry mirror on the kind network, from the host service (facts --registry). celld reads the
#     signed bundle sets from it (flow N45), and the NetworkPolicy of celld admits only that address on port 5000.
#   - the plugin and celld images that `mise run images` built on this Mac, pinned by the digests
#     in build/images.env. The agent config carries the SHA-256 of the plugin binary, so the agent
#     checks the binary before it runs it.
#   - the approver directory of mgmtd, from key directory.json of ConfigMap approvers in management. The render checks the
#     signature of mgmtd and prints the bytes as ConfigMap approvers-pin. celld mounts it with optional: true.
#     celld reads it only at start, so the pod template carries the SHA-256 of the bytes, and a new directory restarts the pod.
#     The render prints the ConfigMap before the Deployment, so the first pod finds the file. Before mgmtd holds a directory,
#     the render prints no ConfigMap, logs one line, and the checksum is absent.
#   - the key sets of mgmtd, from keys recovery.json, mgmt-keys.json and env-roots.json of ConfigMap keysets in management. The render
#     prints the bytes of each key that holds a key set of this env as ConfigMap keysets-pin, and logs one line for each class that
#     has none. The recovery pin must hold the keys of build/recovery/keys.env, in order, and is left out while that file is absent. Before
#     the cell holds an env-roots set, the env-roots pin must hold the roots of the live bundle. celld mounts it with optional: true and takes each pin only at start, so the pod template carries a checksum.
#   - the held env-roots set of the cell, from ConfigMap cell-ops-system/keyset-state. While the cell holds one, its PEM is the trust
#     bundle of the SPIRE agent sidecar, else the live bundle is. celld writes the held set into the four trust bundle ConfigMaps of the
#     cell and restarts their owners, so Role celld-trust-bundle gives it get and update on its own bundle and patch on its own Deployment.
# components/lib/bundle-guard.sh adds the harness guard and the app limits of role cell, and components/lib/bundle-apps.sh
# names the Applications that Role celld-argocd lets celld patch.
# components/lib/spire-sidecar.sh adds the agent to the celld Deployment, with the M2 names of its
# ConfigMaps and socket volume, so the deployed pod stays the same.
# Inputs: SPIRE_SERVER_CLUSTER from cells/<cluster>.env, POC_ENV from cells/common.env, and the
# cluster facts from build/facts.env.
set -euo pipefail
: "${CELL_NAME:?}" "${SPIRE_SERVER_CLUSTER:?}" "${POC_ENV:?}" "${API_SERVER_IPS:?}" "${API_SERVER_PORT:?}" "${API_SERVICE_IP:?}" "${DNS_SERVICE_IP:?}"

here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
trust_domain=dev.env.poc.internal

die() { printf 'error: cell-identity render: %s\n' "$*" >&2; exit 1; }

source "$root/scripts/ko-image.sh"
source "$root/components/lib/peer-root.sh"
source "$root/components/lib/spire-sidecar.sh"
source "$root/components/lib/addresses.sh"
source "$root/components/lib/mgmt-key.sh"
source "$root/components/lib/bundle-apps.sh"
source "$root/components/lib/keysets.sh"
guard="$root/components/lib/bundle-guard.sh"

celld_image="$(ko_image celld)" || die "no celld image"

ipv4='^([0-9]{1,3}\.){3}[0-9]{1,3}$'
if ! facts="$(cd "$root" && mise run hostsvc -- facts --cluster "$SPIRE_SERVER_CLUSTER" 2>/dev/null)"; then
  die "no host service facts for $SPIRE_SERVER_CLUSTER: ${facts:-no output}"
fi
server_ip="$(jq -r '.nodeIP // ""' <<<"$facts")"
[[ "$server_ip" =~ $ipv4 ]] || die "node address of $SPIRE_SERVER_CLUSTER is '$server_ip', not an IPv4 address"

if ! registry="$(cd "$root" && mise run hostsvc -- facts --registry 2>/dev/null)"; then
  die "no registry mirror address from the host service: ${registry:-no output}. Run: mise run harness:status"
fi
registry_ip="$(jq -r '.address // ""' <<<"$registry")"
registry_port="$(jq -r '.port // 0' <<<"$registry")"
[[ "$registry_ip" =~ $ipv4 ]] || die "no registry mirror address: the address of the mirror is '$registry_ip', not an IPv4 address"
[[ "$registry_port" == 5000 ]] || die "the registry mirror port is '$registry_port', and the NetworkPolicy of celld admits port 5000"

cell_trust_bundle "$CELL_NAME" "$SPIRE_SERVER_CLUSTER" "$trust_domain" || exit 1
bundle="$CELL_TRUST_BUNDLE"
bundle_sum="$(printf '%s' "$bundle" | sha256)"
op_pub="$(mgmt_signing_pub)" || exit 1
next_pub="$(mgmt_signing_next_pub)" || exit 1
# The checksum covers the staged key too, so the stage pass and the later passes of a rotation each restart celld.
op_sum="$(printf '%s' "$op_pub${next_pub:+$'\n'$next_pub}" | sha256)"
op_key="$(PUB="$op_pub" NEXT="$next_pub" SUM="$op_sum" yq -n '
  .apiVersion = "v1" | .kind = "ConfigMap" | .metadata.name = "mgmt-op-key" | .metadata.namespace = "cell-identity-system"
  | .metadata.annotations["poc.internal/op-key-sha256"] = strenv(SUM)
  | .data["op.pub"] = strenv(PUB)
  | (select(strenv(NEXT) != "") | .data["op.next.pub"]) = strenv(NEXT)')"
mgmt_approvers_pin "$POC_ENV" "$op_pub" ${next_pub:+"$next_pub"} || exit 1
pin="$MGMT_APPROVERS_PIN"
if [[ -n "$pin" ]]; then
  pin_sum="$(printf '%s' "$pin" | sha256)"
  # JSON keeps trailing newlines of the value, which a YAML block in a command substitution would drop.
  pin_cm="$(jq -cn --arg pin "$pin" --arg sum "$pin_sum" '
    {apiVersion: "v1", kind: "ConfigMap", metadata: {name: "approvers-pin", namespace: "cell-identity-system",
      annotations: {"poc.internal/approvers-pin-sha256": $sum}}, data: {"directory.json": $pin}}')"
else
  pin_sum=absent pin_cm=""
  printf 'cell-identity render: ConfigMap mgmt-system/approvers holds no directory, so celld gets no approver pin. The owner creates the first directory with: mise run approvers -- init\n' >&2
fi
[[ "$POC_ENV" =~ ^[a-z0-9][a-z0-9-]{0,30}$ ]] || die "POC_ENV '$POC_ENV' is not a short DNS label"
mgmt_keysets_load || exit 1
pin_data='{}'
for class in recovery mgmt-keys env-roots; do
  mgmt_keyset_pin "$class" "$POC_ENV" || exit 1
  if [[ -n "$KEYSET_PIN" ]]; then
    pin_data="$(jq -c --arg k "$class.json" --arg v "$KEYSET_PIN" '. + {($k): $v}' <<<"$pin_data")"
    keyset_chain_record "$class" "$KEYSET_PIN" 2>/dev/null || printf 'cell-identity render: the %s pin does not chain from build/keysets/%s.chain.json, so the file does not record it\n' "$class" "$class" >&2
  elif [[ -n "$KEYSET_SKIP" ]]; then
    printf 'cell-identity render: %s, so celld gets no %s pin. The owner creates the recovery keys with: mise run recovery:create-key\n' "$KEYSET_SKIP" "$class" >&2
  else
    printf 'cell-identity render: ConfigMap mgmt-system/keysets holds no %s key set, so celld gets no %s pin. The owner creates the key sets with: mise run keysets -- init\n' "$class" "$class" >&2
  fi
  if [[ "$class" == env-roots && -n "$KEYSET_PIN" && -z "$HELD_ENV_ROOTS_PEM" ]]; then
    env_roots_match_bundle "$KEYSET_PIN" "$bundle" || exit 1
  fi
done
if [[ "$pin_data" != '{}' ]]; then
  keysets_sum="$(printf '%s' "$pin_data" | sha256)"
  keysets_cm="$(jq -cn --argjson data "$pin_data" --arg sum "$keysets_sum" '
    {apiVersion: "v1", kind: "ConfigMap", metadata: {name: "keysets-pin", namespace: "cell-identity-system",
      annotations: {"poc.internal/keysets-pin-sha256": $sum}}, data: $data}')"
else
  keysets_sum=absent keysets_cm=""
fi

api_ips="$(ipv4_list API_SERVER_IPS)" || exit 1
api_peers="$(for ip in $api_ips; do printf '{"ipBlock":{"cidr":"%s/32"}}\n' "$ip"; done | jq -cs .)"
[[ "$API_SERVER_PORT" =~ ^[0-9]+$ ]] || die "API_SERVER_PORT '$API_SERVER_PORT' is not a port number"

argo_apps="$(bundle_argo_apps cell)" || die "no Applications of role cell in the allow list"

manifests="$(PEERS="$api_peers" PORT="$API_SERVER_PORT" APPS="$argo_apps" yq '
  (select(.kind == "NetworkPolicy" and .metadata.name == "celld") | .spec.egress[] | select(.to == "@API_SERVER_PEERS@")) |= (
    .to = (env(PEERS) | ... style="") | .ports[0].port = env(PORT))
  | (select(.kind == "Role" and .metadata.name == "celld-argocd") | .rules[] | select(.resourceNames == "@ARGOCD_APPS@")
    | .resourceNames) = (env(APPS) | ... style="flow")
' "$here/manifests.yaml" \
  | sed -e "s|@CELLD_IMAGE@|$celld_image|" -e "s|@TRUST_BUNDLE_SHA256@|$bundle_sum|" -e "s|@OP_KEY_SHA256@|$op_sum|" -e "s|@APPROVERS_PIN_SHA256@|$pin_sum|" -e "s|@KEYSETS_PIN_SHA256@|$keysets_sum|" \
    -e "s|@CELL_NAME@|$CELL_NAME|" -e "s|@POC_ENV@|$POC_ENV|" \
    -e "s|@GATEWAY_STREAM@|$server_ip:30450|" -e "s|@GATEWAY_BIND@|$server_ip:30451|" -e "s|@GATEWAY_ADDRESS@|$server_ip|" \
    -e "s|@SPIRE_SERVER_ADDRESS@|$server_ip|" \
    -e "s|@REGISTRY_ADDRESS@|$registry_ip:$registry_port|" -e "s|@REGISTRY_IP@|$registry_ip|" \
    -e "s|@API_SERVICE_IP@|$API_SERVICE_IP|" \
    -e "s|@DNS_SERVICE_IP@|$DNS_SERVICE_IP|")"

celld="$(yq 'select(.kind == "Deployment" and .metadata.name == "celld")' <<<"$manifests" \
  | SPIRE_SIDECAR_SERVER_ADDRESS="$server_ip" SPIRE_SIDECAR_SERVER_PORT=30081 SPIRE_SIDECAR_TRUST_DOMAIN="$trust_domain" \
    SPIRE_SIDECAR_BUNDLE="$bundle" SPIRE_SIDECAR_CELL="@CELL_NAME@" \
    SPIRE_SIDECAR_AGENT_CONFIGMAP=spire-agent SPIRE_SIDECAR_BUNDLE_CONFIGMAP=spire-trust-bundle SPIRE_SIDECAR_SOCKET_VOLUME=agent-socket \
    spire_sidecar celld cluster_jwt)" || die "the SPIRE sidecar of celld failed"

guards="$("$guard" cell)" || die "the bundle guard failed"

# Every object carries the harness label, so cell:verify can find the objects of the component.
{
  # The namespace comes first, then the pins, then the Deployment, so the first pod finds the pin files.
  yq 'select(.kind == "Namespace" and .metadata.name == "cell-identity-system")' <<<"$manifests"
  echo "---"
  if [[ -n "$pin_cm" ]]; then
    echo "$pin_cm"
    echo "---"
  fi
  if [[ -n "$keysets_cm" ]]; then
    echo "$keysets_cm"
    echo "---"
  fi
  yq 'select((.kind != "Deployment" or .metadata.name != "celld") and (.kind != "Namespace" or .metadata.name != "cell-identity-system"))' <<<"$manifests"
  echo "---"
  echo "$celld"
  echo "---"
  echo "$op_key"
  echo "---"
  trust_bundle_role spire-trust-bundle celld cell-identity-system
  echo "---"
  echo "$guards"
} | yq '.metadata.labels["cell.poc.internal/harness"] = "cell-identity"'
