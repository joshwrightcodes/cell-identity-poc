@extern(embed)

// Package telemetrygateway is the telemetry-gateway component, a link component of management in
// observability-system. It ports components/telemetry-gateway/render.sh. gateway.yaml, which render.sh reads too, is
// embedded as text.
//
// The bundle holds ServiceAccount, Deployment and NetworkPolicy telemetry-gateway, Service telemetry-listener on node
// port 31444, ConfigMaps peer-root and registry-signer, Role cell-registry-publish and its binding, and the objects of
// the k8s_psat SPIRE agent sidecar, which gives cell-proxy the SVID spiffe://mgmt.poc.internal/telemetry. It holds no
// Namespace, because the namespaces bundle owns observability-system, so every object carries the harness label.
//
// The facts come from outside the cluster, so the component renders in the link phase: the node address of the
// control plane of the view (only that address reaches the node port), the roots of the environment trust domain as
// ConfigMap peer-root, the roots of the management trust domain for the sidecar, the public key of mgmtd as
// ConfigMap registry-signer, and the cell-proxy image. The pod template carries the SHA-256 of the peer root and of
// the registry signer, so a new root or a new signing key restarts the pod.
package telemetrygateway

import (
	"encoding/json"
	"list"
	"strings"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_gateway: _ @embed(file="gateway.yaml", type=text)

_namespace: "observability-system"
_envTD:     "dev.env.poc.internal"
_mgmtTD:    "mgmt.poc.internal"
_reserved:  ["cp", "dev-cp", "management", "rogue"]

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	facts:   _

	let view = cluster.view

	checks: {
		"SPIRE_TRUST_DOMAIN is \(_mgmtTD), the domain that the gateway probe expects": true & cluster.spire.trustDomain == _mgmtTD
		"VIEW_CELLS names a cell":                                                     true & len(view.cells) > 0
		for c in view.cells {
			"VIEW_CELLS entry \(c) is a cell name of at most 59 characters": true & (c =~ "^[a-z0-9]([a-z0-9-]{0,57}[a-z0-9])?$")
			"VIEW_CELLS entry \(c) is not a reserved name":                  true & !list.Contains(_reserved, c)
		}
		sidecar: sc.checks
	}

	// The facts: the node address of the control plane of the view, its roots for ConfigMap peer-root, the roots of
	// this cluster for the sidecar, the signing key of mgmtd and the cell-proxy image.
	let envNode = lib.#NodeIP & {cluster: view.controlPlane, values: facts.value}
	let peer = lib.#PeerRoot & {
		cluster:     view.controlPlane
		trustDomain: _envTD
		values:      facts.value
		name:        "peer-root"
		namespace:   _namespace
	}
	let ownRoot = lib.#PeerRoot & {"cluster": cluster.name, trustDomain: cluster.spire.trustDomain, values: facts.value}
	let reg = lib.#Registry & {namespace: _namespace, values: facts.value}
	let proxy = lib.#Image & {repo: "cell-proxy", values: facts.value}
	facts: need: "telemetry-gateway": list.Concat([envNode.need, peer.need, ownRoot.need, reg.need, proxy.need, sc.need])

	// A sender is a cell or dev-cp, and its role is otel. The pattern holds the whole ID.
	let allowID = "^spiffe://\(strings.Replace(_envTD, ".", "\\.", -1))/(cell/[a-z0-9-]+|cp)/otel$"

	// The two structured tokens go in as JSON, which YAML reads as a flow value.
	let text = (lib.#Replace & {in: _gateway, pairs: [
		["\"--allow-id=@ALLOW_ID@\"", json.Marshal("--allow-id=" + allowID)],
		["\"@ENV_NODE_PEERS@\"", json.Marshal([{ipBlock: cidr: "\(envNode.ip)/32"}])],
	]}).out
	let gateway = (schema.#Upstream & {"text": text, tokens: {
		"@CELL_PROXY_IMAGE@":       proxy.ref
		"@PEER_ROOT_SHA256@":       peer.sha256
		"@REGISTRY_SIGNER_SHA256@": reg.sha256
		"@PEER_TRUST_DOMAIN@":      _envTD
	}}).objects

	let sc = lib.#SpireSidecar & {
		workload:    [for o in gateway if o.kind == "Deployment" {o}][0]
		name:        "telemetry-gateway"
		mode:        "k8s_psat"
		server:      lib.#LocalSpireServer
		trustDomain: cluster.spire.trustDomain
		bundle:      ownRoot.pem
		"cluster":   cluster.name
		values:      facts.value
	}

	objects: (lib.#Harness & {component: "telemetry-gateway", in: list.Concat([
		[for o in gateway if o.kind != "Deployment" {o}],
		sc.objects,
		[peer.configMap],
		reg.objects,
	])}).out
}
