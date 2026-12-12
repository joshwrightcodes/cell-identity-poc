@extern(embed)

// Package meshviewhub is the mesh-view-hub component, a link component of management that owns the namespace
// mesh-view-system alone: the hub of the mesh view, and Kiali. It ports components/mesh-view-hub/render.sh.
//   - hub.yaml, which render.sh reads too, is embedded as text: Deployment mesh-view-hub with cell-proxy and a k8s_psat
//     SPIRE agent sidecar (SVID spiffe://mgmt.poc.internal/kiali), one --tunnel-cell argument for each cell of the
//     mesh view, Service mesh-view-listener on node port 31445, the ClusterIP Service mesh-view-hub with one port for
//     each cell, and the NetworkPolicies.
//   - upstream.yaml is the output of upstream.sh: the vendored kiali-server chart with kiali-values.yaml, and the
//     token @KIALI_SIGNING_KEY@. The component pins the image by digest, drops the pods/portforward rule of the
//     viewer Role, sets the discovery selectors of the Kiali config, and copies the viewer Role into each namespace
//     of the mesh view.
//   - Secret kiali-multi-cluster-secret holds one kubeconfig for each cell: the hub port of the cell, an empty user
//     and no credential.
//
// The Deployment of Kiali carries the annotation poc.internal/link-stage=after-tunnels. cell:link applies the other
// objects first, waits until the hub logs tunnel_up for each cell, and then applies Kiali, because Kiali reads its
// remote cluster Secret once at start. The facts come from outside the cluster, so the component renders in the link
// phase. Every object and pod template carry the harness label.
package meshviewhub

import (
	sha "crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/yaml"
	"list"
	"strconv"
	"strings"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_hub:      _ @embed(file="hub.yaml", type=text)
_upstream: _ @embed(file="upstream.yaml", type=text)
_values:   _ @embed(file="kiali-values.yaml", type=yaml)

_namespace: "mesh-view-system"
_envTD:     "dev.env.poc.internal"
_mgmtTD:    "mgmt.poc.internal"
_reserved:  ["cp", "dev-cp", "management", "rogue"]
// The ports of the hub and of Kiali, which no cell may take.
_takenPorts: [8444, 20001, 31445]
_kialiKinds: "ConfigMap Deployment Role RoleBinding Service ServiceAccount"

// _without copies a struct without the keys of drop, so a field can be set again.
_without: {
	in:   {...}
	drop: [...string]
	out:  {for k, v in in if !list.Contains(drop, k) {(k): v}}
}

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	common:  _
	facts:   _

	let view = cluster.view
	let cells = [for c, _ in view.meshCells {c}]
	let cellPorts = [for _, p in view.meshCells {p}]

	// Kiali always reads its own namespace too.
	let meshNamespaces = list.Concat([view.meshNamespaces, [if !list.Contains(view.meshNamespaces, _namespace) {_namespace}]])

	checks: {
		"SPIRE_TRUST_DOMAIN is \(_mgmtTD), the domain that the hub probe expects":     true & cluster.spire.trustDomain == _mgmtTD
		"KIALI_IMAGE is quay.io/kiali/kiali:\(common.kiali.version) pinned by digest": true & strings.HasPrefix(common.kiali.image, "quay.io/kiali/kiali:\(common.kiali.version)@sha256:")
		"MESH_VIEW_CELLS names a cell":                                                true & len(cells) > 0
		for c, p in view.meshCells {
			"MESH_VIEW_CELLS entry \(c) is a cell name of at most 59 characters": true & (c =~ "^[a-z0-9]([a-z0-9-]{0,57}[a-z0-9])?$")
			"MESH_VIEW_CELLS entry \(c) is not a reserved name":                  true & !list.Contains(_reserved, c)
			"MESH_VIEW_CELLS port \(p) of \(c) is in range and free":             true & p >= 1024 && p <= 65535 && !list.Contains(_takenPorts, p)
		}
		"MESH_VIEW_CELLS gives each cell its own port": true & list.UniqueItems(cellPorts)
		// The login signing key is derived from public roots, so it must never protect a login.
		"auth.strategy in kiali-values.yaml is anonymous":         true & _values.auth.strategy == "anonymous"
		"the rendered Kiali config sets auth.strategy anonymous":  true & config.auth.strategy == "anonymous"
		"the kiali-server chart renders \(_kialiKinds)":           true & strings.Join(list.SortStrings([for o in kiali {o.kind}]), " ") == _kialiKinds
		"no rule of the kiali viewer Role names pods/portforward": true & !list.Contains([for o in kiali if o.kind == "Role" for r in o.rules for x in r.resources {x}], "pods/portforward")
		sidecar:                                                   sc.checks
	}

	// The facts: the cluster facts, the node address of the control plane of the view, its roots for ConfigMap
	// peer-root, the roots of this cluster for the sidecar and the signing key of Kiali, the signing key of mgmtd and
	// the cell-proxy image.
	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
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
	facts: need: "mesh-view-hub": list.Concat([cf.need, envNode.need, peer.need, ownRoot.need, reg.need, proxy.need, sc.need])

	// The hub. The tunnel ID is the role mesh-view of one cell, and the first capture group is the cell name. The
	// structured tokens go in as JSON, which YAML reads as a flow value.
	let allowID = "^spiffe://\(strings.Replace(_envTD, ".", "\\.", -1))/cell/([a-z0-9-]+)/mesh-view$"
	let peers = {#ips: [...string], out: [for ip in #ips {ipBlock: cidr: "\(ip)/32"}]}
	let hubText = (lib.#Replace & {in: _hub, pairs: [
		["\"--allow-id=@ALLOW_ID@\"", json.Marshal("--allow-id=" + allowID)],
		["\"@NODE_PEERS@\"", json.Marshal((peers & {#ips: cf.nodeIPs}).out)],
		["\"@ENV_NODE_PEERS@\"", json.Marshal((peers & {#ips: [envNode.ip]}).out)],
		["\"@API_SERVER_PEERS@\"", json.Marshal((peers & {#ips: cf.apiServerIPs}).out)],
		["\"@API_SERVER_PORT@\"", strconv.FormatInt(cf.apiServerPort, 10)],
		["\"@CELL_PORTS@\"", json.Marshal([for p in cellPorts {protocol: "TCP", port: p}])],
	]}).out
	let hubRaw = (schema.#Upstream & {text: hubText, tokens: {
		"@CELL_PROXY_IMAGE@":       proxy.ref
		"@PEER_ROOT_SHA256@":       peer.sha256
		"@REGISTRY_SIGNER_SHA256@": reg.sha256
		"@PEER_TRUST_DOMAIN@":      _envTD
		"@API_SERVICE_IP@":         cf.apiServiceIP
		"@DNS_SERVICE_IP@":         cf.dnsServiceIP
	}}).objects
	let tunnelArgs = [for c, p in view.meshCells {"--tunnel-cell=\(c)=:\(p)"}]
	let hub = [for o in hubRaw {
		[
			// The first container drops the token argument and gets one --tunnel-cell argument for each cell, last.
			if o.kind == "Deployment" {
				let pod = o.spec.template.spec
				let c0 = pod.containers[0]
				(_without & {in: o, drop: ["spec"]}).out
				spec: (_without & {in: o.spec, drop: ["template"]}).out
				spec: template: (_without & {in: o.spec.template, drop: ["spec"]}).out
				spec: template: spec: (_without & {in: pod, drop: ["containers"]}).out
				spec: template: spec: containers: list.Concat([
					[(_without & {in: c0, drop: ["args"]}).out & {
						args: list.Concat([[for a in c0.args if a != "--tunnel-cell=@TUNNEL_CELL@" {a}], tunnelArgs])
					}],
					list.Drop(pod.containers, 1),
				])
			},
			if o.kind == "Service" && o.metadata.name == "mesh-view-hub" {
				(_without & {in: o, drop: ["spec"]}).out
				spec: (_without & {in: o.spec, drop: ["ports"]}).out
				spec: ports: [for i, p in cellPorts {name: "cell-\(i+1)", port: p, targetPort: p, appProtocol: "http"}]
			},
			o,
		][0]
	}]

	let sc = lib.#SpireSidecar & {
		workload:    [for o in hub if o.kind == "Deployment" {o}][0]
		name:        "mesh-view-hub"
		mode:        "k8s_psat"
		server:      lib.#LocalSpireServer
		trustDomain: cluster.spire.trustDomain
		bundle:      ownRoot.pem
		"cluster":   cluster.name
		values:      facts.value
	}

	// The remote cluster Secret: one kubeconfig for each cell, keyed by the cell name, in the form that yq printed in
	// render.sh. The server is the hub port of the cell. The user is empty, so the Secret holds no credential.
	let kubeconfigs = {for c in list.SortStrings(cells) {
		(c): """
			apiVersion: v1
			kind: Config
			clusters:
			  - name: \(c)
			    cluster:
			      server: http://mesh-view-hub.\(_namespace).svc:\(view.meshCells[c])
			users:
			  - name: \(c)
			    user: {}
			contexts:
			  - name: \(c)
			    context:
			      cluster: \(c)
			      user: \(c)
			current-context: \(c)

			"""
	}}

	// The SHA-256 of the kubeconfigs as jq -cS prints them, keys sorted, so a changed cell list restarts Kiali.
	let clustersSum = hex.Encode(sha.Sum256(json.Marshal(kubeconfigs) + "\n"))
	let clustersSecret = {
		apiVersion: "v1"
		kind:       "Secret"
		metadata:   {name: "kiali-multi-cluster-secret", namespace: _namespace}
		type:       "Opaque"
		stringData: kubeconfigs
	}

	// Kiali from the chart. The chart makes a new random login signing key at each render, which would restart Kiali
	// at each link phase, so the component derives one from the roots of the trust domain of this cluster. That key
	// is predictable, which is why the checks refuse any strategy but anonymous, under which the key signs nothing.
	let signingKey = strings.SliceRunes(hex.Encode(sha.Sum256("kiali login of \(_namespace)\n"+ownRoot.pem)), 0, 32)
	let chart = (schema.#Upstream & {text: _upstream, tokens: "@KIALI_SIGNING_KEY@": signingKey}).objects
	let chartConfig = [for o in chart if o.kind == "ConfigMap" && o.metadata.name == "kiali" {yaml.Unmarshal(o.data."config.yaml")}][0]

	// Kiali reads the namespaces of the list, in the cells and in management. The chart with cluster_wide_access
	// false lists only its own namespace, because it reads the others with a lookup that helm template cannot make.
	let config = (_without & {in: chartConfig, drop: ["deployment"]}).out & {
		deployment: (_without & {in: chartConfig.deployment, drop: ["discovery_selectors"]}).out & {
			discovery_selectors: default: [{matchExpressions: [{key: "kubernetes.io/metadata.name", operator: "In", values: meshNamespaces}]}]
		}
	}
	let configText = yaml.Marshal(config)

	// Pods/portforward leaves the viewer Role: no workload of the plane may forward a port.
	let portForward = {#rule: {...}, out: list.Contains([for x in (lib.#Get & {in: #rule, key: "resources", default: []}).out if strings.Contains(x, "pods/portforward") {true}], true)}
	let kiali = [for o in chart {
		[
			if o.kind == "Role" || o.kind == "ClusterRole" {
				(_without & {in: o, drop: ["rules"]}).out
				rules: [for r in o.rules if !(portForward & {#rule: r}).out {r}]
			},
			if o.kind == "ConfigMap" && o.metadata.name == "kiali" {
				(_without & {in: o, drop: ["data"]}).out
				data: (_without & {in: o.data, drop: ["config.yaml"]}).out & {"config.yaml": configText}
			},
			// The image by digest, no Istio proxy annotation, the checksums of the config and the clusters, and the
			// link stage.
			if o.kind == "Deployment" {
				let tmpl = o.spec.template
				(_without & {in: o, drop: ["spec"]}).out & {metadata: annotations: "poc.internal/link-stage": "after-tunnels"}
				spec: (_without & {in: o.spec, drop: ["template"]}).out
				spec: template: (_without & {in: tmpl, drop: ["metadata", "spec"]}).out
				spec: template: metadata: (_without & {in: tmpl.metadata, drop: ["annotations"]}).out
				spec: template: metadata: annotations: (_without & {in: tmpl.metadata.annotations, drop: ["proxy.istio.io/config", "checksum/config"]}).out & {
					"checksum/config":              hex.Encode(sha.Sum256(configText))
					"poc.internal/clusters-sha256": clustersSum
				}
				spec: template: spec: (_without & {in: tmpl.spec, drop: ["containers"]}).out
				spec: template: spec: containers: list.Concat([
					[(_without & {in: tmpl.spec.containers[0], drop: ["image"]}).out & {image: common.kiali.image}],
					list.Drop(tmpl.spec.containers, 1),
				])
			},
			o,
		][0]
	}]

	// The home cluster cache of Kiali watches each namespace of the list too, even with ignore_home_cluster, and it
	// stops when the API server refuses one. So the viewer Role and its binding exist in each namespace of the list in
	// management. The home manager does not cache ConfigMaps, so the copies of the Role grant none.
	let viewerRoles = [for n in meshNamespaces if n != _namespace for o in kiali if o.kind == "Role" || o.kind == "RoleBinding" {
		(_without & {in: o, drop: ["metadata", "rules"]}).out
		metadata: (_without & {in: o.metadata, drop: ["namespace"]}).out & {namespace: n}
		if o.kind == "Role" {
			rules: [for r in o.rules
			let res = [for x in r.resources if x != "configmaps" {x}]
			if len(res) > 0 {(_without & {in: r, drop: ["resources"]}).out & {resources: res}}]
		}
	}]

	objects: (lib.#Harness & {component: "mesh-view-hub", in: list.Concat([
		[{
			apiVersion: "v1"
			kind:       "Namespace"
			metadata: {
				name:   _namespace
				labels: {"istio-injection": "disabled", "pod-security.kubernetes.io/enforce": "restricted"}
			}
		}],
		[for o in hub if o.kind != "Deployment" {o}],
		sc.objects,
		[peer.configMap],
		reg.objects,
		[clustersSecret],
		kiali,
		viewerRoles,
	])}).out
}
