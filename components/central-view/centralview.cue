@extern(embed)

// Package centralview is the central-view component: the central Argo CD view of management, a link component. It
// ports components/central-view/render.sh. The bundle holds:
//   - Namespace central-view-system, and one agent namespace <env>-<cell> for each cell of the view, each with Pod
//     Security restricted, and in the agent namespaces a default deny. The principal creates no namespace.
//   - argocd-server, argocd-repo-server and argocd-redis from the full Argo CD install, as kustomization.yaml changes
//     them. upstream.yaml is the output of upstream.sh (the kustomize build without the CRDs); the component keeps
//     only those parts, and sets application.namespaces to the agent namespaces.
//   - The Argo CD Agent principal with cell-proxy and a k8s_psat SPIRE agent sidecar (principal.yaml), which gives
//     cell-proxy the SVID spiffe://mgmt.poc.internal/argocd/principal, a Role in each agent namespace that lets the
//     principal write Applications there, Service view-listener on node port 31443, and Job viewkeys
//     (viewkeys-job.yaml).
//   - The NetworkPolicies of network-policy.yaml, ConfigMaps peer-root and registry-signer, and the Role that lets
//     mgmtd publish the cell registry.
// principal.yaml, viewkeys-job.yaml and network-policy.yaml, which render.sh reads too, are embedded as text.
//
// The facts come from outside the cluster, so the component renders in the link phase: the node address of the
// control plane of the view (only that address reaches the node port), the roots of the environment trust domain as
// ConfigMap peer-root, through which alone cell-proxy trusts agents, the roots of the management trust domain for
// the sidecar, the public key of mgmtd as ConfigMap registry-signer, and the cell-proxy and viewkeys images. The pod
// template carries the SHA-256 of the peer root and of the registry signer, so a new root or a new signing key
// restarts the pod. Every object and pod template carry the harness label.
package centralview

import (
	sha "crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"list"
	"strconv"
	"strings"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_upstream:  _ @embed(file="upstream.yaml", type=text)
_principal: _ @embed(file="principal.yaml", type=text)
_viewkeys:  _ @embed(file="viewkeys-job.yaml", type=text)
_policies:  _ @embed(file="network-policy.yaml", type=text)

_namespace: "central-view-system"
_envTD:     "dev.env.poc.internal"
_reserved:  ["cp", "dev-cp", "management", "rogue"]

// The Argo CD parts of the full install that the view keeps.
_keep: [
	"ConfigMap/argocd-cm", "ConfigMap/argocd-cmd-params-cm", "ConfigMap/argocd-rbac-cm", "ConfigMap/argocd-gpg-keys-cm",
	"ConfigMap/argocd-ssh-known-hosts-cm", "ConfigMap/argocd-tls-certs-cm",
	"ServiceAccount/argocd-server", "ServiceAccount/argocd-repo-server", "ServiceAccount/argocd-redis",
	"Role/argocd-server", "Role/argocd-redis", "RoleBinding/argocd-server", "RoleBinding/argocd-redis",
	"ClusterRole/argocd-server", "ClusterRoleBinding/argocd-server",
	"Service/argocd-server", "Service/argocd-repo-server", "Service/argocd-redis",
	"Deployment/argocd-server", "Deployment/argocd-repo-server", "Deployment/argocd-redis",
]

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	common:  _
	facts:   _

	let view = cluster.view
	let agents = [for c in view.cells {"\(common.env)-\(c)"}]
	let agentList = strings.Join(agents, ",")

	checks: {
		"VIEW_CELLS names a cell":         true & len(view.cells) > 0
		"VIEW_CELLS names each cell once": true & list.UniqueItems(view.cells)
		for c in view.cells {
			"VIEW_CELLS entry \(c) is a cell name of at most 59 characters": true & (c =~ "^[a-z0-9]([a-z0-9-]{0,57}[a-z0-9])?$")
			"VIEW_CELLS entry \(c) is not a reserved name":                  true & !list.Contains(_reserved, c)
			// The agent name <env>-<cell> is a namespace name, so it must fit a 63-character label.
			"the agent name \(common.env)-\(c) is at most 63 characters": true & len(common.env)+1+len(c) <= 63
		}

		// The principal stores the AppProjects of every agent in one namespace as <agent>-<project>. So no agent name
		// may start with another agent name and a dash, or two cells could map to one project.
		for a in agents for b in agents if a != b {
			"the agent name \(b) does not start with the agent name \(a) and a dash": true & !strings.HasPrefix(b, a+"-")
		}
		"the full install gives each part that the view keeps, once": true & strings.Join(list.SortStrings([for o in argocd {"\(o.kind)/\(o.metadata.name)"}]), " ") == strings.Join(list.SortStrings(_keep), " ")
		sidecar:                                                      sc.checks
	}

	// The facts: the cluster facts, the node address of the control plane of the view, its roots for ConfigMap
	// peer-root, the roots of this cluster for the sidecar, the signing key of mgmtd and the images.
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
	let viewkeysImage = lib.#Image & {repo: "viewkeys", values: facts.value}
	facts: need: "central-view": list.Concat([cf.need, envNode.need, peer.need, ownRoot.need, reg.need, proxy.need, viewkeysImage.need, sc.need])

	// The Argo CD parts of the full install that the view keeps.
	let argocd = [for o in (schema.#Upstream & {text: _upstream, tokens: "@APPLICATION_NAMESPACES@": agentList}).objects
	if list.Contains(_keep, "\(o.kind)/\(o.metadata.name)") {o}]

	let namespaces = list.Concat([
		[for ns in list.Concat([[_namespace], agents]) {
			apiVersion: "v1"
			kind:       "Namespace"
			metadata: {
				name:   ns
				labels: {"istio-injection": "disabled", "pod-security.kubernetes.io/enforce": "restricted"}
			}
		}],
		[for ns in agents for o in [
			{
				apiVersion: "networking.k8s.io/v1"
				kind:       "NetworkPolicy"
				metadata:   {name: "default-deny", namespace: ns}
				spec:       {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
			},
			{
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "argocd-agent-principal", namespace: ns}
				rules: [{
					apiGroups: ["argoproj.io"]
					resources: ["applications"]
					verbs:     ["create", "get", "list", "watch", "update", "patch", "delete"]
				}]
			},
			{
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "argocd-agent-principal", namespace: ns}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "argocd-agent-principal"}
				subjects:   [{kind: "ServiceAccount", name: "argocd-agent-principal", namespace: _namespace}]
			},
		] {o}],
	])

	// The agent name is the first capture group of the header value, and the header comes only from cell-proxy,
	// which sets <env>-<cell> from the verified SVID.
	let auth = "header:x-cell-agent:^(\(strings.Replace(common.env, ".", "\\.", -1))-[a-z0-9-]{1,59})$"
	let allowID = "^spiffe://\(strings.Replace(_envTD, ".", "\\.", -1))/cell/([a-z0-9-]+)/argocd-agent$"

	// The principal identity only has to stay the same across renders of this cluster: a UUID of the SHA-256 of its
	// name.
	let uidSum = hex.Encode(sha.Sum256("\(cluster.name)/\(_namespace)/argocd-agent-principal"))
	let uid = strings.Join([for r in [[0, 8], [8, 12], [12, 16], [16, 20], [20, 32]] {strings.SliceRunes(uidSum, r[0], r[1])}], "-")

	// The structured tokens go in as JSON, which YAML reads as a flow value.
	let principalText = (lib.#Replace & {in: _principal, pairs: [
		["\"--auth=@PRINCIPAL_AUTH@\"", json.Marshal("--auth=" + auth)],
		["\"--allow-id=@ALLOW_ID@\"", json.Marshal("--allow-id=" + allowID)],
	]}).out
	let principal = (schema.#Upstream & {text: principalText, tokens: {
		"@ARGOCD_AGENT_IMAGE@":     common.argocdAgent.image
		"@CELL_PROXY_IMAGE@":       proxy.ref
		"@PEER_ROOT_SHA256@":       peer.sha256
		"@REGISTRY_SIGNER_SHA256@": reg.sha256
		"@AGENT_NAMESPACES@":       agentList
		"@PEER_TRUST_DOMAIN@":      _envTD
		"@PRINCIPAL_UID@":          uid
	}}).objects

	let sc = lib.#SpireSidecar & {
		workload:    [for o in principal if o.kind == "Deployment" {o}][0]
		name:        "argocd-agent-principal"
		mode:        "k8s_psat"
		server:      lib.#LocalSpireServer
		trustDomain: cluster.spire.trustDomain
		bundle:      ownRoot.pem
		"cluster":   cluster.name
		values:      facts.value
	}

	// viewkeys may get and delete only the Secrets of the set: the keys of the view and one cluster Secret for each
	// agent.
	let secrets = list.Concat([
		["argocd-agent-ca", "argocd-agent-resource-proxy-tls", "argocd-agent-jwt", "argocd-secret"],
		[for a in agents {"cluster-\(a)"}],
	])
	let viewkeys = (schema.#Upstream & {
		text:   strings.Replace(_viewkeys, "\"@VIEWKEYS_SECRETS@\"", json.Marshal(secrets), -1)
		tokens: {"@VIEWKEYS_IMAGE@": viewkeysImage.ref, "@AGENTS@": agentList}
	}).objects

	let peers = {#ips: [...string], out: [for ip in #ips {ipBlock: cidr: "\(ip)/32"}]}
	let policies = (schema.#Upstream & {
		text: (lib.#Replace & {in: _policies, pairs: [
			["\"@NODE_PEERS@\"", json.Marshal((peers & {#ips: cf.nodeIPs}).out)],
			["\"@ENV_NODE_PEERS@\"", json.Marshal((peers & {#ips: [envNode.ip]}).out)],
			["\"@API_SERVER_PEERS@\"", json.Marshal((peers & {#ips: cf.apiServerIPs}).out)],
			["\"@API_SERVER_PORT@\"", strconv.FormatInt(cf.apiServerPort, 10)],
		]}).out
		tokens: {"@API_SERVICE_IP@": cf.apiServiceIP, "@DNS_SERVICE_IP@": cf.dnsServiceIP}
	}).objects

	objects: (lib.#Harness & {component: "central-view", in: list.Concat([
		namespaces,
		argocd,
		[for o in principal if o.kind != "Deployment" {o}],
		sc.objects,
		viewkeys,
		policies,
		[peer.configMap],
		reg.objects,
	])}).out
}
