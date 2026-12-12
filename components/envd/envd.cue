// Package envd is the envd component, the environment executor of dev-cp: a harness component in envd-system, with a
// k8s_psat SPIRE agent sidecar that gives it the SVID spiffe://dev.env.poc.internal/envd. It ports
// components/envd/render.sh.
//
// envd pulls the signed spec and the cell records from mgmtd, verifies them under the pinned management key, and
// writes them to ConfigMap spire-system/cell-records, which the cluster_jwt plugin of the SPIRE server reads. It holds
// the local revocations that the operator keys sign, writes the signed spec and steps to ConfigMap
// cell-controller-system/cell-steps for the cell controller (whose bundle holds Role envd-steps, so it comes first),
// and applies the signed bundle sets of dev-cp: it reads them from the registry mirror (flow N48), writes them to the
// bundle store (flow N46), and asks Argo CD for the state of the Applications.
//
// The bundle also holds the harness plane policies of role cp. Each one admits a plane flow for every pod of its
// namespace, so a bundle cannot move a pod out of the policy by a label:
//   - cell-system/plane-envd-store: envd to the bundle store, TCP 5000 (flow N46).
//   - spire-system/plane-envd: envd to the SPIRE server, TCP 8081.
//   - spire-system/plane-workloads: the other local plane workloads of SPIRE_LOCAL_WORKLOADS to the SPIRE server.
//   - spire-system/plane-cells: the node address of each live cell to the SPIRE server, TCP 8081.
//   - relay-system/plane-cells: the node address of each live cell to the container ports of the relay routes.
//   - relay-system/plane-upstream: the relay to the node of RELAY_TARGET, on each target port of the routes.
// A live cell is a cell of SPIRE_AGENT_CELLS that exists now (fact live-cells). With no live cell, both plane-cells
// policies are absent. A live cell whose node address does not read stops the render, because a cell that the render
// left out would lose its place in the admit lists.
//
// The render reads the node address of the management cluster, the roots of the management trust domain (ConfigMap
// peer-root) and of this cluster (the sidecar), the signing key of mgmtd (ConfigMap mgmt-spec-key), the operator keys
// (ConfigMap operator-key, one key on each line), the registry mirror, the node address of each live cell, and the envd
// image. The pod template carries the SHA-256 of the peer root and of the key, so a change restarts the pod; envd reads
// the operator keys again on each use. Every object and the pod template carry the harness label.
package envd

import (
	sha "crypto/sha256"
	"encoding/hex"
	"list"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_namespace: "envd-system"
_envTD:     "dev.env.poc.internal"
_mgmtTD:    "mgmt.poc.internal"
// The API node port of mgmtd in the management cluster.
_apiPort: 31446
_envd:    [{kind: "ServiceAccount", name: "envd", namespace: _namespace}]
_envdLabels: "app.kubernetes.io/name": "envd"
_envdPeer: {
	namespaceSelector: matchLabels: "kubernetes.io/metadata.name": _namespace
	podSelector: matchLabels: _envdLabels
}
// _peerOf is a peer that selects the pods of one app in one namespace.
_peerOf: {
	#ns:  string
	#app: string
	namespaceSelector: matchLabels: "kubernetes.io/metadata.name": #ns
	podSelector: matchLabels: "app.kubernetes.io/name":            #app
}
_ipPeers: {
	#ips: [...string]
	out:  [for ip in #ips {ipBlock: cidr: "\(ip)/32"}]
}

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: spire: _
	cluster: relay: _
	common: _
	facts:  _

	let s = cluster.spire
	let r = cluster.relay

	// Stage 1: this cluster, the management node, the roots, the keys, the registry mirror, the image and the live
	// cells.
	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
	let mgmtNode = lib.#NodeIP & {cluster: r.target, values: facts.value}
	let peer = lib.#PeerRoot & {
		cluster:     r.target
		trustDomain: _mgmtTD
		values:      facts.value
		name:        "peer-root"
		namespace:   _namespace
	}
	let ownRoot = lib.#PeerRoot & {"cluster": cluster.name, trustDomain: s.trustDomain, values: facts.value}
	let mk = lib.#MgmtSigningKey & {values: facts.value}
	let ok = lib.#OperatorKeys & {"cluster": cluster.name, values: facts.value}
	let mirror = lib.#RegistryMirror & {values: facts.value, engine: "envd"}
	let envdImage = lib.#Image & {repo: "envd", values: facts.value}
	let lc = lib.#LiveCells & {cells: s.agentCells, values: facts.value}
	facts: need: envd: list.Concat([cf.need, mgmtNode.need, peer.need, ownRoot.need, mk.need, ok.need, mirror.need, envdImage.need, lc.need])

	// Stage 2: the node address of each live cell, in the order of the live cells.
	let live = [if lc.any for c in facts.value["live-cells"] if list.Contains(lc.live, c) {c}]
	facts: need: "envd/live": [for c in live {"hostsvc-cluster/\(c)"}]
	let cellIPs = [for c in live {(lib.#NodeIP & {cluster: c, values: facts.value}).ip}]

	// The routes of the relay. The cells reach the container ports, and the relay reaches the target ports of
	// RELAY_TARGET, each once.
	let routes = list.Concat([r.viewRoutes, r.telemetryRoutes])
	let routePorts = [for rt in routes {protocol: "TCP", port: rt.containerPort}]
	let targets = [for rt in routes {rt.targetNodePort}]
	let targetPorts = [for i, p in targets if !list.Contains(list.Slice(targets, 0, i), p) {protocol: "TCP", port: p}]

	// The local plane workloads other than envd, as peers. The pods of each carry app.kubernetes.io/name=<account>.
	let workloadPeers = [for w in s.localWorkloads if w.namespace+"/"+w.serviceAccount != "envd-system/envd" {
		_peerOf & {#ns: w.namespace, #app: w.serviceAccount}
	}]

	let apps = lib.#BundleArgoApps & {role: "cp"}
	let guard = lib.#BundleGuard & {role: "cp"}

	// The refusals of render.sh. POC_ENV is a short DNS label by schema.#Common, and #ClusterFacts checks the
	// addresses and the API server port.
	checks: {
		"SPIRE_TRUST_DOMAIN is \(_envTD), the domain of the envd ID":                         true & s.trustDomain == _envTD
		"SPIRE_AGENT_CELLS names a cell, so a cell can reach the SPIRE server and the relay": s.agentCells & [_, ...]
		"SPIRE_AGENT_CELLS does not name the relay target \(r.target)":                       true & !list.Contains(s.agentCells, r.target)
		"RELAY_VIEW_ROUTES has a route":                                                      r.viewRoutes & [_, ...]
		"RELAY_TELEMETRY_ROUTES has a route":                                                 r.telemetryRoutes & [_, ...]
		for rt in routes {
			"route \(rt.nodePort) has a container port from 1024 to 65535, not the health port 8080": true &
				rt.containerPort >= 1024 && rt.containerPort != 8080
		}
		"the routes repeat no node port":                           true & list.UniqueItems([for rt in routes {rt.nodePort}])
		"the routes repeat no container port":                      true & list.UniqueItems([for rt in routes {rt.containerPort}])
		"the cluster facts hold the node and API server addresses": true & len(cf.nodeIPs) > 0 && len(cf.apiServer) == 2
		registry:                                                   mirror.checks
		argocd:                                                     apps.checks
		admission:                                                  guard.checks
		sidecar:                                                    sc.checks
	}

	let specSum = hex.Encode(sha.Sum256(mk.pub))

	let deployment = appsv1.#Deployment & {
		apiVersion: "apps/v1"
		kind:       "Deployment"
		metadata:   {name: "envd", namespace: _namespace, labels: _envdLabels}
		spec: {
			replicas: 1
			// One writer at a time: the new pod starts after the old one stops.
			strategy: type:        "Recreate"
			selector: matchLabels: _envdLabels
			template: {
				metadata: {
					labels: _envdLabels
					annotations: {
						"poc.internal/peer-root-sha256": peer.sha256
						"poc.internal/spec-key-sha256":  specSum
					}
				}
				spec: {
					serviceAccountName: "envd"
					// Only the envd container mounts the token, as the projected volume envd-api-token.
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						runAsUser:    65532
						runAsGroup:   65532
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [{
						name:  "envd"
						image: envdImage.ref
						args: [
							"run",
							"--upstream=\(mgmtNode.ip):\(_apiPort)",
							"--expect-id=spiffe://\(_mgmtTD)/api",
							"--peer-bundle=/run/envd/peer-root/root.crt",
							"--peer-trust-domain=\(_mgmtTD)",
							"--spec-key-file=/run/envd/spec-key/spec.pub",
							"--env=\(common.env)",
							"--output-configmap=spire-system/cell-records",
							"--gateway=https://cell-gateway.gateway-system.svc.cluster.local:8452",
							"--gateway-id=spiffe://\(s.trustDomain)/cp/gateway",
							"--hints-configmap=spire-system/attest-hints",
							"--steps-configmap=cell-controller-system/cell-steps",
							"--step-status-configmap=cell-controller-system/step-status",
							"--cluster=\(cluster.name)",
							"--bundle-mirror=\(mirror.address)",
							"--bundle-store=bundle-store.cell-system.svc.cluster.local:5000",
							"--bundle-store-token=/var/run/secrets/bundle-store/token",
							"--bundle-state-configmap=envd-system/bundle-state",
							"--bundle-health-timeout=5m",
							"--report-rate=5",
							"--bundle-refill-every=60s",
							"--root-guard-every=10s",
							// The operator keys and the input of the local revocations go together. envd reads the key
							// file again on each use.
							"--operator-key-file=/run/envd/operator-key/keys.pub",
							"--revocations-configmap=envd-system/local-revocations",
						]
						env: [
							{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
							{name: "OTEL_SERVICE_NAME", value: "envd"},
							{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
						]
						ports: [{name: "health", containerPort: 8080}]
						// The kubelet reaches the health port from the node (flow N23). The endpoint does not depend on
						// the management plane, so a pod that starts while mgmtd is down is Ready.
						readinessProbe: {
							httpGet:        {path: "/healthz", port: 8080}
							periodSeconds:  10
							timeoutSeconds: 5
						}
						livenessProbe: {
							httpGet:             {path: "/healthz", port: 8080}
							initialDelaySeconds: 30
							periodSeconds:       30
							timeoutSeconds:      5
						}
						securityContext: {
							allowPrivilegeEscalation: false
							readOnlyRootFilesystem:   true
							capabilities: drop: ["ALL"]
						}
						resources: {requests: {cpu: "10m", memory: "32Mi"}, limits: memory: "256Mi"}
						volumeMounts: [
							{name: "spire-agent-socket", mountPath: "/run/spire/agent", readOnly: true},
							{name: "peer-root", mountPath: "/run/envd/peer-root", readOnly: true},
							{name: "spec-key", mountPath: "/run/envd/spec-key", readOnly: true},
							{name: "operator-key", mountPath: "/run/envd/operator-key", readOnly: true},
							{name: "envd-api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
							{name: "bundle-store-token", mountPath: "/var/run/secrets/bundle-store", readOnly: true},
						]
					}]
					volumes: [
						{name: "peer-root", configMap: name: "peer-root"},
						{name: "spec-key", configMap: name: "mgmt-spec-key"},
						{name: "operator-key", configMap: name: "operator-key"},
						// The bundle store accepts this token only for the audience bundle-store, and only from envd.
						{name: "bundle-store-token", projected: sources: [
							{serviceAccountToken: {path: "token", audience: "bundle-store", expirationSeconds: 600}},
						]},
						{name: "envd-api-token", projected: lib.#ProjectedToken & {#expirationSeconds: 3600}},
					]
				}
			}
		}
	}

	let sc = lib.#SpireSidecar & {
		workload:    deployment
		name:        "envd"
		mode:        "k8s_psat"
		server:      lib.#LocalSpireServer
		trustDomain: s.trustDomain
		bundle:      ownRoot.pem
		"cluster":   cluster.name
		values:      facts.value
	}

	let specKey = {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			name:      "mgmt-spec-key"
			namespace: _namespace
			annotations: "poc.internal/spec-key-sha256": specSum
		}
		data: "spec.pub": mk.pub
	}
	let operatorKey = {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata:   {name: "operator-key", namespace: _namespace}
		data: "keys.pub": strings.Join(ok.keys, "\n") + "\n"
	}

	// The envd policy. Flow N30 reaches the API node port of mgmtd. Flow N31 reaches the API server for ConfigMap
	// cell-records: its node address, and the ClusterIP of its Service on 443. Flow N39 reaches the cell gateway on
	// 8452. Flow N35 is allow-dns, apart from this policy. Flow N8 reaches the SPIRE server for the sidecar, and N11
	// the collector. Flow N23 admits the node addresses on the health port for the kubelet probes. Flow N48 reaches
	// the registry mirror on 5000, and flow N46 the bundle store on 5000.
	let policy = netv1.#NetworkPolicy & {
		apiVersion: "networking.k8s.io/v1"
		kind:       "NetworkPolicy"
		metadata:   {name: "envd", namespace: _namespace}
		spec: {
			podSelector: matchLabels: _envdLabels
			policyTypes: ["Ingress", "Egress"]
			ingress:     [{from: cf.nodePeers, ports: [{protocol: "TCP", port: 8080}]}]
			egress: list.Concat([
				[{to: [{ipBlock: cidr: "\(mgmtNode.ip)/32"}], ports: [{protocol: "TCP", port: _apiPort}]}],
				cf.apiServer,
				[
					{to: [_peerOf & {#ns: "spire-system", #app: "spire-server"}], ports: [{protocol: "TCP", port: 8081}]},
					{to: [_peerOf & {#ns: "gateway-system", #app: "cell-gateway"}], ports: [{protocol: "TCP", port: 8452}]},
					{to: [_peerOf & {#ns: "observability-system", #app: "otel-collector"}], ports: [{protocol: "TCP", port: 4317}]},
					{to: [{ipBlock: cidr: "\(mirror.ip)/32"}], ports: [{protocol: "TCP", port: 5000}]},
					{to: [_peerOf & {#ns: "cell-system", #app: "bundle-store"}], ports: [{protocol: "TCP", port: 5000}]},
				],
			])
		}
	}

	// A harness plane policy of role cp selects every pod of its namespace. It holds ingress rules, or egress rules
	// with #egress.
	let plane = {
		#ns:     string
		#name:   string
		#egress: *false | true
		#rules:  [...]
		out: netv1.#NetworkPolicy & {
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata:   {name: #name, namespace: #ns}
			spec: {
				podSelector: {}
				if !#egress {
					policyTypes: ["Ingress"]
					ingress:     #rules
				}
				if #egress {
					policyTypes: ["Egress"]
					egress:      #rules
				}
			}
		}
	}
	let cellPeers = (_ipPeers & {#ips: cellIPs}).out
	let planes = list.Concat([
		[
			(plane & {#ns: "cell-system", #name: "plane-envd-store", #rules: [{from: [_envdPeer], ports: [{protocol: "TCP", port: 5000}]}]}).out,
			(plane & {#ns: "spire-system", #name: "plane-envd", #rules: [{from: [_envdPeer], ports: [{protocol: "TCP", port: 8081}]}]}).out,
		],
		[if len(workloadPeers) > 0 {
			(plane & {#ns: "spire-system", #name: "plane-workloads", #rules: [{from: workloadPeers, ports: [{protocol: "TCP", port: 8081}]}]}).out
		}],
		[if len(live) > 0 for p in [
			(plane & {#ns: "spire-system", #name: "plane-cells", #rules: [{from: cellPeers, ports: [{protocol: "TCP", port: 8081}]}]}).out,
			(plane & {#ns: "relay-system", #name: "plane-cells", #rules: [{from: cellPeers, ports: routePorts}]}).out,
		] {p}],
		[(plane & {#ns: "relay-system", #name: "plane-upstream", #egress: true, #rules: [{to: [{ipBlock: cidr: "\(mgmtNode.ip)/32"}], ports: targetPorts}]}).out],
	])

	objects: (lib.#Harness & {component: "envd", in: list.Concat([
		[
			corev1.#Namespace & {
				apiVersion: "v1"
				kind:       "Namespace"
				metadata: {
					name: _namespace
					labels: {
						"istio-injection":                    "disabled"
						"pod-security.kubernetes.io/enforce": "restricted"
					}
				}
			},
			corev1.#ServiceAccount & {
				apiVersion:                   "v1"
				kind:                         "ServiceAccount"
				metadata:                     {name: "envd", namespace: _namespace}
				automountServiceAccountToken: false
			},
			// envd writes the records as ConfigMap cell-records in spire-system. Create cannot name the object, and get
			// and update name only that one. envd also gets ConfigMap attest-hints, which it creates empty and the SPIRE
			// server patches.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "envd-records", namespace: "spire-system"}
				rules: [
					{apiGroups: [""], resources: ["configmaps"], verbs: ["create"]},
					{apiGroups: [""], resources: ["configmaps"], resourceNames: ["cell-records"], verbs: ["get", "update"]},
					{apiGroups: [""], resources: ["configmaps"], resourceNames: ["attest-hints"], verbs: ["get"]},
				]
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "envd-records", namespace: "spire-system"}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "envd-records"}
				subjects:   _envd
			},
			// envd reads the signed local revocation entries from ConfigMap local-revocations, which only the operator
			// scripts on the Mac write. Get names only that object.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "envd-revocations", namespace: _namespace}
				rules:      [{apiGroups: [""], resources: ["configmaps"], resourceNames: ["local-revocations"], verbs: ["get"]}]
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "envd-revocations", namespace: _namespace}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "envd-revocations"}
				subjects:   _envd
			},
			// The apply engine lists the Applications and asks Argo CD for a hard refresh of root. On a rollback it
			// terminates the running sync operation of root and of the component Applications. Nothing else in argocd.
			// The right to patch also covers the spec of these Applications, which is no more than patch on root
			// gives, because root writes the spec of each component Application.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "envd-argocd", namespace: "argocd"}
				rules: [
					{apiGroups: ["argoproj.io"], resources: ["applications"], verbs: ["list"]},
					{apiGroups: ["argoproj.io"], resources: ["applications"], resourceNames: apps.out, verbs: ["patch"]},
				]
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "envd-argocd", namespace: "argocd"}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "envd-argocd"}
				subjects:   _envd
			},
			// The engine reads the NetworkPolicies that carry the harness label in every namespace, so that no bundle
			// blocks a plane flow.
			rbacv1.#ClusterRole & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "ClusterRole"
				metadata: name: "envd-netpol-read"
				rules: [{apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["list"]}]
			},
			rbacv1.#ClusterRoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "ClusterRoleBinding"
				metadata: name: "envd-netpol-read"
				roleRef:  {apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "envd-netpol-read"}
				subjects: _envd
			},
			// The engine keeps its state in ConfigMap bundle-state. Create cannot name the object, and get and update
			// name only that one.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "envd-bundle-state", namespace: _namespace}
				rules: [
					{apiGroups: [""], resources: ["configmaps"], verbs: ["create"]},
					{apiGroups: [""], resources: ["configmaps"], resourceNames: ["bundle-state"], verbs: ["get", "update"]},
				]
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "envd-bundle-state", namespace: _namespace}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "envd-bundle-state"}
				subjects:   _envd
			},
		],
		sc.objects,
		[peer.configMap, specKey, operatorKey, policy],
		[
			netv1.#NetworkPolicy & {
				apiVersion: "networking.k8s.io/v1"
				kind:       "NetworkPolicy"
				metadata:   {name: "default-deny", namespace: _namespace}
				spec: {
					podSelector: {}
					policyTypes: ["Ingress", "Egress"]
				}
			},
			// Flow N35: every pod of the namespace resolves names through the cluster DNS.
			netv1.#NetworkPolicy & {
				apiVersion: "networking.k8s.io/v1"
				kind:       "NetworkPolicy"
				metadata:   {name: "allow-dns", namespace: _namespace}
				spec: {
					podSelector: {}
					policyTypes: ["Egress"]
					egress:      [cf.dns]
				}
			},
		],
		planes,
		guard.objects,
	])}).out
}
