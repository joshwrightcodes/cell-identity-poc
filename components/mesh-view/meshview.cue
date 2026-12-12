@extern(embed)

// Package meshview is the mesh-view component, a harness component of a cell: the tunnel that the mesh view of
// management reads the cell through. It ports components/mesh-view/render.sh, and owns the namespace
// mesh-view-system alone.
//
// The tunnel is cell-proxy in tunnel mode with a cluster_jwt SPIRE agent sidecar, which gives it the SVID
// spiffe://dev.env.poc.internal/cell/<cell>/mesh-view. cell-proxy dials the relay of the environment control plane
// on 30445 with SPIFFE mTLS, and accepts only the exact server ID spiffe://mgmt.poc.internal/kiali, chained to the
// roots in ConfigMap mgmt-root. It serves the requests that arrive through the tunnel to the Kubernetes API of the
// cell, with the token of its own pod. The allow-list of the tunnel and the ClusterRole mesh-view-read both limit
// those requests to reads of the kinds that Kiali shows. guard.yaml, the read-only guard of the ServiceAccount, is
// embedded as text. Every object and the pod template carry the harness label.
package meshview

import (
	"list"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_guard: _ @embed(file="guard.yaml", type=text)

_namespace: "mesh-view-system"
_envTD:     "dev.env.poc.internal"
_mgmtTD:    "mgmt.poc.internal"
_relayPort: 30445
_verbs:     ["get", "list", "watch"]

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	common:  _
	facts:   _

	checks: sidecar: sc.checks

	// The facts: the node address of the SPIRE server cluster, where cell-proxy dials the relay and the agent the
	// server; the roots of the management trust domain as ConfigMap mgmt-root; the roots of the environment trust
	// domain for the sidecar; and the images.
	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
	let envNode = lib.#NodeIP & {"cluster": cluster.spireServerCluster, values: facts.value}
	let mgmtRoot = lib.#PeerRoot & {
		cluster:     "management"
		trustDomain: _mgmtTD
		values:      facts.value
		name:        "mgmt-root"
		namespace:   _namespace
	}
	let envRoot = lib.#PeerRoot & {"cluster": cluster.spireServerCluster, trustDomain: _envTD, values: facts.value}
	let proxy = lib.#Image & {repo: "cell-proxy", values: facts.value}
	facts: need: "mesh-view": list.Concat([cf.need, envNode.need, mgmtRoot.need, envRoot.need, proxy.need, sc.need])

	let deployment = appsv1.#Deployment & {
		apiVersion: "apps/v1"
		kind:       "Deployment"
		metadata: {
			name:      "mesh-view"
			namespace: _namespace
			labels: "app.kubernetes.io/name": "mesh-view"
		}
		spec: {
			replicas: 1
			strategy: type: "Recreate"
			selector: matchLabels: "app.kubernetes.io/name": "mesh-view"
			template: {
				metadata: {
					labels: "app.kubernetes.io/name":             "mesh-view"
					annotations: "poc.internal/peer-root-sha256": mgmtRoot.sha256
				}
				spec: {
					serviceAccountName: "mesh-view"
					// The default token mount stays off, and the cell-proxy container mounts the token as a projected
					// volume. The SPIRE agent sidecar mounts a token of the same ServiceAccount too, for its cluster_jwt
					// plugin. The guard mesh-view-read-only limits what that token can create.
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [{
						// The mesh-view entry selects unix:uid:65532, the user of the ko base image.
						name:  "cell-proxy"
						image: proxy.ref
						args: [
							"tunnel",
							"--upstream=\(envNode.ip):\(_relayPort)",
							"--expect-id=spiffe://mgmt.poc.internal/kiali",
							"--peer-bundle=/run/cell-proxy/mgmt-root/root.crt",
							"--peer-trust-domain=mgmt.poc.internal",
							// A dead path ends the tunnel after 15 seconds, well inside one SVID life of 1 minute.
							"--read-idle=10s",
							"--ping-timeout=5s",
							"--proof",
						]
						env: [
							{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
							{name: "OTEL_SERVICE_NAME", value: "cell-proxy-mesh-tunnel"},
							// Each pod gets its own metric series, so a counter that starts again after a restart never
							// continues the series of the pod before it.
							lib.#PodIdentityEnv.podName,
							{name: "OTEL_RESOURCE_ATTRIBUTES", value: "service.instance.id=$(POD_NAME)"},
							lib.#PodIdentityEnv.podUID,
							lib.#PodIdentityEnv.podNamespace,
							lib.#PodIdentityEnv.serviceAccount,
							{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
						]
						// The tunnel serves its own state on 127.0.0.1:18099, and mise run mesh:status reads it with
						// cell-proxy tunnel-status. The startup and readiness probes run whoami, which asks the Workload
						// API for the SVIDs of the pod, so a pod whose SPIRE agent serves no identity is not Ready. The
						// liveness probe runs tunnel-status, which answers from that local listener with or without a
						// tunnel and reads no Workload API. So a SPIRE agent that is down in a cell island restarts no
						// container. No probe reads the tunnel state as up or down: a cell that starts before the hub has
						// no tunnel, and it must still become Ready.
						startupProbe: {
							exec: command: ["/ko-app/cell-proxy", "whoami"]
							periodSeconds:    5
							timeoutSeconds:   5
							failureThreshold: 60
						}
						readinessProbe: {
							exec: command: ["/ko-app/cell-proxy", "whoami"]
							periodSeconds:  10
							timeoutSeconds: 5
						}
						livenessProbe: {
							exec: command: ["/ko-app/cell-proxy", "tunnel-status"]
							periodSeconds:    30
							timeoutSeconds:   5
							failureThreshold: 4
						}
						securityContext: {
							runAsUser:                65532
							runAsGroup:               65532
							allowPrivilegeEscalation: false
							readOnlyRootFilesystem:   true
							capabilities: drop: ["ALL"]
						}
						resources: {requests: {cpu: "20m", memory: "32Mi"}, limits: memory: "256Mi"}
						volumeMounts: [
							{name: "spire-agent-socket", mountPath: "/run/spire/agent", readOnly: true},
							{name: "mgmt-root", mountPath: "/run/cell-proxy/mgmt-root", readOnly: true},
							{name: "kube-api-access", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
						]
					}]
					volumes: [
						{name: "mgmt-root", configMap: name: "mgmt-root"},
						{name: "kube-api-access", projected: lib.#ProjectedToken & {#expirationSeconds: 3600, defaultMode: 0o444}},
					]
				}
			}
		}
	}

	let sc = lib.#SpireSidecar & {
		workload:    deployment
		name:        "mesh-view"
		mode:        "cluster_jwt"
		server:      {address: envNode.ip, port: lib.#SpireNodePort}
		trustDomain: _envTD
		bundle:      envRoot.pem
		cell:        cluster.name
		env:         common.env
		values:      facts.value
	}

	let policy = netv1.#NetworkPolicy & {
		apiVersion: "networking.k8s.io/v1"
		kind:       "NetworkPolicy"
		metadata: namespace: _namespace
	}

	let accountSubject = [{kind: "ServiceAccount", name: "mesh-view", namespace: _namespace}]

	objects: (lib.#Harness & {component: "mesh-view", in: list.Concat([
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
			policy & {
				metadata: name: "default-deny"
				spec: {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
			},
			// Flow N24: every pod resolves the Service names of its peers.
			policy & {
				metadata: name: "allow-dns"
				spec: {podSelector: {}, policyTypes: ["Egress"], egress: [cf.dns]}
			},
			// The tunnel pod accepts no connection: the probes run inside the pod, and the tunnel is an outbound
			// connection. Flow N22: it reaches the relay and the SPIRE server of the environment control plane by node
			// address, and the API server of this cell. Flow N11: it exports its own OTLP to the collector.
			policy & {
				metadata: name: "mesh-view"
				spec: {
					podSelector: matchLabels: "app.kubernetes.io/name": "mesh-view"
					policyTypes: ["Ingress", "Egress"]
					egress: list.Concat([
						[{
							to:    [{ipBlock: cidr: "\(envNode.ip)/32"}]
							ports: [{protocol: "TCP", port: _relayPort}, {protocol: "TCP", port: lib.#SpireNodePort}]
						}],
						cf.apiServer,
						[{
							to: [{
								namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
								podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
							}]
							ports: [{protocol: "TCP", port: 4317}]
						}],
					])
				}
			},
			corev1.#ServiceAccount & {
				apiVersion:                   "v1"
				kind:                         "ServiceAccount"
				metadata:                     {name: "mesh-view", namespace: _namespace}
				automountServiceAccountToken: false
			},
			// The kinds that the tunnel allow-list of cell-proxy admits, as get, list and watch. A render test compares
			// these rules with the allow-list (cellproxy.ReadResources), so the two cannot differ. The ClusterRole
			// holds no ConfigMap and no Secret: Role mesh-view-read in istio-system grants ConfigMaps there alone.
			rbacv1.#ClusterRole & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "ClusterRole"
				metadata: name: "mesh-view-read"
				rules: [for r in [
					{apiGroups: [""], resources: ["namespaces", "pods", "replicationcontrollers", "services"]},
					{apiGroups: ["admissionregistration.k8s.io"], resources: ["mutatingwebhookconfigurations"]},
					{apiGroups: ["apps"], resources: ["daemonsets", "deployments", "replicasets", "statefulsets"]},
					{apiGroups: ["batch"], resources: ["cronjobs", "jobs"]},
					{apiGroups: ["extensions.istio.io"], resources: ["trafficextensions", "wasmplugins"]},
					{apiGroups: ["gateway.networking.k8s.io"], resources: ["gatewayclasses", "gateways", "grpcroutes", "httproutes", "referencegrants", "tcproutes", "tlsroutes", "udproutes"]},
					{apiGroups: ["inference.networking.k8s.io"], resources: ["inferencepools"]},
					{apiGroups: ["networking.istio.io"], resources: ["destinationrules", "envoyfilters", "gateways", "serviceentries", "sidecars", "virtualservices", "workloadentries", "workloadgroups"]},
					{apiGroups: ["security.istio.io"], resources: ["authorizationpolicies", "peerauthentications", "requestauthentications"]},
					{apiGroups: ["telemetry.istio.io"], resources: ["telemetries"]},
				] {r & {verbs: _verbs}}]
			},
			rbacv1.#ClusterRoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "ClusterRoleBinding"
				metadata: name: "mesh-view-read"
				roleRef:  {apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "mesh-view-read"}
				subjects: accountSubject
			},
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "mesh-view-read", namespace: "istio-system"}
				rules:      [{apiGroups: [""], resources: ["configmaps"], verbs: _verbs}]
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "mesh-view-read", namespace: "istio-system"}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "mesh-view-read"}
				subjects:   accountSubject
			},
		],
		(schema.#Upstream & {text: _guard, tokens: {"@POC_ENV@": common.env, "@CELL_NAME@": cluster.name}}).objects,
		sc.objects,
		[mgmtRoot.configMap],
	])}).out
}
