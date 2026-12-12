@extern(embed)

// Package argocdagent is the argocd-agent component, a harness component of a cell in the namespace argocd: the
// Argo CD Agent, with cell-proxy and a cluster_jwt SPIRE agent sidecar, which gives cell-proxy the SVID
// spiffe://dev.env.poc.internal/cell/<cell>/argocd-agent. It ports components/argocd-agent/render.sh.
//
// The agent runs in autonomous mode with the namespace argocd, and sends the child Applications there to the
// principal in management. It speaks plaintext gRPC to cell-proxy on 127.0.0.1:8443. cell-proxy dials the relay of
// the environment control plane on 30443 with SPIFFE mTLS, and accepts only the exact server ID
// spiffe://mgmt.poc.internal/argocd/principal, chained to ConfigMap mgmt-root.
//
// The read rules let the resource proxy of the central view read the live objects of the cell. The component
// derives them from the kinds of the bundles of the last hydrate (fact bundle-objects/<cell>, build/<cell>/bundles)
// and of the app class of the allow-list (config/cue/policy), and maps each kind to its resource through
// a CRD of the bundles or kubectl api-resources of the cell (fact api-resources/<cell>), as render.sh did. Once every
// Argo CD component of a cell renders in CUE, the objects can come from the render itself instead. guard.yaml, the
// view guard, is embedded as text. Every object and the pod template carry the harness label.
package argocdagent

import (
	"list"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/policy"
	"cell.poc.internal/config/cue/schema"
)

_guard: _ @embed(file="guard.yaml", type=text)

_namespace: "argocd"
_envTD:     "dev.env.poc.internal"
_mgmtTD:    "mgmt.poc.internal"
_relayPort: 30443
_collector: {
	namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
	podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
}
_account: [{kind: "ServiceAccount", name: "argocd-agent", namespace: _namespace}]

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	common:  _
	facts:   _

	checks: {
		sidecar:                                                                                              sc.checks
		read:                                                                                                 readRules.checks
		"the bundles hold a bundle other than argocd-agent. Run: CELL=\(cluster.name) mise run cell:hydrate": true & len(readRules.in) > 0
	}

	// The facts: the node address of the SPIRE server cluster, the roots of the management trust domain as
	// ConfigMap mgmt-root, the roots of the environment trust domain for the sidecar, the images, and the inputs of
	// the read rules.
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
	facts: need: "argocd-agent": list.Concat([cf.need, envNode.need, mgmtRoot.need, envRoot.need, proxy.need, sc.need,
		["bundle-objects/\(cluster.name)", "api-resources/\(cluster.name)"]])

	// The pod mounts no token for this account. The agent container and the cell-proxy container each get a
	// projected API token, and no other container of the pod does. cell-proxy asks the API server for one token of
	// its own pod for each stream, which proves the pod to the principal (--proof).
	let deployment = appsv1.#Deployment & {
		apiVersion: "apps/v1"
		kind:       "Deployment"
		metadata: {
			name:      "argocd-agent"
			namespace: _namespace
			labels: "app.kubernetes.io/name": "argocd-agent"
		}
		spec: {
			replicas: 1
			// The principal holds one session for each agent, so two pods would displace each other.
			strategy: type: "Recreate"
			selector: matchLabels: "app.kubernetes.io/name": "argocd-agent"
			template: {
				metadata: {
					labels: "app.kubernetes.io/name":             "argocd-agent"
					annotations: "poc.internal/peer-root-sha256": mgmtRoot.sha256
				}
				spec: {
					serviceAccountName:           "argocd-agent"
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [
						{
							// The image user is 999. gRPC compression stays off: cell-proxy reads the RefreshToken message,
							// and refuses a compressed one.
							name:  "argocd-agent"
							image: common.argocdAgent.image
							args: [
								"agent",
								"--agent-mode=autonomous",
								"--creds=header:",
								"--insecure-plaintext",
								"--server-address=127.0.0.1",
								"--server-port=8443",
								"--namespace=argocd",
								"--redis-addr=argocd-redis:6379",
								"--redis-creds-dir-path=/run/argocd-agent/redis",
								"--enable-compression=false",
								"--metrics-port=8181",
								"--healthz-port=8002",
								"--log-format=json",
							]
							ports: [{name: "metrics", containerPort: 8181}]
							// /healthz answers 200 only while the stream to the principal is up. The probes read the
							// metrics port instead, so a lost stream does not take the pod out of service.
							readinessProbe: {
								exec: command: ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8181/metrics"]
								periodSeconds:  10
								timeoutSeconds: 5
							}
							livenessProbe: {
								exec: command: ["wget", "-q", "-O", "/dev/null", "http://127.0.0.1:8181/metrics"]
								initialDelaySeconds: 30
								periodSeconds:       30
								timeoutSeconds:      5
							}
							securityContext: {
								runAsUser:                999
								runAsGroup:               999
								allowPrivilegeEscalation: false
								readOnlyRootFilesystem:   true
								capabilities: drop: ["ALL"]
							}
							resources: {requests: {cpu: "20m", memory: "64Mi"}, limits: memory: "256Mi"}
							volumeMounts: [
								{name: "agent-api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
								{name: "redis-auth", mountPath: "/run/argocd-agent/redis", readOnly: true},
							]
						},
						{
							// The argocd-agent entry selects unix:uid:65532, the user of the ko base image.
							name:  "cell-proxy"
							image: proxy.ref
							args: [
								"spiffe-client",
								"--listen=127.0.0.1:8443",
								"--upstream=\(envNode.ip):\(_relayPort)",
								"--expect-id=spiffe://mgmt.poc.internal/argocd/principal",
								"--peer-bundle=/run/cell-proxy/mgmt-root/root.crt",
								"--peer-trust-domain=mgmt.poc.internal",
								"--proof",
							]
							env: [
								{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
								{name: "OTEL_SERVICE_NAME", value: "cell-proxy-agent"},
								lib.#PodIdentityEnv.podName,
								lib.#PodIdentityEnv.podUID,
								lib.#PodIdentityEnv.podNamespace,
								lib.#PodIdentityEnv.serviceAccount,
								{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
							]
							securityContext: {
								runAsUser:                65532
								runAsGroup:               65532
								allowPrivilegeEscalation: false
								readOnlyRootFilesystem:   true
								capabilities: drop: ["ALL"]
							}
							resources: {requests: {cpu: "10m", memory: "32Mi"}, limits: memory: "128Mi"}
							volumeMounts: [
								{name: "spire-agent-socket", mountPath: "/run/spire/agent", readOnly: true},
								{name: "mgmt-root", mountPath: "/run/cell-proxy/mgmt-root", readOnly: true},
								{name: "proof-api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
							]
						},
					]
					volumes: [
						{name: "mgmt-root", configMap: name: "mgmt-root"},
						{name: "redis-auth", secret: {secretName: "argocd-redis", items: [{key: "auth", path: "auth"}]}},
						{name: "proof-api-token", projected: lib.#ProjectedToken & {#expirationSeconds: 3600}},
						{name: "agent-api-token", projected: lib.#ProjectedToken & {#expirationSeconds: 3600}},
					]
				}
			}
		}
	}

	let sc = lib.#SpireSidecar & {
		workload:    deployment
		name:        "argocd-agent"
		mode:        "cluster_jwt"
		server:      {address: envNode.ip, port: lib.#SpireNodePort}
		trustDomain: _envTD
		bundle:      envRoot.pem
		cell:        cluster.name
		env:         common.env
		values:      facts.value
	}

	// The bundle of this component is not an input of its own rules.
	let readRules = #ReadRules & {
		in:        [for o in facts.value["bundle-objects/\(cluster.name)"] if o.bundle != "argocd-agent" {o}]
		allow:     policy.allow
		resources: facts.value["api-resources/\(cluster.name)"]
	}

	objects: (lib.#Harness & {component: "argocd-agent", in: list.Concat([
		[
			corev1.#ServiceAccount & {
				apiVersion:                   "v1"
				kind:                         "ServiceAccount"
				metadata:                     {name: "argocd-agent", namespace: _namespace}
				automountServiceAccountToken: false
			},
			// The agent watches and mirrors the Applications of argocd, and reads the AppProjects and ConfigMaps
			// there. It has no write verb on Applications. The principal sends an event for each change of a mirrored
			// Application, and the agent would write the Application of the cell for each one. Without the verbs, the
			// agent logs a Forbidden and changes nothing. The policy argocd-agent-read-only denies the same writes a
			// second time. The agent also cannot start without list and watch on Secrets, because it syncs a
			// repository informer. It has no get verb, and the policy argocd-secrets-allowed keeps the Secrets of
			// argocd to a closed set. The agent sends no Secret to the principal.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "argocd-agent", namespace: _namespace}
				rules: [
					{apiGroups: ["argoproj.io"], resources: ["applications"], verbs: ["get", "list", "watch"]},
					{apiGroups: ["argoproj.io"], resources: ["appprojects"], verbs: ["get", "list", "watch"]},
					{apiGroups: [""], resources: ["configmaps"], verbs: ["get", "list", "watch"]},
					{apiGroups: [""], resources: ["secrets"], verbs: ["list", "watch"]},
				]
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "argocd-agent", namespace: _namespace}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "argocd-agent"}
				subjects:   _account
			},
			// Flow N20, on the agent pod only. The namespace policies argocd and allow-from-nodes exclude the agent
			// pod, so this policy and allow-dns hold every rule of the pod. The pod admits the collector of the
			// cluster on the metrics port (flow N15) and no other ingress, so no other pod reaches the metrics port,
			// the health port or the profiling endpoints. Its egress is the relay node port and the SPIRE node port of
			// the environment control plane, the API server, the cell argocd-redis and the collector. It cannot reach
			// the bundle store or any other argocd pod.
			netv1.#NetworkPolicy & {
				apiVersion: "networking.k8s.io/v1"
				kind:       "NetworkPolicy"
				metadata:   {name: "argocd-agent", namespace: _namespace}
				spec: {
					podSelector: matchLabels: "app.kubernetes.io/name": "argocd-agent"
					policyTypes: ["Ingress", "Egress"]
					ingress:     [{from: [_collector], ports: [{protocol: "TCP", port: 8181}]}]
					egress: list.Concat([
						[{
							to:    [{ipBlock: cidr: "\(envNode.ip)/32"}]
							ports: [{protocol: "TCP", port: _relayPort}, {protocol: "TCP", port: lib.#SpireNodePort}]
						}],
						cf.apiServer,
						[
							{
								to:    [{podSelector: matchLabels: "app.kubernetes.io/name": "argocd-redis"}]
								ports: [{protocol: "TCP", port: 6379}]
							},
							{to: [_collector], ports: [{protocol: "TCP", port: 4317}]},
						],
					])
				}
			},
		],
		sc.objects,
		[mgmtRoot.configMap],
		readRules.objects,
		(schema.#Upstream & {text: _guard, tokens: {"@POC_ENV@": common.env, "@CELL_NAME@": cluster.name}}).objects,
	])}).out
}

// #ReadRules derives the read rules of the central view from in, the objects of the bundles as fact bundle-objects
// summarises them, as objects: one Role and RoleBinding argocd-agent-read in each namespace, and one ClusterRole and
// ClusterRoleBinding argocd-agent-read for the cluster-scoped kinds and namespaces. Every rule is get, list and
// watch. No rule names Secrets, Events, or a subresource such as pods/exec, pods/attach, pods/portforward or
// */proxy. An object with a harness label is skipped. The kinds of the app class of allow (allow.json) are added in
// each of its namespaces: the app class has no bundle in the build, and the view reads it too. resources maps the
// built-in kinds, as kubectl api-resources prints them; a CRD of in comes first.
#ReadRules: {
	in:        [...{apiVersion: string, kind: string, ns: string, harness: string, crd?: {...}, ...}]
	allow:     {classes: {...}, ...}
	resources: [...{group: string, kind: string, plural: string, namespaced: bool}]

	let kept = [for o in in if o.harness == "" {o}]
	let groupOf = {
		#apiVersion: string
		out:         [if strings.Contains(#apiVersion, "/") {strings.Split(#apiVersion, "/")[0]}, ""][0]
	}
	let crds = [for o in kept for k, crd in o if k == "crd" {
		group:      crd.group
		kind:       crd.kind
		plural:     crd.plural
		namespaced: crd.scope == "Namespaced"
	}]
	let table = list.Concat([crds, resources])
	let items = list.Concat([
		[for o in kept {group: (groupOf & {#apiVersion: o.apiVersion}).out, kind: o.kind, ns: o.ns}],
		[for _, c in allow.classes if c.project == "cell-app" for k in c.namespacedKinds for n in c.objectNamespaces {
			let parts = strings.Split(k, "/")
			group: [if len(parts) > 1 {parts[0]}, ""][0]
			kind:  parts[len(parts)-1]
			ns:    n
		}],
	])

	// The resource of each item: the first CRD, then the first built-in kind, of its group and kind.
	let resolved = [for i in items {
		let found = [for r in table if r.group == i.group && r.kind == i.kind {r}]
		item:  i
		known: len(found) > 0
		if known {
			group:  i.group
			plural: found[0].plural
			ns:     [if found[0].namespaced {i.ns}, ""][0]
			// A namespaced kind with no namespace would get a cluster-wide rule.
			unscoped: found[0].namespaced && i.ns == ""
		}
	}]
	checks: {
		for r in resolved {
			"a resource exists for the kind \(r.item.kind) of the group \"\(r.item.group)\"": true & r.known
			if r.known {
				"the \(r.item.kind) objects of the bundles have a namespace, as their kind is namespaced": true & !r.unscoped
			}
		}
		for ns, groups in tree for g, plurals in groups for p, _ in plurals {
			"the read rule \(p) names no subresource": true & !strings.Contains(p, "/")
		}
	}

	// The granted resources by namespace, group and plural, so each appears once. Secrets and Events are never
	// granted. The view lists namespaces everywhere.
	tree: {
		for r in resolved if r.known
		if !((r.group == "" && (r.plural == "secrets" || r.plural == "events")) || r.group == "events.k8s.io") {
			(r.ns): (r.group): (r.plural): true
		}
		"": "": namespaces: true
	}

	let rbac = "rbac.authorization.k8s.io"
	objects: list.Concat([for ns in list.SortStrings([for k, _ in tree {k}]) {
		let ruleList = [for g in list.SortStrings([for k, _ in tree[ns] {k}]) {
			apiGroups: [g]
			resources: list.SortStrings([for p, _ in tree[ns][g] {p}])
			verbs:     ["get", "list", "watch"]
		}]
		[
			if ns == "" {
				{
					apiVersion: "\(rbac)/v1"
					kind:       "ClusterRole"
					metadata: name: "argocd-agent-read"
					rules: ruleList
				}
			},
			if ns == "" {
				{
					apiVersion: "\(rbac)/v1"
					kind:       "ClusterRoleBinding"
					metadata: name: "argocd-agent-read"
					roleRef:  {apiGroup: rbac, kind: "ClusterRole", name: "argocd-agent-read"}
					subjects: _account
				}
			},
			if ns != "" {
				{
					apiVersion: "\(rbac)/v1"
					kind:       "Role"
					metadata:   {name: "argocd-agent-read", namespace: ns}
					rules:      ruleList
				}
			},
			if ns != "" {
				{
					apiVersion: "\(rbac)/v1"
					kind:       "RoleBinding"
					metadata:   {name: "argocd-agent-read", namespace: ns}
					roleRef:    {apiGroup: rbac, kind: "Role", name: "argocd-agent-read"}
					subjects:   _account
				}
			},
		]
	}])
}
