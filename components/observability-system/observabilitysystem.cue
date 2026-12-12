// Package observabilitysystem is the observability-system component of the base cell, at wave 3: the collector
// and the NetworkPolicies of the namespace. It ports components/observability-system/render.sh. Namespace
// observability-system comes from the namespaces component.
//
// Every cluster runs the OpenTelemetry collector as a StatefulSet on the Kubernetes distribution image, with a
// persistent queue on its own volume. It stays outside the mesh, because Envoy sends traces and access logs to it in
// plaintext, and it has no SPIRE sidecar: the uplink carries its signals out of the cluster. config.cue holds the
// config and says what each part does.
//
// Source attributes by plane:
//
//	management   k8s.cluster.name, platform.plane
//	environment  k8s.cluster.name, platform.plane, deployment.environment.name (POC_ENV)
//	cell         k8s.cluster.name, platform.plane, deployment.environment.name, platform.cell
//
// The policies of the namespace are the default deny, DNS for every pod except lgtm (the store has no egress), the
// node addresses for probes (every pod except lgtm, the gateway, the collector and the uplink, which each have their
// own probe rule), flow N11 in (the senders, the gateway or the uplink, and the bundle store on 4318), and flows
// N10, N15, N16 and N19 out.
package observabilitysystem

import (
	"crypto/sha256"
	"encoding/hex"
	"list"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"cell.poc.internal/config/cue/schema"
)

_namespace:      "observability-system"
_collectorImage: "docker.io/otel/opentelemetry-collector-k8s:0.164.0@sha256:8f7e5aaac0302f090164d5f9c14e4437d8037c5aaa2d025fc3ad74c1922602eb"

// The uplink listens here. Only the collector may reach the port.
_uplinkHost: "otel-uplink.observability-system.svc.cluster.local"
_uplinkPort: 4319

// The scrape jobs that a cluster may name in its collector settings.
_jobs: ["argocd-central", "argocd-agent", "argocd-agent-principal", "spire-server"]

// The namespaces whose Envoy metrics the collector scrapes.
_meshNamespaces: ["apps-demo", "apps-sample", "istio-egress"]

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: collector: _
	common: _
	facts:  _
	apps:   _

	// The settings of the collector, with the apps of the cluster: the collector scrapes the Envoy metrics of each
	// app in the mesh, and takes OTLP from each app with telemetry.
	let c = cluster.collector
	let senders = list.Concat([cluster.collector.senders, [for a in apps if a.telemetry {a.namespace}]])
	let meshNamespaces = list.Concat([_meshNamespaces, [for a in apps if a.mesh {a.namespace}]])

	facts: need: "observability-system": ["cluster/\(cluster.name)"]
	let f = facts.value["cluster/\(cluster.name)"]

	// An empty peer list would admit every peer, so an address list must hold at least one address.
	let nodeIPs = [for ip in strings.Fields(f.NODE_IPS) {ip & schema.#IPv4}] & [_, ...]
	let apiIPs = [for ip in strings.Fields(f.API_SERVER_IPS) {ip & schema.#IPv4}] & [_, ...]
	let dnsServiceIP = f.DNS_SERVICE_IP & schema.#IPv4
	let apiServiceIP = f.API_SERVICE_IP & schema.#IPv4
	let apiServerPort = strconv.Atoi(f.API_SERVER_PORT & =~"^[0-9]+$")

	// The cluster name of the source attributes, which the collector settings may override.
	sourceCluster: *cluster.name | string
	if c.cluster != _|_ {sourceCluster: c.cluster}
	let plane = c.plane
	let hasStore = c.store != _|_
	let hasJob = {for j in _jobs {(j): list.Contains(c.jobs, j)}}

	// The exporter goes to the store in management, and to the uplink everywhere else.
	let storePort = [if hasStore {strconv.Atoi(strings.Split(c.store, ":")[1])}, _uplinkPort][0]

	// The refusals of render.sh.
	checks: {
		"NODE_IPS holds IPv4 addresses":       nodeIPs
		"API_SERVER_IPS holds IPv4 addresses": apiIPs
		"API_SERVER_PORT is a port number":    apiServerPort
		"DNS_SERVICE_IP is an IPv4 address":   dnsServiceIP
		"API_SERVICE_IP is an IPv4 address":   apiServiceIP
		"the cluster name is a DNS label":     sourceCluster & =~"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
		"the plane is known":                  plane & ("management" | "environment" | "cell")
		if plane != "management" {
			"POC_ENV is a short DNS label": common.env & =~"^[a-z0-9][a-z0-9-]{0,30}$"
		}

		// Without a sender no pod could send OTLP.
		"some namespace sends OTLP": c.senders & [_, ...]
		for s in senders {
			"sender \(s) is a namespace name": s & =~"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
		}
		for j in c.jobs {
			"job \(j) is known": true & list.Contains(_jobs, j)
		}

		// Only management exports to the store, and management exports nowhere else.
		"only management has a store": true & (hasStore == (plane == "management"))
		if hasStore {
			"the store is host:port":          c.store & =~"^[a-z0-9.-]+:[1-9][0-9]{0,4}$"
			"the store port is at most 65535": true & storePort <= 65535
		}
	}

	// The attributes of this cluster, in the order of the source attribute table.
	let resource = list.Concat([
		[{key: "k8s.cluster.name", value: sourceCluster}, {key: "platform.plane", value: plane}],
		[if plane != "management" {{key: "deployment.environment.name", value: common.env}}],
		[if plane == "cell" {{key: "platform.cell", value: sourceCluster}}],
	])

	// The smallest resource that leaves the collector: each attribute takes its key, its value and 8 bytes of tags
	// and lengths. A batch of at most _resourceBudget times that size holds at most _resourceBudget resources. The
	// store has no cap on resources, so management exports straight to it in requests up to the cap.
	let minResource = list.Sum([for a in resource {len(a.key) + len(a.value) + 8}])
	let maxBytes = [if hasStore {_exportBytesCap}, list.Min([_resourceBudget * minResource, _exportBytesCap])][0]

	configText: (#Config & {
		in: {
			scrapeJobs: (#ScrapeJobs & {"hasJob": hasJob, "meshNamespaces": meshNamespaces}).out
			alarm:      plane == "management"
			attributes: resource
			endpoint:   [if hasStore {c.store}, "\(_uplinkHost):\(_uplinkPort)"][0]
			minSize:    div(maxBytes, 2)
			maxSize:    maxBytes
		}
	}).text

	let restricted = {
		allowPrivilegeEscalation: false
		readOnlyRootFilesystem:   true
		capabilities: drop: ["ALL"]
	}
	let podLabels = {"app.kubernetes.io/name": "otel-collector"}

	let collectorObjects = [
		corev1.#ServiceAccount & {
			apiVersion:                   "v1"
			kind:                         "ServiceAccount"
			metadata:                     {name: "otel-collector", namespace: _namespace}
			automountServiceAccountToken: false
		},
		// The prometheus receiver lists and watches pods to find its scrape targets, and the k8s_objects receiver lists
		// and watches events.
		rbacv1.#ClusterRole & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "ClusterRole"
			metadata: name: "otel-collector"
			rules: [
				{apiGroups: [""], resources: ["pods", "events"], verbs: ["list", "watch"]},
				{apiGroups: ["events.k8s.io"], resources: ["events"], verbs: ["list", "watch"]},
			]
		},
		rbacv1.#ClusterRoleBinding & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "ClusterRoleBinding"
			metadata: name: "otel-collector"
			roleRef:  {apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "otel-collector"}
			subjects: [{kind: "ServiceAccount", name: "otel-collector", namespace: _namespace}]
		},
		corev1.#ConfigMap & {
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata:   {name: "otel-collector", namespace: _namespace}
			data: "config.yaml": configText
		},
		appsv1.#StatefulSet & {
			apiVersion: "apps/v1"
			kind:       "StatefulSet"
			metadata:   {name: "otel-collector", namespace: _namespace, labels: podLabels}
			spec: {
				serviceName: "otel-collector"
				replicas:    1
				selector: matchLabels: podLabels
				template: {
					metadata: {
						labels: podLabels
						// The collector reads its config at start, so a change of the config restarts the pod.
						annotations: "poc.internal/collector-config-sha256": hex.Encode(sha256.Sum256(configText))
					}
					spec: {
						serviceAccountName:           "otel-collector"
						automountServiceAccountToken: false
						securityContext: {
							runAsNonRoot: true
							runAsUser:    10001
							runAsGroup:   10001
							fsGroup:      10001
							seccompProfile: type: "RuntimeDefault"
						}
						containers: [{
							name:  "otel-collector"
							image: _collectorImage
							args:  ["--config", "/etc/otelcol/config.yaml"]
							// The Go runtime collects harder at 600 MiB, below the memory limit of 768Mi and above the
							// limit of the memory_limiter processor (512 MiB).
							env: [{name: "GOMEMLIMIT", value: "600MiB"}]
							ports: [
								{name: "otlp-grpc", containerPort: 4317},
								{name: "otlp-http", containerPort: 4318},
							]
							// The receiver opens 4317 after the pipelines start, so the probe covers them. The kubelet
							// reaches the port from a node address (flow N23).
							readinessProbe: {
								tcpSocket: port: "otlp-grpc"
								periodSeconds:  10
								timeoutSeconds: 5
							}
							livenessProbe: {
								tcpSocket: port: "otlp-grpc"
								initialDelaySeconds: 30
								periodSeconds:       30
								timeoutSeconds:      5
							}
							securityContext: restricted
							resources:       {requests: {cpu: "50m", memory: "256Mi"}, limits: memory: "768Mi"}
							volumeMounts: [
								{name: "config", mountPath: "/etc/otelcol", readOnly: true},
								{name: "queue", mountPath: "/var/lib/otelcol"},
								// The receivers need an API token. Only this container mounts it.
								{name: "api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
							]
						}]
						volumes: [
							{name: "config", configMap: name: "otel-collector"},
							{name: "api-token", projected: sources: [
								{serviceAccountToken: {path: "token", expirationSeconds: 3600}},
								{configMap: {name: "kube-root-ca.crt", items: [{key: "ca.crt", path: "ca.crt"}]}},
								{downwardAPI: items: [{path: "namespace", fieldRef: fieldPath: "metadata.namespace"}]},
							]},
						]
					}
				}
				// The queue volume holds the file_storage queue and its compaction copy. The claim template is
				// immutable. README.md says how to resize the volume.
				volumeClaimTemplates: [{
					metadata: name: "queue"
					spec: {
						accessModes: ["ReadWriteOnce"]
						resources: requests: storage: "2Gi"
					}
				}]
			}
		},
		corev1.#Service & {
			apiVersion: "v1"
			kind:       "Service"
			metadata:   {name: "otel-collector", namespace: _namespace, labels: podLabels}
			spec: {
				selector: podLabels
				ports: [
					{name: "grpc-otlp", port: 4317, targetPort: "otlp-grpc", appProtocol: "grpc"},
					{name: "http-otlp", port: 4318, targetPort: "otlp-http", appProtocol: "http"},
				]
			}
		},
	]

	let tcp = {
		#p:       int
		protocol: "TCP"
		port:     #p
	}
	let ns = {
		#n: string
		namespaceSelector: matchLabels: "kubernetes.io/metadata.name": #n
	}
	let nsIn = {
		#in: [...string]
		namespaceSelector: matchExpressions: [{key: "kubernetes.io/metadata.name", operator: "In", values: #in}]
	}
	let appIn = {
		#in: [...string]
		podSelector: matchExpressions: [{key: "app.kubernetes.io/name", operator: "In", values: #in}]
	}
	let appIs = {
		#a: string
		podSelector: matchLabels: "app.kubernetes.io/name": #a
	}
	let nodePeers = [for ip in nodeIPs {ipBlock: cidr: "\(ip)/32"}]

	let policies = [
		{
			metadata: name: "default-deny"
			spec: {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
		},
		// Flow N24. The store has no egress, so it resolves no name.
		{
			metadata: name: "allow-dns"
			spec: {
				podSelector: matchExpressions: [{key: "app.kubernetes.io/name", operator: "NotIn", values: ["lgtm"]}]
				policyTypes: ["Egress"]
				egress: [{
					to: [
						ns & {#n: "kube-system", podSelector: matchLabels: "k8s-app": "kube-dns"},
						{ipBlock: cidr: "\(dnsServiceIP)/32"},
					]
					ports: [{protocol: "UDP", port: 53}, {protocol: "TCP", port: 53}]
				}]
			}
		},
		// Flow N23: the kubelet probes each pod from a node address. The store and the gateway probe themselves inside
		// the pod, so they admit no node address. The collector, the uplink and prom-readonly admit a node address on
		// their probe port only.
		{
			metadata: name: "allow-from-nodes"
			spec: {
				podSelector: matchExpressions: [{
					key:      "app.kubernetes.io/name"
					operator: "NotIn"
					values:   ["lgtm", "telemetry-gateway", "otel-collector", "otel-uplink", "prom-readonly"]
				}]
				policyTypes: ["Ingress"]
				ingress:     [{from: nodePeers}]
			}
		},
		// Flow N11 in: only the sender namespaces send OTLP on 4317, because a pod of any other namespace could forge
		// the signals of this cluster through the collector. In a cluster with an uplink, the uplink also reaches
		// the collector. The bundle store sends OTLP over gRPC on 4317 (the store proxy) and over HTTP on 4318 (the
		// registry), and no other pod of its namespace may use them. A node address reaches the probe port only
		// (flow N23).
		{
			metadata: name: "collector"
			spec: {
				podSelector: matchLabels: podLabels
				policyTypes: ["Ingress"]
				ingress: list.Concat([
					[{from: [nsIn & {#in: senders}], ports: [tcp & {#p: 4317}]}],
					[if !hasStore {{from: [appIs & {#a: "otel-uplink"}], ports: [tcp & {#p: 4317}]}}],
					[
						{
							from:  [ns & {#n: "cell-system", podSelector: matchLabels: "app.kubernetes.io/name": "bundle-store"}]
							ports: [tcp & {#p: 4317}, tcp & {#p: 4318}]
						},
						{from: nodePeers, ports: [tcp & {#p: 4317}]},
					],
				])
			}
		},
		// Flows N10 or N19 (the exporter), N15 (the scrape targets) and N16 (the API server) out.
		{
			metadata: name: "collector-egress"
			spec: {
				podSelector: matchLabels: podLabels
				policyTypes: ["Egress"]
				egress: list.Concat([
					[
						{
							to:    [appIs & {#a: [if hasStore {"lgtm"}, "otel-uplink"][0]}]
							ports: [tcp & {#p: storePort}]
						},
						{to: [for ip in apiIPs {ipBlock: cidr: "\(ip)/32"}], ports: [tcp & {#p: apiServerPort}]},
						{to: [{ipBlock: cidr: "\(apiServiceIP)/32"}], ports: [tcp & {#p: 443}]},
						{to: [nsIn & {#in: meshNamespaces}], ports: [tcp & {#p: 15090}]},
						{to: [nsIn & {#in: meshNamespaces}], ports: [tcp & {#p: 15020}]},
						{
							to:    [ns & {#n: "istio-system", podSelector: matchLabels: app: "istiod"}]
							ports: [tcp & {#p: 15014}]
						},
						{
							to:    [ns & {#n: "argocd"} & appIn & {#in: ["argocd-application-controller", "argocd-repo-server"]}]
							ports: [tcp & {#p: 8082}, tcp & {#p: 8084}]
						},
					],
					[if hasJob["argocd-central"] {
						to:    [ns & {#n: "central-view-system"} & appIn & {#in: ["argocd-server", "argocd-repo-server"]}]
						ports: [tcp & {#p: 8083}, tcp & {#p: 8084}]
					}],
					[if hasJob["argocd-agent"] {
						to:    [ns & {#n: "argocd"} & appIs & {#a: "argocd-agent"}]
						ports: [tcp & {#p: 8181}]
					}],
					[if hasJob["argocd-agent-principal"] {
						to:    [ns & {#n: "central-view-system"} & appIs & {#a: "argocd-agent-principal"}]
						ports: [tcp & {#p: 8000}]
					}],
					[if hasJob["spire-server"] {
						to:    [ns & {#n: "spire-system"} & appIs & {#a: "spire-server"}]
						ports: [tcp & {#p: 9988}]
					}],
				])
			}
		},
	]

	objects: list.Concat([collectorObjects, [for p in policies {
		netv1.#NetworkPolicy & {
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata: namespace: _namespace
		} & p
	}]])
}
