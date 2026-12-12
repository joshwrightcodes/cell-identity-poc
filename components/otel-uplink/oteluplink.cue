// Package oteluplink is the otel-uplink component, a harness component in observability-system: the uplink of
// the collector, cell-proxy in client mode with a SPIRE agent sidecar. It ports components/otel-uplink/render.sh.
// The plane of the collector picks the form:
//   - cell: the upstream is the relay of the SPIRE server cluster (dev-cp) on node port 30444. The sidecar is a
//     cluster_jwt agent that attests to the SPIRE server of dev-cp on node port 30081, the peer root is ConfigMap
//     mgmt-root, and the pod gets the SVID spiffe://dev.env.poc.internal/cell/<cell>/otel.
//   - environment (dev-cp): the upstream is the gateway in the relay target (management) on the node port of the
//     telemetry route. The sidecar is a k8s_psat agent that attests to the SPIRE server of this cluster, the peer
//     root is ConfigMap peer-root, and the pod gets the SVID spiffe://dev.env.poc.internal/cp/otel.
//
// cell-proxy listens for plaintext OTLP on :4319, where only the collector of the cluster may connect. It dials
// the upstream with SPIFFE mTLS, and accepts only the exact server ID spiffe://mgmt.poc.internal/telemetry,
// chained to the roots in the peer root ConfigMap. The bundle holds no Namespace, because the namespaces bundle
// owns observability-system, so every object and the pod template carry the harness label.
package oteluplink

import (
	"list"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_namespace: "observability-system"
_envTD:     "dev.env.poc.internal"
_mgmtTD:    "mgmt.poc.internal"
_relayPort: 30444
_collector: podSelector: matchLabels: "app.kubernetes.io/name": "otel-collector"

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	common:  _
	facts:   _

	let plane = cluster.collector.plane
	let isCell = plane == "cell"
	let isEnv = plane == "environment"

	checks: {
		"COLLECTOR_PLANE is cell or environment, so the cluster has an uplink": true & (isCell || isEnv)
		if isEnv {
			"SPIRE_TRUST_DOMAIN is \(_envTD)":     true & cluster.spire.trustDomain == _envTD
			"RELAY_TELEMETRY_ROUTES is one route": true & len(cluster.relay.telemetryRoutes) == 1
		}

		// render.sh checked the API server facts in both planes, also where no rule uses them.
		"the cluster facts hold the API server addresses and port": true & len(cf.apiServer) == 2
		sidecar:                                                    sc.checks
	}

	// The facts: the node address of the upstream cluster, the roots of the management trust domain for the peer
	// root, the roots of the environment trust domain for the sidecar, and the images.
	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
	let upstreamCluster = [if isCell {cluster.spireServerCluster}, if isEnv {cluster.relay.target}][0]
	let upstream = lib.#NodeIP & {cluster: upstreamCluster, values: facts.value}
	let gatewayPort = [if isEnv {cluster.relay.telemetryRoutes[0].targetNodePort}, _relayPort][0]
	let peer = lib.#PeerRoot & {
		cluster:     "management"
		trustDomain: _mgmtTD
		values:      facts.value
		name:        [if isCell {"mgmt-root"}, "peer-root"][0]
		namespace:   _namespace
	}
	let envRoot = lib.#PeerRoot & {
		"cluster":   [if isCell {cluster.spireServerCluster}, cluster.name][0]
		trustDomain: [if isEnv {cluster.spire.trustDomain}, _envTD][0]
		values:      facts.value
	}
	let proxy = lib.#Image & {repo: "cell-proxy", values: facts.value}
	facts: need: "otel-uplink": list.Concat([cf.need, upstream.need, peer.need, envRoot.need, proxy.need, sc.need])

	let deployment = appsv1.#Deployment & {
		apiVersion: "apps/v1"
		kind:       "Deployment"
		metadata: {
			name:      "otel-uplink"
			namespace: _namespace
			labels: "app.kubernetes.io/name": "otel-uplink"
		}
		spec: {
			replicas: 1
			strategy: type: "Recreate"
			selector: matchLabels: "app.kubernetes.io/name": "otel-uplink"
			template: {
				metadata: {
					labels: "app.kubernetes.io/name":             "otel-uplink"
					annotations: "poc.internal/peer-root-sha256": peer.sha256
				}
				spec: {
					serviceAccountName:           "otel-uplink"
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [{
						// The otel entry selects unix:uid:65532, the user of the ko base image.
						name:  "cell-proxy"
						image: proxy.ref
						// In a cell, cell-proxy sends the proof of its pod before the first payload byte: --proof, the four
						// variables of the pod identity, and a projected API token that only this container mounts. The
						// uplink of dev-cp has an SVID of the cp path, which sends no proof.
						args: list.Concat([[
							"spiffe-client",
							"--listen=:4319",
							"--upstream=\(upstream.ip):\(gatewayPort)",
							"--expect-id=spiffe://mgmt.poc.internal/telemetry",
							"--peer-bundle=/run/cell-proxy/peer-root/root.crt",
							"--peer-trust-domain=mgmt.poc.internal",
						], [if isCell {"--proof"}]])
						env: list.Concat([[
							{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
							{name: "OTEL_SERVICE_NAME", value: "cell-proxy-uplink"},
							// Each pod gets its own metric series, so a counter that starts again after a restart never
							// continues the series of the pod before it.
							lib.#PodIdentityEnv.podName,
							{name: "OTEL_RESOURCE_ATTRIBUTES", value: "service.instance.id=$(POD_NAME)"},
							{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
						], [if isCell for e in [lib.#PodIdentityEnv.podUID, lib.#PodIdentityEnv.podNamespace, lib.#PodIdentityEnv.serviceAccount] {e}]])
						ports: [{name: "uplink", containerPort: 4319}]
						// The client listens after it holds an SVID, so an open port means a working sidecar. The kubelet
						// reaches the port from a node address (flow N23).
						readinessProbe: {
							tcpSocket: port: "uplink"
							periodSeconds:  10
							timeoutSeconds: 5
						}
						livenessProbe: {
							tcpSocket: port: "uplink"
							initialDelaySeconds: 30
							periodSeconds:       30
							timeoutSeconds:      5
						}
						securityContext: {
							runAsUser:                65532
							runAsGroup:               65532
							allowPrivilegeEscalation: false
							readOnlyRootFilesystem:   true
							capabilities: drop: ["ALL"]
						}
						resources: {requests: {cpu: "20m", memory: "32Mi"}, limits: memory: "256Mi"}
						volumeMounts: list.Concat([[
							{name: "spire-agent-socket", mountPath: "/run/spire/agent", readOnly: true},
							{name: "peer-root", mountPath: "/run/cell-proxy/peer-root", readOnly: true},
						], [if isCell {name: "proof-api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true}]])
					}]
					volumes: list.Concat([
						[{name: "peer-root", configMap: name: peer.name}],
						[if isCell {name: "proof-api-token", projected: lib.#ProjectedToken & {#expirationSeconds: 3600}}],
					])
				}
			}
		}
	}

	let sc = lib.#SpireSidecar & {
		workload:    deployment
		name:        "otel-uplink"
		trustDomain: envRoot.trustDomain
		bundle:      envRoot.pem
		values:      facts.value
		if isCell {
			mode:   "cluster_jwt"
			server: {address: upstream.ip, port: lib.#SpireNodePort}
			cell:   cluster.name
			env:    common.env
		}
		if isEnv {
			mode:      "k8s_psat"
			server:    lib.#LocalSpireServer
			"cluster": cluster.name
		}
	}

	// Flows N8, N19 and N21 for the uplink pod. The pod admits the collector of the cluster on 4319, and a node
	// address on 4319 for the kubelet probes (flow N23). Its egress is the SPIRE server, the upstream, and the
	// collector for its own telemetry. The pod has no mesh proxy.
	let policy = netv1.#NetworkPolicy & {
		apiVersion: "networking.k8s.io/v1"
		kind:       "NetworkPolicy"
		metadata:   {name: "otel-uplink", namespace: _namespace}
		spec: {
			podSelector: matchLabels: "app.kubernetes.io/name": "otel-uplink"
			policyTypes: ["Ingress", "Egress"]
			ingress: [
				{from: [_collector], ports: [{protocol: "TCP", port: 4319}]},
				{from: cf.nodePeers, ports: [{protocol: "TCP", port: 4319}]},
			]
			egress: list.Concat([
				[{to: [_collector], ports: [{protocol: "TCP", port: 4317}]}],
				[if isCell for r in list.Concat([
					[{
						to:    [{ipBlock: cidr: "\(upstream.ip)/32"}]
						ports: [{protocol: "TCP", port: _relayPort}, {protocol: "TCP", port: lib.#SpireNodePort}]
					}],
					cf.apiServer,
				]) {r}],
				[if isEnv for r in [
					{
						to: [{
							namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "spire-system"
							podSelector: matchLabels: "app.kubernetes.io/name":            "spire-server"
						}]
						ports: [{protocol: "TCP", port: 8081}]
					},
					{
						to:    [{ipBlock: cidr: "\(upstream.ip)/32"}]
						ports: [{protocol: "TCP", port: gatewayPort}]
					},
				] {r}],
			])
		}
	}

	objects: (lib.#Harness & {component: "otel-uplink", in: list.Concat([
		[
			// The pod mounts no API token by default. The cluster_jwt plugin of the sidecar uses its own projected
			// token. In a cell, the cell-proxy container also gets a projected token for the proof of its pod.
			corev1.#ServiceAccount & {
				apiVersion:                   "v1"
				kind:                         "ServiceAccount"
				metadata:                     {name: "otel-uplink", namespace: _namespace}
				automountServiceAccountToken: false
			},
			// Flow N19 and N21: the collector of the cluster sends OTLP to the uplink.
			corev1.#Service & {
				apiVersion: "v1"
				kind:       "Service"
				metadata: {
					name:      "otel-uplink"
					namespace: _namespace
					labels: "app.kubernetes.io/name": "otel-uplink"
				}
				spec: {
					selector: "app.kubernetes.io/name": "otel-uplink"
					ports: [{name: "grpc-uplink", port: 4319, targetPort: "uplink", appProtocol: "grpc"}]
				}
			},
		],
		sc.objects,
		[peer.configMap, policy],
	])}).out
}
