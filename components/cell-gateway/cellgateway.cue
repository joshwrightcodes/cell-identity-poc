// Package cellgateway is the cell-gateway component, a harness component of dev-cp in the namespace gateway-system.
// It ports components/cell-gateway/render.sh.
//
// The gateway takes the celld streams and the bind requests of the cells, keeps the operation queue and the outbox
// in SQLite on its data volume, and syncs with envd over mTLS. Its SVID is spiffe://dev.env.poc.internal/cp/gateway,
// from a k8s_psat SPIRE agent sidecar. The data volume has the name store, because the sidecar adds a volume named
// data.
//
// The facts: the node address of each live cell (a --cell-node argument, and the ingress rules of flows N37 and N38;
// with no live cell, no argument and neither rule), the public signing key of mgmtd (ConfigMap mgmt-spec-key), the
// operator keys through the pins of the plane (ConfigMap operator-key), the roots of the environment trust domain for
// the sidecar, and the cellgw image. The pod template carries the SHA-256 of the key and of the operator keys, so a
// change restarts the pod. Roll the gateway before envd, because the gateway refuses a member of an envd report that
// it does not know. Every object and the pod template carry the harness label.
package cellgateway

import (
	sha "crypto/sha256"
	"encoding/hex"
	"list"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_namespace: "gateway-system"
_envTD:     "dev.env.poc.internal"
_name: "app.kubernetes.io/name": "cell-gateway"

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster:  _
	clusters: _
	common:   _
	facts:    _

	checks: {
		"POC_ENV is a short DNS label":                                true & (common.env =~ "^[a-z0-9][a-z0-9-]{0,30}$")
		"SPIRE_TRUST_DOMAIN is \(_envTD), the domain of the gateway ID": true & cluster.spire.trustDomain == _envTD
		sidecar: sc.checks
	}

	// Stage 1: the cluster facts, the live cells of the catalog, the keys, the root and the image.
	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
	let catalog = [for n, c in clusters if c.role == "cell" {n}]
	let lc = lib.#LiveCells & {cells: catalog, values: facts.value}
	let mk = lib.#MgmtSigningKey & {values: facts.value}
	let ok = lib.#OperatorKeys & {"cluster": cluster.name, values: facts.value}
	let ownRoot = lib.#PeerRoot & {"cluster": cluster.name, trustDomain: cluster.spire.trustDomain, values: facts.value}
	let gwImage = lib.#Image & {repo: "cellgw", values: facts.value}
	facts: need: "cell-gateway": list.Concat([cf.need, lc.need, mk.need, ok.need, ownRoot.need, gwImage.need, sc.need])

	// Stage 2: the node address of each live cell. A live cell has a cluster, so its facts must read: a read error
	// stops the render, and no cell drops out of the admit list.
	let nodes = [for c in lc.live {lib.#NodeIP & {cluster: c, values: facts.value}}]
	facts: need: "cell-gateway/cells": list.Concat([for n in nodes {n.need}])
	let cellPeers = [for n in nodes {ipBlock: cidr: "\(n.ip)/32"}]

	let specSum = hex.Encode(sha.Sum256(mk.pub))
	let specKey = corev1.#ConfigMap & {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			name:      "mgmt-spec-key"
			namespace: _namespace
			annotations: "poc.internal/spec-key-sha256": specSum
		}
		data: "spec.pub": mk.pub
	}
	// cellgw reads one file: the keys, one on each line.
	let operatorKeys = strings.Join(ok.keys, "\n") + "\n"
	let operatorKey = corev1.#ConfigMap & {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {name: "operator-key", namespace: _namespace}
		data: "keys.pub": operatorKeys
	}

	let statefulSet = appsv1.#StatefulSet & {
		apiVersion: "apps/v1"
		kind:       "StatefulSet"
		metadata: {
			name:      "cell-gateway"
			namespace: _namespace
			labels:    _name
		}
		spec: {
			replicas:    1
			serviceName: "cell-gateway"
			selector: matchLabels: _name
			volumeClaimTemplates: [{
				metadata: name: "store"
				spec: {
					accessModes: ["ReadWriteOnce"]
					resources: requests: storage: "256Mi"
				}
			}]
			template: {
				metadata: {
					labels: _name
					annotations: {
						"poc.internal/spec-key-sha256": specSum
						// cellgw reads the operator keys at start only, so a rotation restarts the pod.
						"poc.internal/operator-key-sha256": hex.Encode(sha.Sum256(operatorKeys))
					}
				}
				spec: {
					serviceAccountName:           "cell-gateway"
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						runAsUser:    65532
						runAsGroup:   65532
						fsGroup:      65532
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [{
						name:  "cellgw"
						image: gwImage.ref
						args: list.Concat([
							[
								"serve",
								"--env=\(common.env)",
								"--envd-id=spiffe://\(cluster.spire.trustDomain)/envd",
								"--spec-key-file=/etc/cellgw/spec-key/spec.pub",
								"--data-dir=/var/lib/cellgw",
								"--stream-listen=:8450",
								"--bind-listen=:8451",
								"--envd-listen=:8452",
								"--health-listen=:8080",
								"--admin-socket=/run/cellgw/admin.sock",
								"--operator-key-file=/etc/cellgw/operator-key/keys.pub",
							],
							[for i, c in lc.live {"--cell-node=\(c)=\(nodes[i].ip)"}],
						])
						env: [
							{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
							{name: "OTEL_SERVICE_NAME", value: "cellgw"},
							{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
							{name: "OTEL_METRIC_EXPORT_INTERVAL", value: "15000"},
						]
						ports: [
							{name: "stream", containerPort: 8450},
							{name: "bind", containerPort: 8451},
							{name: "envd", containerPort: 8452},
							{name: "health", containerPort: 8080},
						]
						// The kubelet reaches the health port from the node (flow N23). /livez answers once the store is
						// open. /healthz answers 200 only when the store takes a write and the SVID has loaded.
						readinessProbe: {
							httpGet: {path: "/healthz", port: 8080}
							periodSeconds:  10
							timeoutSeconds: 5
						}
						livenessProbe: {
							httpGet: {path: "/livez", port: 8080}
							initialDelaySeconds: 10
							periodSeconds:       30
							timeoutSeconds:      5
						}
						securityContext: {
							allowPrivilegeEscalation: false
							readOnlyRootFilesystem:   true
							capabilities: drop: ["ALL"]
						}
						resources: {requests: {cpu: "20m", memory: "64Mi"}, limits: memory: "256Mi"}
						volumeMounts: [
							{name: "spire-agent-socket", mountPath: "/run/spire/agent", readOnly: true},
							{name: "store", mountPath: "/var/lib/cellgw"},
							{name: "spec-key", mountPath: "/etc/cellgw/spec-key", readOnly: true},
							{name: "operator-key", mountPath: "/etc/cellgw/operator-key", readOnly: true},
							// The admin socket lives at /run/cellgw/admin.sock. Only this container mounts the volume.
							{name: "admin", mountPath: "/run/cellgw"},
						]
					}]
					volumes: [
						{name: "spec-key", configMap: name: "mgmt-spec-key"},
						{name: "operator-key", configMap: name: "operator-key"},
						{name: "admin", emptyDir: sizeLimit: "1Mi"},
					]
				}
			}
		}
	}

	let sc = lib.#SpireSidecar & {
		workload:    statefulSet
		name:        "cell-gateway"
		mode:        "k8s_psat"
		server:      lib.#LocalSpireServer
		trustDomain: cluster.spire.trustDomain
		bundle:      ownRoot.pem
		"cluster":   cluster.name
		values:      facts.value
	}

	// Flows N37 and N38 admit the cell node addresses on the stream and the bind port, each in its own rule, and only
	// with a live cell: a rule with no peer would admit every peer. Flow N39 admits envd on 8452. Flow N23 admits the
	// node addresses of this cluster on the health port for the kubelet probes. Flow N8 reaches the SPIRE server for
	// the sidecar, and N11 the collector. Flow N40 is allow-dns.
	let policy = netv1.#NetworkPolicy & {
		apiVersion: "networking.k8s.io/v1"
		kind:       "NetworkPolicy"
		metadata: {name: "cell-gateway", namespace: _namespace}
		spec: {
			podSelector: matchLabels: _name
			policyTypes: ["Ingress", "Egress"]
			ingress: list.Concat([
				[if lc.any for p in [8450, 8451] {from: cellPeers, ports: [{protocol: "TCP", port: p}]}],
				[
					{
						from: [{
							namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "envd-system"
							podSelector: matchLabels: "app.kubernetes.io/name":            "envd"
						}]
						ports: [{protocol: "TCP", port: 8452}]
					},
					{from: cf.nodePeers, ports: [{protocol: "TCP", port: 8080}]},
				],
			])
			egress: [
				{
					to: [{
						namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "spire-system"
						podSelector: matchLabels: "app.kubernetes.io/name":            "spire-server"
					}]
					ports: [{protocol: "TCP", port: 8081}]
				},
				{
					to: [{
						namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
						podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
					}]
					ports: [{protocol: "TCP", port: 4317}]
				},
			]
		}
	}

	// A NodePort Service with the local traffic policy keeps the source address, so the NetworkPolicy can admit only
	// the cell nodes.
	let nodePort = {
		#name: string
		#port: schema.#Port
		#node: schema.#NodePort
		corev1.#Service & {
			apiVersion: "v1"
			kind:       "Service"
			metadata: {name: "cell-gateway-\(#name)", namespace: _namespace}
			spec: {
				type:                  "NodePort"
				externalTrafficPolicy: "Local"
				selector:              _name
				ports: [{name: #name, port: #port, targetPort: #port, nodePort: #node}]
			}
		}
	}

	objects: (lib.#Harness & {component: "cell-gateway", in: list.Concat([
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
				metadata: {name: "cell-gateway", namespace: _namespace}
				automountServiceAccountToken: false
			},
			// Flow N37: the cells reach the stream listener through this node port.
			nodePort & {#name: "stream", #port: 8450, #node: 30450},
			// Flow N38: the cells reach the bind listener through this node port.
			nodePort & {#name: "bind", #port: 8451, #node: 30451},
			// Flow N39: envd reaches the API of the gateway through this Service.
			corev1.#Service & {
				apiVersion: "v1"
				kind:       "Service"
				metadata: {name: "cell-gateway", namespace: _namespace}
				spec: {
					type:     "ClusterIP"
					selector: _name
					ports: [{name: "envd", port: 8452, targetPort: 8452}]
				}
			},
		],
		sc.objects,
		[specKey, operatorKey, policy],
		(_basePolicies & {namespace: _namespace, dns: cf.dns}).out,
	])}).out
}

// _basePolicies are default-deny and allow-dns of the namespace. Flow N40: every pod of the namespace resolves names
// through the cluster DNS.
_basePolicies: {
	namespace: string
	dns: {...}
	out: [
		{
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata: {name: "default-deny", "namespace": namespace}
			spec: {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
		},
		{
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata: {name: "allow-dns", "namespace": namespace}
			spec: {podSelector: {}, policyTypes: ["Egress"], egress: [dns]}
		},
	]
}
