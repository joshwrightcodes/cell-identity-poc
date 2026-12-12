// Package relaysystem is the relay-system component of layer 3: the relay of the environment control plane. It
// ports components/relay-system/render.sh.
//
// Two Deployments run the relay binary: relay-view with the view routes (the central view and the mesh view), and
// relay-telemetry with the telemetry routes, so a telemetry backlog cannot slow the view. Each route passes TCP
// streams of the cells from a node port to a node port of the relay target, by port. The relay ends no TLS:
// cell-proxy runs SPIFFE mTLS end to end, from the cell to the management plane. A NodePort Service with the local
// traffic policy admits the routes on the node.
//
// The NetworkPolicies of the relay hold the health port for the own nodes and the collector. The flows of the cells
// to the routes and of the relay to the target are the harness plane policies relay-system/plane-cells and
// relay-system/plane-upstream, which the envd render prints.
package relaysystem

import (
	"list"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"

	"cell.poc.internal/config/cue/schema"
)

_namespace: "relay-system"

// The health listener has its own port, so a probe never opens a route.
_healthPort: 8080

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: relay: _
	facts: _

	let r = cluster.relay

	// The node and DNS addresses of this cluster, the node address of the target from the host service, and the
	// relay image that mise run images built, by digest.
	facts: need: "relay-system": ["cluster/\(cluster.name)", "hostsvc-cluster/\(r.target)", "image/relay"]
	let f = facts.value["cluster/\(cluster.name)"]
	let nodeIPs = [for ip in strings.Fields(f.NODE_IPS) {ip & schema.#IPv4}]
	let dnsServiceIP = f.DNS_SERVICE_IP & schema.#IPv4
	let targetIP = facts.value["hostsvc-cluster/\(r.target)"].nodeIP & schema.#IPv4
	let relayImage = facts.value["image/relay"]

	// The relays, each with its routes.
	relays: {
		"relay-view":      r.viewRoutes
		"relay-telemetry": r.telemetryRoutes
	}
	let routes = list.Concat([r.viewRoutes, r.telemetryRoutes])

	// The refusals of render.sh. The node ports and the container ports must be unique across both Deployments.
	checks: {
		// An empty peer list would admit every peer.
		"NODE_IPS holds an address":                          nodeIPs & [_, ...]
		"DNS_SERVICE_IP is an IPv4 address":                  dnsServiceIP
		"the node address of \(r.target) is an IPv4 address": targetIP
		for rname, rs in relays {
			"\(rname) has a route": rs & [_, ...]
			for rt in rs {
				"route \(rt.nodePort) of \(rname) has a container port from 1024 to 65535, not the health port": true &
					rt.containerPort >= 1024 && rt.containerPort != _healthPort
			}
		}
		"node ports are unique":      true & list.UniqueItems([for rt in routes {rt.nodePort}])
		"container ports are unique": true & list.UniqueItems([for rt in routes {rt.containerPort}])
	}

	let labelsOf = {
		#name:                    string
		"app.kubernetes.io/name": #name
	}
	let collector = {
		namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
		podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
	}
	let dnsPeers = [
		{
			namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "kube-system"
			podSelector: matchLabels: "k8s-app":                           "kube-dns"
		},
		{ipBlock: cidr: "\(dnsServiceIP)/32"},
	]

	let perRelay = [for rname, rs in relays {[
		appsv1.#Deployment & {
			apiVersion: "apps/v1"
			kind:       "Deployment"
			metadata:   {name: rname, namespace: _namespace, labels: labelsOf & {#name: rname}}
			spec: {
				replicas: 1
				selector: matchLabels: labelsOf & {#name: rname}
				template: {
					metadata: labels: labelsOf & {#name: rname}
					spec: {
						serviceAccountName:           "relay"
						automountServiceAccountToken: false
						securityContext: {
							runAsNonRoot: true
							runAsUser:    65532
							runAsGroup:   65532
							seccompProfile: type: "RuntimeDefault"
						}
						containers: [{
							name:  "relay"
							image: relayImage
							args: list.Concat([
								list.FlattenN([for rt in rs {["--route", "\(rt.containerPort)=\(targetIP):\(rt.targetNodePort)"]}], 1),
								["--health", ":\(_healthPort)"],
							])
							env: [
								{name: "OTEL_SERVICE_NAME", value: rname},
								{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: "http://otel-collector.observability-system.svc.cluster.local:4317"},
							]
							ports: list.Concat([
								[for rt in rs {{name: "route-\(rt.containerPort)", containerPort: rt.containerPort}}],
								[{name: "health", containerPort: _healthPort}],
							])
							readinessProbe: {
								httpGet:        {path: "/healthz", port: _healthPort}
								periodSeconds:  10
								timeoutSeconds: 5
							}
							livenessProbe: {
								httpGet:             {path: "/healthz", port: _healthPort}
								initialDelaySeconds: 10
								periodSeconds:       30
								timeoutSeconds:      5
							}
							securityContext: {
								allowPrivilegeEscalation: false
								readOnlyRootFilesystem:   true
								capabilities: drop: ["ALL"]
							}
							resources: {requests: {cpu: "20m", memory: "32Mi"}, limits: memory: "128Mi"}
						}]
					}
				}
			}
		},
		// Flow N17: the cell nodes reach the relay on the node ports. The local traffic policy keeps the source
		// address, so the NetworkPolicy can admit only the cell nodes.
		corev1.#Service & {
			apiVersion: "v1"
			kind:       "Service"
			metadata:   {name: rname, namespace: _namespace}
			spec: {
				type:                  "NodePort"
				externalTrafficPolicy: "Local"
				selector:              labelsOf & {#name: rname}
				ports: [for rt in rs {
					{name: "route-\(rt.containerPort)", port: rt.containerPort, targetPort: rt.containerPort, nodePort: rt.nodePort}
				}]
			}
		},
		// Flows N23 and N11 of the relay: the own nodes reach the health port for the kubelet probes, and the relay
		// reaches the collector.
		_policy & {
			metadata: name: rname
			spec: {
				podSelector: matchLabels: labelsOf & {#name: rname}
				policyTypes: ["Ingress", "Egress"]
				ingress: [{
					from:  [for ip in nodeIPs {ipBlock: cidr: "\(ip)/32"}]
					ports: [{protocol: "TCP", port: _healthPort}]
				}]
				egress: [{to: [collector], ports: [{protocol: "TCP", port: 4317}]}]
			}
		},
	]}]

	objects: list.Concat([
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
				metadata:                     {name: "relay", namespace: _namespace}
				automountServiceAccountToken: false
			},
		],
		list.FlattenN(perRelay, 1),
		[
			_policy & {
				metadata: name: "default-deny"
				spec: {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
			},
			// The relay resolves the collector name, so the namespace needs DNS.
			_policy & {
				metadata: name: "allow-dns"
				spec: {
					podSelector: {}
					policyTypes: ["Egress"]
					egress:      [{to: dnsPeers, ports: [{protocol: "UDP", port: 53}, {protocol: "TCP", port: 53}]}]
				}
			},
		],
	])
}

_policy: netv1.#NetworkPolicy & {
	apiVersion: "networking.k8s.io/v1"
	kind:       "NetworkPolicy"
	metadata: namespace: _namespace
}
