// Package networkpolicy is the network-policy component of the base cell.
package networkpolicy

import (
	"list"
	"strconv"
	"strings"

	netv1 "k8s.io/api/networking/v1"

	"cell.poc.internal/config/cue/schema"
)

// #Component is the network-policy component: default deny in every namespace that the base cell
// owns, and the flows that each namespace needs. NetworkPolicy is the containment control: a pod with no
// mesh proxy bypasses Istio's egress rules, but it cannot bypass these. The policies of
// observability-system come from the observability-system component.
#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	facts:   _
	apps:    _

	facts: need: "network-policy": ["cluster/\(cluster.name)"]
	let f = facts.value["cluster/\(cluster.name)"]
	let nodeIPs = [for ip in strings.Fields(f.NODE_IPS) {ip & schema.#IPv4}]
	let apiIPs = [for ip in strings.Fields(f.API_SERVER_IPS) {ip & schema.#IPv4}]
	let apiPort = strconv.Atoi(f.API_SERVER_PORT)
	let apiServiceIP = f.API_SERVICE_IP & schema.#IPv4
	let dnsServiceIP = f.DNS_SERVICE_IP & schema.#IPv4

	checks: {}

	namespaces: list.Concat([
		["argocd", "cell-system", "istio-system", "istio-egress", "apps-demo", "apps-sample"],
		[for a in apps {a.namespace}],
	])

	// Private and link-local ranges. The egress gateway may reach any public address on 443, but no
	// private address, so it cannot reach other clusters or the host network.
	privateRanges: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8"]

	let tcp = {
		#p:       int
		protocol: "TCP"
		port:     #p
	}
	let ns = {
		#n: string
		namespaceSelector: matchLabels: "kubernetes.io/metadata.name": #n
	}

	// The peer of flow N15: the collector pod of observability-system. Each metrics port admits it only.
	let collector = {
		namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
		podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
	}

	// Every pod of argocd except the Argo CD Agent, which has its own policy argocd-agent.
	let notAgent = {matchExpressions: [{key: "app.kubernetes.io/name", operator: "NotIn", values: ["argocd-agent"]}]}
	let apiServer = [
		{to: [for ip in apiIPs {ipBlock: cidr: "\(ip)/32"}], ports: [tcp & {#p: apiPort}]},
		{to: [{ipBlock: cidr: "\(apiServiceIP)/32"}], ports: [tcp & {#p: 443}]},
	]
	let envoyMetrics = [
		// N15: the Envoy metrics.
		{from: [collector], ports: [tcp & {#p: 15090}]},
		// N15: the certificate expiry of the Istio agent.
		{from: [collector], ports: [tcp & {#p: 15020}]},
	]

	let perNamespace = [for n in namespaces {[
		{
			metadata: {name: "default-deny", namespace: n}
			spec:     {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
		},
		{
			metadata: {name: "allow-dns", namespace: n}
			spec: {
				podSelector: {}
				policyTypes: ["Egress"]
				egress: [{
					to: [
						{
							namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "kube-system"
							podSelector: matchLabels: "k8s-app":                           "kube-dns"
						},
						{ipBlock: cidr: "\(dnsServiceIP)/32"},
					]
					ports: [{protocol: "UDP", port: 53}, {protocol: "TCP", port: 53}]
				}]
			}
		},
		// Kubelet probes and API server webhook calls come from the node addresses.
		{
			metadata: {name: "allow-from-nodes", namespace: n}
			spec: {
				podSelector: [if n == "argocd" {notAgent}, {}][0]
				policyTypes: ["Ingress"]
				ingress:     [{from: [for ip in nodeIPs {ipBlock: cidr: "\(ip)/32"}]}]
			}
		},
	]}]

	let flows = [
		{
			metadata: {name: "argocd", namespace: "argocd"}
			spec: {
				podSelector: notAgent
				policyTypes: ["Ingress", "Egress"]
				ingress: [
					{from: [{podSelector: {}}]},
					// N15: the application controller and the repo server.
					{from: [collector], ports: [tcp & {#p: 8082}, tcp & {#p: 8084}]},
				]
				egress: list.Concat([[
					{to: [{podSelector: {}}]},
					{
						to:    [ns & {#n: "cell-system", podSelector: matchLabels: "app.kubernetes.io/name": "bundle-store"}]
						ports: [tcp & {#p: 5000}]
					},
					{to: [ns & {#n: "observability-system"}], ports: [tcp & {#p: 4317}]},
				], apiServer])
			}
		},
		{
			metadata: {name: "bundle-store", namespace: "cell-system"}
			spec: {
				podSelector: matchLabels: "app.kubernetes.io/name": "bundle-store"
				policyTypes: ["Ingress", "Egress"]
				ingress: [{
					from:  [ns & {#n: "argocd", podSelector: matchLabels: "app.kubernetes.io/name": "argocd-repo-server"}]
					ports: [tcp & {#p: 5000}]
				}]
				egress: list.Concat([[
					// N11: the registry sends OTLP over HTTP (4318) and the store proxy over gRPC (4317).
					{
						to:    [ns & {#n: "observability-system", podSelector: matchLabels: "app.kubernetes.io/name": "otel-collector"}]
						ports: [tcp & {#p: 4317}, tcp & {#p: 4318}]
					},
					// N47: the store proxy asks the API server which account owns a token.
				], apiServer])
			}
		},
		{
			metadata: {name: "istio-system", namespace: "istio-system"}
			spec: {
				podSelector: {}
				policyTypes: ["Ingress", "Egress"]
				ingress: [
					{from: [{podSelector: {}}]},
					{from: [{namespaceSelector: {}}], ports: [tcp & {#p: 15010}, tcp & {#p: 15012}, tcp & {#p: 15017}]},
					// N15: the metrics of istiod.
					{from: [collector], ports: [tcp & {#p: 15014}]},
				]
				egress: list.Concat([[{to: [{podSelector: {}}]}], apiServer])
			}
		},
		{
			metadata: {name: "egress-gateway", namespace: "istio-egress"}
			spec: {
				podSelector: {}
				policyTypes: ["Ingress", "Egress"]
				ingress: list.Concat([[
					{from: [{namespaceSelector: matchLabels: "cell.poc.internal/workloads": "true"}], ports: [tcp & {#p: 443}]},
				], envoyMetrics])
				egress: [
					{to: [ns & {#n: "istio-system"}], ports: [tcp & {#p: 15012}]},
					{to: [ns & {#n: "observability-system"}], ports: [tcp & {#p: 4317}]},
					{to: [{ipBlock: {cidr: "0.0.0.0/0", except: privateRanges}}], ports: [tcp & {#p: 443}]},
				]
			}
		},
		{
			metadata: {name: "workloads", namespace: "apps-demo"}
			spec: {
				podSelector: {}
				policyTypes: ["Ingress", "Egress"]
				ingress:     list.Concat([[{from: [{podSelector: {}}]}], envoyMetrics])
				egress: [
					{to: [{podSelector: {}}]},
					{to: [ns & {#n: "istio-system"}], ports: [tcp & {#p: 15012}]},
					{to: [ns & {#n: "istio-egress"}], ports: [tcp & {#p: 443}]},
					{to: [ns & {#n: "observability-system"}], ports: [tcp & {#p: 4317}, tcp & {#p: 4318}]},
				]
			}
		},
		// apps-sample is the namespace of the app class. Its pods reach each other, DNS, the kubelet probes
		// and istiod. The collector reads their Envoy metrics. Every other flow stays closed, so a pod of the
		// app class cannot reach a platform workload.
		{
			metadata: {name: "workloads", namespace: "apps-sample"}
			spec: {
				podSelector: {}
				policyTypes: ["Ingress", "Egress"]
				ingress:     list.Concat([[{from: [{podSelector: {}}]}], envoyMetrics])
				egress: [
					{to: [{podSelector: {}}]},
					{to: [ns & {#n: "istio-system"}], ports: [tcp & {#p: 15012}]},
				]
			}
		},
	]

	// The callers of each app in other namespaces, as <namespace>/<service account> names them: for each entry of
	// its allow, the namespaces of the callers and the ports.
	let crossCallers = {for a in apps {
		(a.namespace): [for _, x in a.allow
			let nss = list.SortStrings([for n, _ in {for c in x.callers if strings.Contains(c, "/") {
				let n = strings.Split(c, "/")[0]
				if n != a.namespace {(n): true}
			}} {n}])
			if len(nss) > 0 {namespaces: nss, ports: x.ports}]
	}}
	let callerNamespaces = {for a in apps {(a.namespace): list.FlattenN([for e in crossCallers[a.namespace] {e.namespaces}], 1)}}

	// Each app: its pods reach each other, DNS, the kubelet probes and istiod, and the collector reads their Envoy
	// metrics, as in apps-sample. An app with egress reaches the egress gateway, an app with telemetry the
	// collector. A caller in another namespace of an app reaches it, and that app reaches the caller.
	let appFlows = [for a in apps {
		metadata: {name: "workloads", namespace: a.namespace}
		spec: {
			podSelector: {}
			policyTypes: ["Ingress", "Egress"]
			ingress: list.Concat([
				[{from: [{podSelector: {}}]}],
				[if a.mesh for r in envoyMetrics {r}],
				[for e in crossCallers[a.namespace] {
					from: [for n in e.namespaces {ns & {#n: n}}]
					if len(e.ports) > 0 {ports: [for p in e.ports {tcp & {#p: p}}]}
				}],
			])
			egress: list.Concat([
				[{to: [{podSelector: {}}]}],
				[if a.mesh {to: [ns & {#n: "istio-system"}], ports: [tcp & {#p: 15012}]}],
				[if a.egress {to: [ns & {#n: "istio-egress"}], ports: [tcp & {#p: 443}]}],
				[if a.telemetry {to: [ns & {#n: "observability-system"}], ports: [tcp & {#p: 4317}, tcp & {#p: 4318}]}],
				[for b in apps if list.Contains(callerNamespaces[b.namespace], a.namespace) {to: [ns & {#n: b.namespace}]}],
			])
		}
	}]

	objects: [for p in list.Concat([list.FlattenN(perNamespace, 1), flows, appFlows]) {
		netv1.#NetworkPolicy & {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy"} & p
	}]
}
