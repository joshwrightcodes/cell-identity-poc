@extern(embed)

// Package externalsecrets is the external-secrets component: the External Secrets Operator from the vendored chart,
// with its namespace and NetworkPolicies. It ports components/external-secrets/render.sh.
// The controller may reach only DNS and the Kubernetes API. With a secret store, it may also reach public addresses
// on port 443. The policies deny all ingress, because the controller serves nothing that another pod needs.
// The controller works in one namespace, which defaults to the store namespace. Its Role and RoleBinding live
// there, so this bundle also holds that Namespace, unless the namespaces bundle holds it already.
// upstream.yaml is the output of upstream.sh (mise run config:upstream), with the controller namespace as the token
// @SCOPED_NAMESPACE@.
package externalsecrets

import (
	"list"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"

	"cell.poc.internal/config/cue/schema"
	"cell.poc.internal/components/namespaces"
)

_upstream:  _ @embed(file="upstream.yaml", type=text)
_namespace: "external-secrets"

// The namespaces of components/namespaces/namespaces.yaml. Only used while the namespaces component still renders
// through hydrate; once it is ported, its objects decide.
_baseNamespacesUnported: ["argocd", "cell-system", "istio-system", "observability-system", "istio-egress", "apps-demo", "apps-sample"]

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster:  _
	clusters: _
	common:   _
	facts:    _

	facts: need: "external-secrets": ["cluster/\(cluster.name)"]
	let f = facts.value["cluster/\(cluster.name)"]
	let apiIPs = [for ip in strings.Fields(f.API_SERVER_IPS) {ip & schema.#IPv4}]
	let apiPort = strconv.Atoi(f.API_SERVER_PORT)
	let apiServiceIP = f.API_SERVICE_IP & schema.#IPv4
	let dnsServiceIP = f.DNS_SERVICE_IP & schema.#IPv4

	let hasESN = cluster.externalSecretsNamespace != _|_
	let hasStore = cluster.secretStoreNamespaces != _|_

	// The controller takes one --namespace: EXTERNAL_SECRETS_NAMESPACE, else the store namespace. The schema
	// already holds each to one DNS label.
	controllerNamespace: schema.#DNSLabel
	if hasESN {controllerNamespace: cluster.externalSecretsNamespace}
	if !hasESN && hasStore {controllerNamespace: cluster.secretStoreNamespaces[0]}

	// The namespaces bundle holds the base namespaces. Two Applications must not hold one Namespace.
	let ns = namespaces.#Component & {
		"cluster":  cluster
		"clusters": clusters
		"common":   common
		"facts": value: facts.value
	}
	baseNamespaces: [...string]
	if ns.ported {baseNamespaces: [for o in ns.objects if o.kind == "Namespace" {o.metadata.name}]}
	if !ns.ported {baseNamespaces: _baseNamespacesUnported}

	let up = schema.#Upstream & {text: _upstream, tokens: "@SCOPED_NAMESPACE@": controllerNamespace}

	// The refusals of render.sh.
	checks: {
		// A cluster of the external-secrets set names the controller namespace. With neither setting, the value stays
		// abstract and the export fails here. A test of the presence would be false on #Component itself.
		"EXTERNAL_SECRETS_NAMESPACE, or SECRET_STORE_NAMESPACES when it is unset, names one namespace": controllerNamespace
		// A store in another namespace would never become Ready.
		if hasESN && hasStore {
			"SECRET_STORE_NAMESPACES names only the controller namespace": true & cluster.secretStoreNamespaces[0] == cluster.externalSecretsNamespace
		}

		// An empty peer list would admit every peer.
		"API_SERVER_IPS holds an address": true & len(apiIPs) > 0
		// upstream.yaml must come from the chart of EXTERNAL_SECRETS_VERSION; run mise run config:upstream after a bump.
		"upstream.yaml is the chart of EXTERNAL_SECRETS_VERSION": true & list.Contains(
			[for o in up.objects if o.kind == "Deployment" {o.metadata.labels["helm.sh/chart"]}],
			"external-secrets-\(common.externalSecrets.version)",
		)
	}

	// Private and link-local ranges. They hold the pod, service and kind networks, the Lima host network and
	// loopback, so the controller reaches no other cluster and not the Mac.
	privateRanges: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8"]

	let restricted = {
		"istio-injection":                    "disabled"
		"pod-security.kubernetes.io/enforce": "restricted"
	}
	let tcp = {
		#p:       int
		protocol: "TCP"
		port:     #p
	}

	let namespaceObjects = [
		{metadata: {name: _namespace, labels: restricted}},
		if !list.Contains(baseNamespaces, controllerNamespace) {
			metadata: {
				name:   controllerNamespace
				labels: restricted
				// A bundle that drops the namespace, or a deleted Application, must not delete it and the data of the
				// workloads in it.
				annotations: "argocd.argoproj.io/sync-options": "Prune=false,Delete=false"
			}
		},
	]

	let policies = [
		{
			metadata: {name: "default-deny", namespace: _namespace}
			spec:     {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
		},
		{
			metadata: {name: "controller-egress", namespace: _namespace}
			spec: {
				podSelector: {}
				policyTypes: ["Egress"]
				egress: list.Concat([[
					{
						to: [
							{
								namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "kube-system"
								podSelector: matchLabels: "k8s-app":                           "kube-dns"
							},
							{ipBlock: cidr: "\(dnsServiceIP)/32"},
						]
						ports: [{protocol: "UDP", port: 53}, {protocol: "TCP", port: 53}]
					},
					{to: [for ip in apiIPs {ipBlock: cidr: "\(ip)/32"}], ports: [tcp & {#p: apiPort}]},
					{to: [{ipBlock: cidr: "\(apiServiceIP)/32"}], ports: [tcp & {#p: 443}]},
				], [
					// Only a cluster with a secret store reaches the secret manager.
					if hasStore {
						to:    [{ipBlock: {cidr: "0.0.0.0/0", except: privateRanges}}]
						ports: [tcp & {#p: 443}]
					},
				]])
			}
		},
	]

	objects: list.Concat([
		[for n in namespaceObjects {corev1.#Namespace & {apiVersion: "v1", kind: "Namespace"} & n}],
		[for p in policies {netv1.#NetworkPolicy & {apiVersion: "networking.k8s.io/v1", kind: "NetworkPolicy"} & p}],
		up.objects,
	])
}
