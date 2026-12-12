package lib

import (
	sha "crypto/sha256"
	"encoding/hex"
	"list"
	"strconv"
	"strings"

	"cell.poc.internal/config/cue/schema"
)

// #IPv4List reads a list of IPv4 addresses separated by white space, as ipv4_list in components/lib/addresses.sh
// does. out holds at least one address, so no NetworkPolicy rule gets an empty peer list, which would admit every
// peer: an empty list or a value that is not IPv4 fails the render where out is used.
//
// Input: in, the text (for example f.NODE_IPS). Outputs: out, the addresses; peers, one ipBlock /32 peer for each.
//
//	(lib.#IPv4List & {in: f.API_SERVER_IPS}).peers
#IPv4List: {
	in:    string
	out:   [schema.#IPv4, ...schema.#IPv4] & [for ip in strings.Fields(in) {ip}]
	peers: [for ip in out {ipBlock: cidr: "\(ip)/32"}]
}

// #ClusterFacts reads build/<cluster>/facts.env of a cluster (fact cluster/<cluster>), with the checks that each
// render script made on these values.
//
// Inputs: cluster, the cluster name; values, the facts of the component (facts.value).
// Outputs: need; nodeIPs and apiServerIPs (lists of at least one IPv4 address), apiServerPort, apiServiceIP,
// dnsServiceIP, podCIDR, serviceCIDR, and two ready egress rules: apiServer (the API server addresses on its
// port, and the API Service on 443) and dns (kube-dns and the DNS Service address, UDP and TCP 53).
//
//	let cf = lib.#ClusterFacts & {cluster: cluster.name, values: facts.value}
//	facts: need: "my-component": cf.need
//	egress: cf.apiServer
#ClusterFacts: {
	cluster: schema.#DNSLabel
	values:  {...}
	need:    ["cluster/\(cluster)"]
	let f = values["cluster/\(cluster)"]

	nodeIPs:       (#IPv4List & {in: f.NODE_IPS}).out
	apiServerIPs:  (#IPv4List & {in: f.API_SERVER_IPS}).out
	apiServerPort: schema.#Port & strconv.Atoi(f.API_SERVER_PORT)
	apiServiceIP:  f.API_SERVICE_IP & schema.#IPv4
	dnsServiceIP:  f.DNS_SERVICE_IP & schema.#IPv4
	podCIDR:       f.POD_CIDR & schema.#CIDR
	serviceCIDR:   f.SERVICE_CIDR & schema.#CIDR

	nodePeers: [for ip in nodeIPs {ipBlock: cidr: "\(ip)/32"}]
	apiServer: [
		{to: [for ip in apiServerIPs {ipBlock: cidr: "\(ip)/32"}], ports: [{protocol: "TCP", port: apiServerPort}]},
		{to: [{ipBlock: cidr: "\(apiServiceIP)/32"}], ports: [{protocol: "TCP", port: 443}]},
	]
	dns: {
		to: [
			{
				namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "kube-system"
				podSelector: matchLabels: "k8s-app":                           "kube-dns"
			},
			{ipBlock: cidr: "\(dnsServiceIP)/32"},
		]
		ports: [{protocol: "UDP", port: 53}, {protocol: "TCP", port: 53}]
	}
}

// #NodeIP is the node address of a cluster, from the host service (fact hostsvc-cluster/<cluster>), as node_ip_of
// in the render scripts reads it with mise run hostsvc -- facts --cluster.
//
// Inputs: cluster; values. Outputs: need; ip, an IPv4 address.
//
//	let env = lib.#NodeIP & {cluster: cluster.spireServerCluster, values: facts.value}
#NodeIP: {
	cluster: schema.#DNSLabel
	values:  {...}
	need:    ["hostsvc-cluster/\(cluster)"]
	ip:      values["hostsvc-cluster/\(cluster)"].nodeIP & schema.#IPv4
}

// #Image is a ko image of build/images.env, pinned by digest (fact image/<repo>, ko_image in scripts/ko-image.sh).
// With binary: true it also reads the SHA-256 of /ko-app/<repo> in the image (fact binary-sha256/<repo>), the
// plugin_checksum that SPIRE checks before it starts a plugin.
//
// Inputs: repo; values; binary (default false). Outputs: need; ref; sha256 (with binary only).
//
//	let proxy = lib.#Image & {repo: "cell-proxy", values: facts.value}
#Image: {
	repo:   schema.#DNSLabel
	values: {...}
	binary: bool | *false
	need:   list.Concat([["image/\(repo)"], [if binary {"binary-sha256/\(repo)"}]])
	ref:    values["image/\(repo)"] & =~"@sha256:[0-9a-f]{64}$"
	if binary {
		sha256: values["binary-sha256/\(repo)"] & =~"^[0-9a-f]{64}$"
	}
}

// #PeerRoot holds the roots of the live SPIRE server of a cluster (fact peer-root/<cluster>/<trust domain>,
// peer_root_pem in components/lib/peer-root.sh). The reader has checked each root with pkigen: a CA of the trust
// domain, valid now. Roots hold only public certificates, so a render copies them into the bundle.
//
// Inputs: cluster, the cluster of the server; trustDomain; values; and, for the ConfigMap only, name and
// namespace.
// Outputs: need; pem, the roots as PEM; sha256, the hex SHA-256 of pem; configMap, the ConfigMap of
// peer_root_configmap: key root.crt, with sha256 in the annotation poc.internal/peer-root-sha256. A render copies
// sha256 to its pod template under the same annotation, so a new root restarts the pod.
//
//	let mgmtRoot = lib.#PeerRoot & {cluster: "management", trustDomain: "mgmt.poc.internal", values: facts.value,
//		name: "mgmt-root", namespace: "mesh-view-system"}
#PeerRoot: {
	cluster:     schema.#DNSLabel
	trustDomain: schema.#TrustDomain
	values:      {...}
	need:        ["peer-root/\(cluster)/\(trustDomain)"]
	pem:         values["peer-root/\(cluster)/\(trustDomain)"] & =~"-----BEGIN CERTIFICATE-----"
	sha256:      hex.Encode(sha.Sum256(pem))

	name:      schema.#DNSLabel
	namespace: schema.#DNSLabel
	configMap: {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			"name":      name
			"namespace": namespace
			annotations: "poc.internal/peer-root-sha256": sha256
		}
		data: "root.crt": pem
	}
}
