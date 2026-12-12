package lib

import (
	"strconv"

	"cell.poc.internal/config/cue/schema"
)

// #HostsvcAddress is where the pods of a cluster reach the host service on this Mac: the one IPv4 address that
// host.docker.internal has in the node container of the cluster (fact hostsvc-address/<cluster>, hostsvc_address in
// components/lib/hostsvc-pin.sh), and the port of the service. The reader fails when the node resolves no address or
// more than one, because a policy can admit only one.
//
// Inputs: cluster; port (common.hostsvcPort); values. Outputs: need; ip; addr, ip:port for --hostsvc-addr; egress,
// the NetworkPolicy egress rule to that address and port only.
//
//	let host = lib.#HostsvcAddress & {cluster: cluster.name, port: common.hostsvcPort, values: facts.value}
#HostsvcAddress: {
	cluster: schema.#DNSLabel
	port:    schema.#Port
	values:  {...}
	need:    ["hostsvc-address/\(cluster)"]
	ip:      values["hostsvc-address/\(cluster)"] & schema.#IPv4
	let p = port
	addr: "\(ip):\(strconv.FormatInt(p, 10))"
	egress: {to: [{ipBlock: cidr: "\(ip)/32"}], ports: [{protocol: "TCP", port: p}]}
}

// #HostsvcPin is the certificate that the host service presents (fact hostsvc-pin, hostsvc_pin_configmap in
// components/lib/hostsvc-pin.sh). The reader starts the service when it does not serve, and takes the SHA-256 from its
// status. A client of the service pins the certificate from ConfigMap hostsvc-pin.
//
// Inputs: namespace, of the ConfigMap; values. Outputs: need; pem; sha256; configMap, ConfigMap hostsvc-pin with key
// hostsvc.crt and sha256 in the annotation poc.internal/hostsvc-pin-sha256. A render copies sha256 to its pod template
// under the same annotation, so a new certificate restarts the pod.
//
//	let pin = lib.#HostsvcPin & {namespace: "mgmt-system", values: facts.value}
#HostsvcPin: {
	namespace: schema.#DNSLabel
	values:    {...}
	need:      ["hostsvc-pin"]
	let f = values["hostsvc-pin"]
	// The render scripts refused a pin without these, with "the host service pin has no checksum".
	pem:    f.pem & =~"-----BEGIN CERTIFICATE-----"
	sha256: f.sha256 & =~"^[0-9a-f]{64}$"
	configMap: {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			name:        "hostsvc-pin"
			"namespace": namespace
			annotations: "poc.internal/hostsvc-pin-sha256": sha256
		}
		data: "hostsvc.crt": pem
	}
}
