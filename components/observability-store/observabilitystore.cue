@extern(embed)

// Package observabilitystore is the observability-store component: the telemetry store of management, a bundle at
// wave 8. It ports components/observability-store/render.sh. The files of this directory are embedded as text:
//   - lgtm.yaml: StatefulSet lgtm (grafana/otel-lgtm), its Service and NetworkPolicy. The pod template carries the
//     SHA-256 of the config files and the Grafana files, so a change restarts the pod.
//   - prometheus.yaml and loki.yaml: ConfigMap lgtm-config.
//   - grafana/: the dashboards, the alert rules and the provider file that go run ./cmd/dashgen writes. Each
//     dashboard gets ConfigMap lgtm-dashboard-<name>, and lgtm-grafana holds provider.yaml and rules.json.
//   - grafana-password.yaml: the Password generator and ExternalSecret of the Grafana admin password.
//   - prom-readonly.yaml: the read-only Prometheus proxy, whose policy admits the kubelet from the node addresses.
package observabilitystore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"list"
	"path"
	"strings"

	"cell.poc.internal/config/cue/schema"
)

_lgtm:           _ @embed(file="lgtm.yaml", type=text)
_prometheus:     _ @embed(file="prometheus.yaml", type=text)
_loki:           _ @embed(file="loki.yaml", type=text)
_password:       _ @embed(file="grafana-password.yaml", type=text)
_promReadonly:   _ @embed(file="prom-readonly.yaml", type=text)
_provider:       _ @embed(file="grafana/provider.yaml", type=text)
_rules:          _ @embed(file="grafana/alerting/rules.json", type=text)
_dashboardFiles: _ @embed(glob="grafana/dashboards/*.json", type=text)

_namespace: "observability-system"

// The files of one ConfigMap stay below 256 KiB together, as a margin, because Kubernetes limits an object to 1 MiB
// and the applications sync with server-side apply.
_maxConfigMap: 262144

// The dashboards by name, in the order of the file names, as the glob of render.sh gives them.
_dashboardNames: list.SortStrings([for p, _ in _dashboardFiles {strings.TrimSuffix(path.Base(p), ".json")}])
_dashboards:     {for p, body in _dashboardFiles {(strings.TrimSuffix(path.Base(p), ".json")): body}}

// The checksum covers the config files, then the dashboards, the provider file and the alert rules, as render.sh
// concatenates them.
_configSum: hex.Encode(sha256.Sum256(strings.Join(list.Concat([
	[_prometheus, _loki],
	[for n in _dashboardNames {_dashboards[n]}],
	[_provider, _rules],
]), "")))

// _configMap is a ConfigMap of the namespace with data.
_configMap: {
	name: string
	data: [string]: string
	out: {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata:   {"name": name, namespace: _namespace}
		"data":     data
	}
}

#Component: schema.#Render & {
	cluster: name: _
	facts: _

	facts: need: "observability-store": ["cluster/\(cluster.name)", "image/cell-proxy"]
	let nodeIPsText = facts.value["cluster/\(cluster.name)"].NODE_IPS
	let image = facts.value["image/cell-proxy"]

	// The node addresses, as ipv4_list of components/lib/addresses.sh reads them.
	let nodeIPs = strings.Fields(nodeIPsText)

	checks: {
		// No NetworkPolicy rule may get an empty peer list, which would admit every peer.
		"NODE_IPS holds an address": true & len(nodeIPs) > 0
		for ip in nodeIPs {
			"NODE_IPS address \(ip) is IPv4": true & (ip =~ "^([0-9]{1,3}\\.){3}[0-9]{1,3}$")
		}
		"a dashboard in grafana/dashboards": true & len(_dashboardNames) > 0
		for n in _dashboardNames {
			"dashboard \(n) is at most \(_maxConfigMap) bytes": true & len(_dashboards[n]) <= _maxConfigMap
		}
		"provider.yaml and rules.json are at most \(_maxConfigMap) bytes": true & len(_provider)+len(_rules) <= _maxConfigMap
	}

	let lgtm = (schema.#Upstream & {text: _lgtm, tokens: "@LGTM_CONFIG_SHA256@": _configSum}).objects
	let dashboardVolume = {
		name: "grafana-dashboards"
		projected: sources: [for n in _dashboardNames {configMap: name: "lgtm-dashboard-\(n)"}]
	}
	let peers = [for ip in nodeIPs {ipBlock: cidr: ip + "/32"}]

	objects: list.Concat([
		// lgtm.yaml, with the projected volume of the dashboards added to the StatefulSet.
		[for o in lgtm {
			[
				if o.kind == "StatefulSet" {
					{for k, v in o if k != "spec" {(k): v}}
					spec: {
						{for k, v in o.spec if k != "template" {(k): v}}
						template: {
							{for k, v in o.spec.template if k != "spec" {(k): v}}
							spec: {
								{for k, v in o.spec.template.spec if k != "volumes" {(k): v}}
								volumes: list.Concat([o.spec.template.spec.volumes, [dashboardVolume]])
							}
						}
					}
				},
				o,
			][0]
		}],
		// render.sh read the config files through $(cat), which drops the final newline.
		[(_configMap & {name: "lgtm-config", data: {
			"prometheus.yaml": strings.TrimRight(_prometheus, "\n")
			"loki.yaml":       strings.TrimRight(_loki, "\n")
		}}).out],
		[(_configMap & {name: "lgtm-grafana", data: {"provider.yaml": _provider, "rules.json": _rules}}).out],
		[for n in _dashboardNames {(_configMap & {name: "lgtm-dashboard-\(n)", data: "\(n).json": _dashboards[n]}).out}],
		(schema.#Upstream & {text: _password}).objects,
		// @NODE_PEERS@ stands for the whole peer list, so it goes in as a JSON flow sequence, quotes included.
		(schema.#Upstream & {
			text: strings.Replace(_promReadonly, "\"@NODE_PEERS@\"", json.Marshal(peers), -1)
			tokens: "@CELL_PROXY_IMAGE@": image
		}).objects,
	])
}
