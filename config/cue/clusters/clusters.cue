// Package clusters holds the topology of harness/topology.yaml and the settings of cells/*.env, typed.
// Each cluster is a #Cluster, so a bad subnet, a duplicate role or an SVID lifetime above ca_ttl / 6
// fails here, before any render runs.
package clusters

import (
	"list"

	"cell.poc.internal/config/schema"
)

nodeImage: "docker.io/kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"

common: schema.#Common & {
	env:           "dev"
	argocdVersion: "v3.6.1"
	istioVersion:  "1.30.8"
	hostsvcPort:   17443
	argocdAgent: {
		version:         "v0.10.0"
		image:           "quay.io/argoprojlabs/argocd-agent:v0.10.0@sha256:ec9baba6e81555bfa5ce1fa6252f06c6100b56ae7f85273ba2f7e2309303800d"
		manifestsSHA256: "c0cda6f7fbed368c4b3f7dd085095df47f79436cd4894d22a6cfa9eb0d647c56"
	}
	externalSecrets: {
		version:     "2.14.0"
		chartSHA256: "0a6d9e91b1ff50adfdbf24b50b582babfa7c5b7df42b21974ca4b3fb88ee5e34"
	}
	kiali: {
		version:     "v2.34.1"
		image:       "quay.io/kiali/kiali:v2.34.1@sha256:88d96c7b7b9bd9ceaf3b2a8097c0b0d2c5ae15f8d3a17017a5f3a163f5115d2c"
		chartSHA256: "e0219681933f85428be50fae18747778dd81ee621272473683fb3e62538f418f"
	}
}

// The cells whose SPIRE agents attest to dev-cp, and the subjects that each of them runs.
let cellSubjects = [
	{namespace: "cell-identity-system", serviceAccount: "celld", role: "celld"},
	{namespace: "argocd", serviceAccount: "argocd-agent", role: "argocd-agent"},
	{namespace: "observability-system", serviceAccount: "otel-uplink", role: "otel"},
	{namespace: "mesh-view-system", serviceAccount: "mesh-view", role: "mesh-view"},
]

clusters: [string]~(Name,_): schema.#Cluster & {name: Name}

clusters: management: {
	podSubnet:       "10.10.0.0/16"
	serviceSubnet:   "10.110.0.0/16"
	sets:            ["base-cell", "external-secrets", "spire-server", "observability-store", "mgmt-plane", "central-view", "telemetry-gateway", "mesh-view-hub", "admission"]
	meshTrustDomain: _
	bundleStorePort: 5050
	spire: {
		trustDomain: "mgmt.poc.internal"
		// The CA lives 90 days, so no CA rotation falls inside a run.
		caTTL:   "2160h"
		svidTTL: "1h"
		localWorkloads: [
			{path: "argocd/principal", namespace: "central-view-system", serviceAccount: "argocd-agent-principal"},
			{path: "telemetry", namespace: "observability-system", serviceAccount: "telemetry-gateway"},
			{path: "kiali", namespace: "mesh-view-system", serviceAccount: "mesh-view-hub"},
			{path: "api", namespace: "mgmt-system", serviceAccount: "mgmtd"},
		]
	}
	view: {
		cells:          ["dev-cell-1", "dev-cell-2"]
		controlPlane:   "dev-cp"
		meshCells:      {"dev-cell-1": 18001, "dev-cell-2": 18002}
		meshNamespaces: ["apps-demo", "apps-sample", "istio-system", "istio-egress"]
	}
	externalSecretsNamespace: "observability-system"
	collector: {
		plane:   "management"
		store:   "lgtm.observability-system.svc.cluster.local:4317"
		cluster: "management"
		senders: ["apps-demo", "argocd", "istio-egress", "central-view-system", "mesh-view-system", "mgmt-system"]
		jobs:    ["argocd-central", "argocd-agent-principal", "spire-server"]
	}
}

clusters: "dev-cp": {
	podSubnet:       "10.11.0.0/16"
	serviceSubnet:   "10.111.0.0/16"
	sets:            ["base-cell", "external-secrets", "spire-server", "relay-system", "telemetry-uplink", "cell-controller", "envd", "cell-gateway", "admission"]
	meshTrustDomain: _
	bundleStorePort: 5051
	spire: {
		trustDomain: "dev.env.poc.internal"
		upstream:    "disk"
		datastore:   "postgres"
		replicas:    2
		// 1m lets a gate see two renewals in about a minute.
		svidTTL:        "1m"
		agentCells:     ["dev-cell-1", "dev-cell-2"]
		"cellSubjects": cellSubjects
		localWorkloads: [
			{path: "cp/otel", namespace: "observability-system", serviceAccount: "otel-uplink"},
			{path: "envd", namespace: "envd-system", serviceAccount: "envd"},
			{path: "cp/gateway", namespace: "gateway-system", serviceAccount: "cell-gateway"},
			{path: "cp/cell-controller", namespace: "cell-controller-system", serviceAccount: "cell-controller"},
		]
	}
	relay: {
		target:          "management"
		viewRoutes:      [{nodePort: 30443, containerPort: 8443, targetNodePort: 31443}, {nodePort: 30445, containerPort: 8445, targetNodePort: 31445}]
		telemetryRoutes: [{nodePort: 30444, containerPort: 8444, targetNodePort: 31444}]
	}
	secretStoreNamespaces: ["spire-system"]
	collector: {
		plane:   "environment"
		senders: ["apps-demo", "argocd", "cell-controller-system", "envd-system", "gateway-system", "istio-egress", "relay-system", "spire-system"]
		jobs:    ["spire-server"]
	}
}

// The two cells differ only in name, subnets and store port.
#Cell: schema.#Cluster & {
	sets:               ["base-cell", "cell-identity", "argocd-agent", "otel-uplink", "mesh-view", "admission"]
	meshTrustDomain:    _
	spireServerCluster: "dev-cp"
	collector: {
		plane:   "cell"
		senders: ["apps-demo", "argocd", "istio-egress", "cell-identity-system", "mesh-view-system"]
		jobs:    ["argocd-agent"]
	}
}

clusters: "dev-cell-1": #Cell & {podSubnet: "10.20.0.0/16", serviceSubnet: "10.120.0.0/16", bundleStorePort: 5052}
clusters: "dev-cell-2": #Cell & {podSubnet: "10.21.0.0/16", serviceSubnet: "10.121.0.0/16", bundleStorePort: 5053}
clusters: rogue:        {podSubnet: "10.30.0.0/16", serviceSubnet: "10.130.0.0/16", sets: []}

// Rules across clusters, from the comments of cells/*.env.
_crossChecks: {
	for c in clusters if c.view != _|_ {
		for v in c.view.cells {
			// Each cell of the view runs the argocd-agent set, and attests to the control plane of the view.
			"\(c.name)/view/\(v)": true & list.Contains(clusters[v].sets, "argocd-agent") &
				list.Contains(clusters[c.view.controlPlane].spire.agentCells, v)
		}
	}
	for c in clusters if c.spireServerCluster != _|_ {
		"\(c.name)/spire-server": true & list.Contains(clusters[c.spireServerCluster].spire.agentCells, c.name)
	}
}
