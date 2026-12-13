// Package platform is layer 3: what a cluster runs on top of the base cell, by set name. A set adds Argo CD
// components (in the root bundle), harness components (applied by cell:up) or link components (applied in
// the link phase, because their render reads other clusters). The waves come after the base cell.
package platform

import "cell.poc.internal/config/schema"

#Set: {
	components: [...schema.#Component]
	harness:    [...schema.#HarnessComponent]
	link:       [...{name: schema.#DNSLabel, namespace: schema.#DNSLabel}]
}

sets: [schema.#SetName]: #Set
sets: [string]:          {components: *[] | _, harness: *[] | _, link: *[] | _}

// The External Secrets Operator. It must be healthy, with its CRDs, before a later wave applies an ExternalSecret.
sets: "external-secrets": components: [{name: "external-secrets", wave: 6, namespace: "external-secrets"}]
// The SPIRE server of the environment trust domain. It comes last, after the base cell is healthy.
sets: "spire-server": components: [{name: "spire-server", wave: 7, namespace: "spire-system"}]
// The relay of the environment control plane.
sets: "relay-system": components: [{name: "relay-system", wave: 8, namespace: "relay-system"}]
// The telemetry store of management. It needs the operator of external-secrets, so it comes after wave 6.
sets: "observability-store": components: [{name: "observability-store", wave: 8, namespace: "observability-system"}]

sets: "cell-identity": harness: [{name: "cell-identity", namespace: "cell-identity-system"}]
sets: "argocd-agent": harness:  [{name: "argocd-agent", namespace: "argocd"}]
sets: "mesh-view": harness:     [{name: "mesh-view", namespace: "mesh-view-system"}]
sets: "otel-uplink": harness:   [{name: "otel-uplink", namespace: "observability-system", late: true}]
sets: "telemetry-uplink": sets["otel-uplink"]
sets: "cell-controller": harness: [{name: "cell-controller", namespace: "cell-controller-system", late: true}]
sets: envd: harness:              [{name: "envd", namespace: "envd-system", late: true}]
sets: "cell-gateway": harness:    [{name: "cell-gateway", namespace: "gateway-system", late: true}]
// The admission policies of the bundle role, and the default deny of the namespaces of the cluster itself.
sets: admission: harness: [{name: "admission", namespace: "kube-system"}]

sets: "mgmt-plane": link:        [{name: "mgmt-api", namespace: "mgmt-system"}]
sets: "central-view": link:      [{name: "central-view", namespace: "central-view-system"}]
sets: "telemetry-gateway": link: [{name: "telemetry-gateway", namespace: "observability-system"}]
sets: "mesh-view-hub": link:     [{name: "mesh-view-hub", namespace: "mesh-view-system"}]
