// Package bootstrap is layer 1: what a new cluster gets before Argo CD runs. scripts/up.sh creates the
// kind cluster through the host service, applies these components directly, waits for Argo CD, and then
// applies the root Application. From then on Argo CD syncs layers 2 and 3 from the root bundle.
package bootstrap

import (
	argo "cell.poc.internal/config/cue/crd/argoproj.io/v1alpha1"
	"cell.poc.internal/config/cue/schema"
)

// #Bootstrap is layer 1 of one cluster.
#Bootstrap: {
	cluster: schema.#Cluster

	// The kind cluster, from the topology.
	kind: {
		name:          cluster.name
		podSubnet:     cluster.podSubnet
		serviceSubnet: cluster.serviceSubnet
		issuer:        cluster.issuer
	}

	// The components that cell:up applies itself, before Argo CD can sync anything (BOOTSTRAP in
	// scripts/lib.sh). They are also in the base cell set, so Argo CD takes them over at the first sync.
	apply: ["namespaces", "argocd", "cell-system"]

	// The root Application follows the tag current of the root bundle. Each child Application in that bundle
	// pins its own bundle by digest. The label keeps the Argo CD Agent from mirroring it to the central view.
	root: argo.#Application & {
		apiVersion: "argoproj.io/v1alpha1"
		kind:       "Application"
		metadata: {
			name:      "root"
			namespace: "argocd"
			labels: "argocd-agent.argoproj-labs.io/ignore-sync": "true"
		}
		spec: {
			project: "cell"
			source: {
				repoURL:        "oci://127.0.0.1:5000/bundles/root"
				targetRevision: "current"
				path:           "."
			}
			destination: {
				server:    "https://kubernetes.default.svc"
				namespace: "argocd"
			}
			syncPolicy: automated: {prune: true, selfHeal: true}
		}
	}
}
