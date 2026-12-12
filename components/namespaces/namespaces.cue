// Package namespaces is the namespaces component of the base cell: every namespace that the base cell owns,
// with its mesh membership and its Pod Security level. Platform namespaces stay out of the mesh, so Argo CD
// can repair Istio and SPIRE does not depend on it.
package namespaces

import (
	corev1 "k8s.io/api/core/v1"

	"cell.poc.internal/config/cue/schema"
)

#Component: schema.#Render & {
	checks: {}

	// Each namespace: whether the mesh injects a sidecar, its Pod Security level and any extra label.
	namespaces: [string]: {
		mesh:     bool | *false
		security: *"restricted" | "privileged"
		labels: [string]: string
	}
	namespaces: {
		argocd:        {}
		"cell-system": {}
		// istio-cni installs the CNI plugin on each node, so it needs host access.
		"istio-system": security: "privileged"
		// Envoy sends traces and access logs to the collector in plaintext, so strict mTLS would reject them.
		"observability-system": {}
		"istio-egress": mesh: true
		"apps-demo": {
			mesh: true
			labels: "cell.poc.internal/workloads": "true"
		}
		"apps-sample": mesh: true
	}

	objects: [for ns, n in namespaces {
		corev1.#Namespace & {
			apiVersion: "v1"
			kind:       "Namespace"
			metadata: {
				name: ns
				labels: {
					"istio-injection":                    [if n.mesh {"enabled"}, "disabled"][0]
					"pod-security.kubernetes.io/enforce": n.security
					n.labels
				}
			}
		}
	}]
}
