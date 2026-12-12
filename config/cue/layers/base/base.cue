// Package base is layer 2: the base cell that every cluster with components runs. Its set is the
// base-cell set of scripts/lib.sh, with the sync wave and namespace of each Argo CD Application.
package base

import (
	"list"

	"cell.poc.internal/config/cue/schema"
)

// set is the base-cell set. Layer 3 adds its own sets after it.
set: [...schema.#Component] & [
	{name: "namespaces", wave: -2, namespace: "default"},
	{name: "argocd", wave: -1, namespace: "argocd"},
	{name: "cell-system", wave: -1, namespace: "cell-system"},
	{name: "network-policy", wave: 0, namespace: "default"},
	{name: "istio-base", wave: 1, namespace: "istio-system", ignoreDifferences: _webhookFailurePolicy},
	{name: "istio-cni", wave: 2, namespace: "istio-system"},
	{name: "istiod", wave: 3, namespace: "istio-system", ignoreDifferences: _istiodWebhooks},
	{name: "observability-system", wave: 3, namespace: "observability-system"},
	{name: "istio-egress", wave: 4, namespace: "istio-egress"},
	{name: "mesh-policy", wave: 4, namespace: "istio-system"},
	{name: "apps-demo", wave: 5, namespace: "apps-demo"},
]

// istiod sets the webhook failure policy at run time, so Argo CD must not reset it.
_webhookFailurePolicy: [{
	group:             "admissionregistration.k8s.io"
	kind:              "ValidatingWebhookConfiguration"
	jqPathExpressions: [".webhooks[]?.failurePolicy", ".webhooks[]?.clientConfig.caBundle"]
}]

// istiod writes the CA bundle and failure policy into its webhooks at run time.
_istiodWebhooks: list.Concat([_webhookFailurePolicy, [{
	group:             "admissionregistration.k8s.io"
	kind:              "MutatingWebhookConfiguration"
	jqPathExpressions: [".webhooks[]?.clientConfig.caBundle"]
}]])
