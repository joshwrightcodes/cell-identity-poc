// Package meshpolicy is the mesh-policy component of the base cell: the mesh-wide rules. Policies in the
// root namespace istio-system apply to the whole mesh.
package meshpolicy

import "cell.poc.internal/config/cue/schema"

#Component: schema.#Render & {
	checks: {}

	objects: [
		{
			apiVersion: "security.istio.io/v1"
			kind:       "PeerAuthentication"
			metadata:   {name: "default", namespace: "istio-system"}
			spec: mtls: mode: "STRICT"
		},
		{
			apiVersion: "telemetry.istio.io/v1"
			kind:       "Telemetry"
			metadata:   {name: "mesh-default", namespace: "istio-system"}
			spec: {
				tracing:       [{providers: [{name: "otel-tracing"}], randomSamplingPercentage: 100}]
				accessLogging: [{providers: [{name: "otel-access-log"}]}]
			}
		},
		// Each workload namespace starts with no allowed requests: an AuthorizationPolicy with an empty spec
		// denies every request to the workloads of its namespace. apps-sample holds the pods of the app class,
		// and no policy allows a request to them.
		for ns in ["apps-demo", "apps-sample"] {
			apiVersion: "security.istio.io/v1"
			kind:       "AuthorizationPolicy"
			metadata:   {name: "deny-all", namespace: ns}
			spec:       {}
		},
	]
}
