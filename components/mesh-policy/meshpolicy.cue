// Package meshpolicy is the mesh-policy component of the base cell: the mesh-wide rules. Policies in the
// root namespace istio-system apply to the whole mesh.
package meshpolicy

import (
	"list"

	"cell.poc.internal/config/cue/app"
	"cell.poc.internal/config/cue/schema"
)

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	apps:    _

	checks: {}

	// The app class may not hold policies, so this component holds those of each tenant app: deny-all in its
	// namespace, and an AuthorizationPolicy for each entry of its allow. A platform app holds its own.
	let appPolicies = list.Concat([for a in apps if a.mesh {list.Concat([
		[{
			apiVersion: "security.istio.io/v1"
			kind:       "AuthorizationPolicy"
			metadata: {name: "deny-all", namespace: a.namespace}
			spec: {}
		}],
		[if a.kind == "tenant" for p in (app.#Policies & {#app: a, #trustDomain: cluster.meshTrustDomain}).out {p}],
	])}])

	objects: list.Concat([[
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
	], appPolicies])
}
