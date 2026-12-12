@extern(embed)

// Package istioegress is the istio-egress component: the egress gateway from the vendored chart, and the allowed
// external hosts of allowed-hosts.yaml. Nothing in it depends on the cluster. upstream.yaml is the output of
// upstream.sh (mise run config:upstream).
package istioegress

import "cell.poc.internal/config/cue/schema"

_upstream: _ @embed(file="upstream.yaml", type=text)

#Component: schema.#Render & {
	objects: (schema.#Upstream & {text: _upstream}).objects
}
