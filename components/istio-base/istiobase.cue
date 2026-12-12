@extern(embed)

// Package istiobase is the istio-base component: the Istio CRDs and the default validation webhook, from the
// vendored chart. upstream.yaml is the output of upstream.sh (mise run config:upstream).
package istiobase

import "cell.poc.internal/config/cue/schema"

_upstream: _ @embed(file="upstream.yaml", type=text)

#Component: schema.#Render & {
	objects: (schema.#Upstream & {text: _upstream}).objects
}
