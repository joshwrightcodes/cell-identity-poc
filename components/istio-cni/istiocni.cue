@extern(embed)

// Package istiocni is the istio-cni component: the Istio CNI node agent, from the vendored chart. It sets up traffic
// redirection, so app pods need no NET_ADMIN init container. upstream.yaml is the output of upstream.sh (mise run
// config:upstream).
package istiocni

import "cell.poc.internal/config/cue/schema"

_upstream: _ @embed(file="upstream.yaml", type=text)

#Component: schema.#Render & {
	objects: (schema.#Upstream & {text: _upstream}).objects
}
