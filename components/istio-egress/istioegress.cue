// Package istioegress is the istio-egress component. It is not ported yet: hydrate renders it with
// components/istio-egress.
package istioegress

import "cell.poc.internal/config/cue/schema"

#Component: schema.#Render & {ported: false}
