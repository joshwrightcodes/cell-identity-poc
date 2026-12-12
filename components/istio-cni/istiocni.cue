// Package istiocni is the istio-cni component. It is not ported yet: hydrate renders it with
// components/istio-cni.
package istiocni

import "cell.poc.internal/config/cue/schema"

#Component: schema.#Render & {ported: false}
