// Package istiod is the istiod component. It is not ported yet: hydrate renders it with
// components/istiod.
package istiod

import "cell.poc.internal/config/cue/schema"

#Component: schema.#Render & {ported: false}
