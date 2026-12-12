// Package externalsecrets is the external-secrets component. It is not ported yet: hydrate renders it with
// components/external-secrets.
package externalsecrets

import "cell.poc.internal/config/cue/schema"

#Component: schema.#Render & {ported: false}
