// Package argocd is the argocd component. It is not ported yet: hydrate renders it with
// components/argocd.
package argocd

import "cell.poc.internal/config/cue/schema"

#Component: schema.#Render & {ported: false}
