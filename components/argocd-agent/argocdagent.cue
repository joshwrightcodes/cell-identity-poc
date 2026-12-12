// Package argocdagent is the argocd-agent component. It is not ported yet: hydrate renders it with
// components/argocd-agent.
package argocdagent

import "cell.poc.internal/config/cue/schema"

#Component: schema.#Render & {ported: false}
