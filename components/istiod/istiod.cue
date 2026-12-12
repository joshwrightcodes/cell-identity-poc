@extern(embed)

// Package istiod is the istiod component: the mesh control plane, from the vendored chart. Its CA is self-signed and
// belongs to this cluster only. upstream.yaml is the output of upstream.sh (mise run config:upstream); values.yaml
// holds the cluster name and the mesh trust domain as tokens, which this package replaces.
package istiod

import "cell.poc.internal/config/cue/schema"

_upstream: _ @embed(file="upstream.yaml", type=text)

#Component: schema.#Render & {
	cluster: _

	objects: (schema.#Upstream & {
		text: _upstream
		tokens: {
			"@CELL_NAME@":              cluster.name
			"@CELL_MESH_TRUST_DOMAIN@": cluster.meshTrustDomain
		}
	}).objects
}
