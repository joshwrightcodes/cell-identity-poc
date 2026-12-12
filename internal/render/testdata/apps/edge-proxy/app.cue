@extern(embed)

// Package edgeproxy is a fixture: a platform app of third-party objects from upstream.yaml.
package edgeproxy

import (
	"cell.poc.internal/config/cue/app"
	"cell.poc.internal/config/cue/schema"
)

_upstream: _ @embed(file="upstream.yaml", type=text)

App: app.#App & {
	kind: "platform"
	placement: clusters: ["dev-cell-1", "dev-cp"]
	egress: true
	objects: (schema.#Upstream & {text: _upstream, tokens: "@LISTEN_PORT@": "8443"}).objects
}
