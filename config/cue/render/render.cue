// Package render is the entry point that internal/render evaluates for one cluster. The host sets target
// with a tag, fills facts.value, and reads:
//   - facts.need: the facts to fetch next (see schema.#Facts),
//   - bootstrap: layer 1 (the kind cluster, the directly applied components and the root Application),
//   - set: the Argo CD components of layers 2 and 3, the input of bundle.ComposeRoot,
//   - harness and link: the components that the harness applies itself,
//   - bundles: the objects of each component that this spike ports.
package render

import (
	"list"

	"cell.poc.internal/config/clusters"
	"cell.poc.internal/config/layers/base"
	layer1 "cell.poc.internal/config/layers/bootstrap"
	"cell.poc.internal/config/layers/platform"
	"cell.poc.internal/config/layers/platform/spireserver"
	"cell.poc.internal/config/schema"
)

target:  string @tag(target)
cluster: clusters.clusters[target]
facts:   schema.#Facts

// Layer 1.
bootstrap: (layer1.#Bootstrap & {"cluster": cluster})

let layer3 = [for name in cluster.sets if name != "base-cell" {platform.sets[name]}]

// Layers 2 and 3, in the order of the sets of the cluster, as scripts/lib.sh reads them.
set: [...schema.#Component] & list.Concat([
	[if list.Contains(cluster.sets, "base-cell") for c in base.set {c}],
	list.Concat([for s in layer3 {s.components}]),
])
harness: list.Concat([for s in layer3 {s.harness}])
link:    list.Concat([for s in layer3 {s.link}])

// The components that this spike ports. Every other component still renders through render.sh.
let ported = {
	"network-policy": base.#NetworkPolicy & {"cluster": cluster, "facts": facts}
	"spire-server":   spireserver.#SpireServer & {"cluster": cluster, "facts": facts, env: clusters.common.env}
}
let names = [for c in set {c.name}]
let present = [for n, _ in ported if list.Contains(names, n) {n}]
bundles: {for n in present {(n): ported[n].objects}}
facts: need: {for n in present {ported[n].facts.need}}

// The checks of each ported component, and of the cluster settings. The host validates them with the bundles.
checks: {
	// No "!= _|_" guard here: an error is also _|_, and the guard would drop a failing check without a word.
	for n in present {(n): ported[n].checks}
	settings: cluster
}
