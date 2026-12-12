// Package render is the entry point that internal/render evaluates for one cluster. The host fills target,
// optionally only, and facts.value, and reads:
//   - facts.need: the facts to fetch next (see schema.#Facts),
//   - bootstrap: layer 1 (the kind cluster, the directly applied components and the root Application),
//   - set: the Argo CD components of layers 2 and 3, the input of bundle.ComposeRoot,
//   - harness and link: the components that the harness applies itself,
//   - bundles: the objects of each component,
//   - checks: the refusals of each component and of the cluster settings.
package render

import (
	"list"
	"strings"

	"cell.poc.internal/config/clusters"
	"cell.poc.internal/config/layers/base"
	layer1 "cell.poc.internal/config/layers/bootstrap"
	"cell.poc.internal/config/layers/platform"
	"cell.poc.internal/config/schema"

	"cell.poc.internal/config/components/appsdemo"
	"cell.poc.internal/config/components/argocd"
	"cell.poc.internal/config/components/argocdagent"
	"cell.poc.internal/config/components/cellcontroller"
	"cell.poc.internal/config/components/cellgateway"
	"cell.poc.internal/config/components/cellidentity"
	"cell.poc.internal/config/components/cellsystem"
	"cell.poc.internal/config/components/centralview"
	"cell.poc.internal/config/components/envd"
	"cell.poc.internal/config/components/externalsecrets"
	"cell.poc.internal/config/components/istiobase"
	"cell.poc.internal/config/components/istiocni"
	"cell.poc.internal/config/components/istioegress"
	"cell.poc.internal/config/components/istiod"
	"cell.poc.internal/config/components/meshpolicy"
	"cell.poc.internal/config/components/meshview"
	"cell.poc.internal/config/components/meshviewhub"
	"cell.poc.internal/config/components/mgmtapi"
	"cell.poc.internal/config/components/namespaces"
	"cell.poc.internal/config/components/networkpolicy"
	"cell.poc.internal/config/components/observabilitystore"
	"cell.poc.internal/config/components/observabilitysystem"
	"cell.poc.internal/config/components/oteluplink"
	"cell.poc.internal/config/components/relaysystem"
	"cell.poc.internal/config/components/spireserver"
	"cell.poc.internal/config/components/telemetrygateway"
)

target:  string
cluster: clusters.clusters[target]
facts:   schema.#Facts

// only names the components to render, separated by commas. Empty renders every component of the cluster,
// as hydrate does; the harness renders the link and late components in their own phases.
only: *"" | string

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

// #components holds every component by name; a definition, so an unused template is not evaluated. TestComponentsRegistered checks that each name of a set is here.
#components: {
	"namespaces": namespaces.#Component
	"argocd": argocd.#Component
	"cell-system": cellsystem.#Component
	"network-policy": networkpolicy.#Component
	"istio-base": istiobase.#Component
	"istio-cni": istiocni.#Component
	"istiod": istiod.#Component
	"observability-system": observabilitysystem.#Component
	"istio-egress": istioegress.#Component
	"mesh-policy": meshpolicy.#Component
	"apps-demo": appsdemo.#Component
	"external-secrets": externalsecrets.#Component
	"spire-server": spireserver.#Component
	"observability-store": observabilitystore.#Component
	"relay-system": relaysystem.#Component
	"cell-identity": cellidentity.#Component
	"argocd-agent": argocdagent.#Component
	"otel-uplink": oteluplink.#Component
	"mesh-view": meshview.#Component
	"cell-controller": cellcontroller.#Component
	"envd": envd.#Component
	"cell-gateway": cellgateway.#Component
	"mgmt-api": mgmtapi.#Component
	"central-view": centralview.#Component
	"telemetry-gateway": telemetrygateway.#Component
	"mesh-view-hub": meshviewhub.#Component
}

let names = list.Concat([[for c in set {c.name}], [for c in harness {c.name}], [for c in link {c.name}]])
let wanted = [if only == "" for n in names {n}, if only != "" for n in strings.Split(only, ",") {n}]
// A name of only that the cluster does not render is an error, so a typo does not render nothing.
_onlyKnown: [for n in wanted {true & list.Contains(names, n)}]
let present = [for n in wanted if #components[n].ported {n}]

let rendered = {
	for n in present {
		(n): #components[n] & {
			"cluster":  cluster
			"clusters": clusters.clusters
			"common":   clusters.common
			"facts": value: facts.value
		}
	}
}

bundles: {for n, r in rendered {(n): r.objects}}
facts: need: {for n, r in rendered for label, want in r.facts.need {"\(n):\(label)": want}}

// The checks of each component, and of the cluster settings. The host validates them with the bundles.
checks: {
	// No "!= _|_" guard here: an error is also _|_, and the guard would drop a failing check without a word.
	for n, r in rendered {(n): r.checks}
	settings: cluster
	onlyKnown: _onlyKnown
}
