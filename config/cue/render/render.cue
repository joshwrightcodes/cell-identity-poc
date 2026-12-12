// Package render is the entry point that internal/render evaluates for one cluster. The host fills target,
// optionally only, and facts.value, and reads:
//   - facts.need: the facts to fetch next (see schema.#Facts),
//   - bootstrap: layer 1 (the kind cluster, the directly applied components and the root Application),
//   - set: the Argo CD components of layers 2 and 3, the input of bundle.ComposeRoot,
//   - harness and link: the components that the harness applies itself,
//   - bundles: the objects of each component,
//   - checks: the refusals of each component and of the cluster settings.
//
// The apps of config/cue/apps that the cluster runs come after the sets, and every component gets them as the
// input apps. renderApps false leaves them out, for the parity tests: the scripts that the tests compare with know
// no app.
package render

import (
	"list"
	"strings"

	"cell.poc.internal/config/cue/app"
	"cell.poc.internal/config/cue/apps"
	"cell.poc.internal/config/cue/clusters"
	"cell.poc.internal/config/cue/layers/base"
	layer1 "cell.poc.internal/config/cue/layers/bootstrap"
	"cell.poc.internal/config/cue/layers/platform"
	"cell.poc.internal/config/cue/schema"

	"cell.poc.internal/components/apps-demo:appsdemo"
	"cell.poc.internal/components/argocd"
	"cell.poc.internal/components/argocd-agent:argocdagent"
	"cell.poc.internal/components/cell-controller:cellcontroller"
	"cell.poc.internal/components/cell-gateway:cellgateway"
	"cell.poc.internal/components/cell-identity:cellidentity"
	"cell.poc.internal/components/cell-system:cellsystem"
	"cell.poc.internal/components/central-view:centralview"
	"cell.poc.internal/components/envd"
	"cell.poc.internal/components/external-secrets:externalsecrets"
	"cell.poc.internal/components/istio-base:istiobase"
	"cell.poc.internal/components/istio-cni:istiocni"
	"cell.poc.internal/components/istio-egress:istioegress"
	"cell.poc.internal/components/istiod"
	"cell.poc.internal/components/mesh-policy:meshpolicy"
	"cell.poc.internal/components/mesh-view:meshview"
	"cell.poc.internal/components/mesh-view-hub:meshviewhub"
	"cell.poc.internal/components/mgmt-api:mgmtapi"
	"cell.poc.internal/components/namespaces"
	"cell.poc.internal/components/network-policy:networkpolicy"
	"cell.poc.internal/components/observability-store:observabilitystore"
	"cell.poc.internal/components/observability-system:observabilitysystem"
	"cell.poc.internal/components/otel-uplink:oteluplink"
	"cell.poc.internal/components/relay-system:relaysystem"
	"cell.poc.internal/components/spire-server:spireserver"
	"cell.poc.internal/components/telemetry-gateway:telemetrygateway"
)

target:  string
cluster: clusters.clusters[target]
facts:   schema.#Facts

// only names the components to render, separated by commas. Empty renders every component of the cluster,
// as hydrate does; the harness renders the link and late components in their own phases.
only: *"" | string

// renderApps false renders the cluster without its apps.
renderApps: *true | bool
let appsHere = [if renderApps for a in apps.on[target] {a}]

// Layer 1.
bootstrap: (layer1.#Bootstrap & {"cluster": cluster})

let layer3 = [for name in cluster.sets if name != "base-cell" {platform.sets[name]}]

// Layers 2 and 3, in the order of the sets of the cluster, as scripts/lib.sh reads them.
set: [...schema.#Component] & list.Concat([
	[if list.Contains(cluster.sets, "base-cell") for c in base.set {c}],
	list.Concat([for s in layer3 {s.components}]),
	[for a in appsHere {a.component}],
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
// Each app renders through the standard of config/cue/app.
let appComponents = {for a in appsHere {(a.name): app.#Bundle & {#app: a}}}
let byName = {
	for n, c in #components {(n): c}
	appComponents
}
let present = [for n in wanted if byName[n].ported {n}]

let rendered = {
	for n in present {
		(n): byName[n] & {
			"cluster":  cluster
			"clusters": clusters.clusters
			"common":   clusters.common
			"apps":     appsHere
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
	"apps": apps.checks
	appNames: {for n, _ in apps.registry {"app \(n) does not take the name of a component": true & (#components[n] == _|_)}}
}
