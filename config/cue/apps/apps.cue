// Package apps resolves the apps of apps/<name>/app.cue against the clusters. registry.cue lists them; mise run
// config:apps writes it from the directories under apps/, and TestAppsRegistryCurrent checks that it is current.
//
// on gives the apps of each cluster, in name order. The render host appends them to the set of the cluster, and
// passes them to every component as the input apps, so the namespaces, network-policy, mesh-policy and
// observability-system components add what each app needs. The policy package reads on for the allow-list.
package apps

import (
	"list"

	"cell.poc.internal/config/cue/app"
	"cell.poc.internal/config/cue/clusters"
	"cell.poc.internal/config/cue/layers/base"
	"cell.poc.internal/config/cue/layers/platform"
	"cell.poc.internal/config/cue/schema"
)

registry: [schema.#DNSLabel]: app.#App

let names = list.SortStrings([for n, _ in registry {n}])

// #placed is true when cluster runs app.
#placed: {
	#app:     app.#App
	#cluster: schema.#Cluster
	let p = #app.placement
	out: list.Contains(#cluster.sets, "base-cell") &&
		(list.Contains(p.clusters, #cluster.name) || list.Contains(p.roles, #cluster.role)) &&
		!list.Contains(p.exclude, #cluster.name)
}

on: {for cn, c in clusters.clusters {
	(cn): [for n in names if (#placed & {#app: registry[n], #cluster: c}).out {registry[n]}]
}}

// The namespaces that the clusters own already. An app takes a namespace of its own.
reservedNamespaces: list.Concat([
	["default", "kube-system", "kube-public", "kube-node-lease", "local-path-storage"],
	// The namespace of the app class that the gates use, and the harness namespace of the cell operations.
	["apps-sample", "cell-ops-system"],
	[for c in base.set {c.namespace}],
	list.Concat([for _, s in platform.sets {list.Concat([
		[for c in s.components {c.namespace}],
		[for c in s.harness {c.namespace}],
		[for c in s.link {c.namespace}],
	])}]),
])

let appNamespaces = [for n in names {registry[n].namespace}]

checks: {
	"apps take distinct namespaces": true & list.UniqueItems(appNamespaces)
	for n in names {
		let a = registry[n]
		let p = a.placement
		"app \(n): its name is the name of its directory": true & (a.name == n)
		// The checks of the spec run here too, so an app that no cluster runs yet is checked.
		"app \(n): spec": a.checks
		"app \(n): the namespace \(a.namespace) is its own": false & list.Contains(reservedNamespaces, a.namespace)
		for cn in list.Concat([p.clusters, p.exclude]) {
			"app \(n): the placement names the cluster \(cn)": true & (clusters.clusters[cn] != _|_)
		}
		for cn in p.clusters if clusters.clusters[cn] != _|_ {
			"app \(n): the cluster \(cn) runs the base cell": true & list.Contains(clusters.clusters[cn].sets, "base-cell")
		}
		if a.kind == "tenant" {
			for cn, c in clusters.clusters if (#placed & {#app: a, #cluster: c}).out {
				"app \(n): a tenant runs in cells only, and \(cn) has the role \(c.role)": true & (c.role == "cell")
			}
		}
	}
}
