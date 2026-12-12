@extern(embed)

// Package argocd is the argocd component of the base cell: the Argo CD core install of the kustomization of this
// directory, with the AppProjects of the role of the cluster. It ports components/argocd/render.sh. upstream.yaml is
// the output of upstream.sh (mise run config:upstream): the kustomize build, then one List appprojects-<role> for
// roles cell and cp, which bundlectl projects prints from the allow-list.
//   - A cluster with role open keeps the project cell of project.yaml.
//   - A cluster with role cell or cp gets the projects of its List instead, the spec that the applier checks.
package argocd

import (
	"list"
	"strings"

	"cell.poc.internal/config/cue/schema"
)

_upstream: _ @embed(file="upstream.yaml", type=text)

#Component: schema.#Render & {
	cluster: role: _
	facts: _

	// The repo server runs cell-proxy as the token client of the bundle store. The token goes in before the parse, as
	// hydrate replaced it. The parse also waits for the fact, so the host does not evaluate the 2 MB of upstream objects
	// in the rounds before the fact arrives.
	facts: need: argocd: ["image/cell-proxy"]
	let up = (schema.#Upstream & {text: _upstream, tokens: "@CELL_PROXY_IMAGE@": facts.value["image/cell-proxy"]}).objects
	let kustomize = [for o in up if o.kind != "List" {o}]
	let projects = {for o in up if o.kind == "List" {(strings.TrimPrefix(o.metadata.name, "appprojects-")): o.items}}

	checks: {
		// render.sh stops when bundlectl prints no project for the role.
		"projects of role \(cluster.role)": true & (cluster.role == "open" || list.Contains([for r, p in projects if len(p) > 0 {r}], cluster.role))
	}

	objects: [
		if cluster.role == "open" {kustomize},
		if cluster.role != "open" {list.Concat([
			[for o in kustomize if o.kind != "AppProject" || o.metadata.name != "cell" {o}],
			projects[cluster.role],
		])},
	][0]
}
