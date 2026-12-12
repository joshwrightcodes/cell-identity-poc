// Package policy is the allow-list of signed bundle sets: internal/bundle/allow.json, which bundle.Policy reads
// and the Rego policy reads as data.allow. mise run config:policy writes allow.json from allow, and
// TestPolicyMatchesAllowJSON checks that the file is current.
//
// The components of each role come from the layers and the sets of the clusters of that role, so a set that
// gains a component cannot leave the policy behind. The plane policies of the cell role come from the subjects
// that the SPIRE server of the cells admits. The apps of config/cue/apps that a cluster of a role runs join the role:
// a tenant app in the app class, a platform app in the platform class of the role.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"list"
	"strings"

	"cell.poc.internal/config/cue/app"
	"cell.poc.internal/config/cue/apps"
	"cell.poc.internal/config/cue/clusters"
	"cell.poc.internal/config/cue/layers/base"
	"cell.poc.internal/config/cue/layers/platform"
	"cell.poc.internal/config/cue/schema"
)

// #Kind is a kind as group/Kind, or Kind for the core group.
#Kind: =~"^([a-z0-9.-]+/)?[A-Z][A-Za-z0-9]*$"

// #Class is what a component of the class may contain and where it may sync (bundle.Class).
#Class: {
	project:               schema.#DNSLabel
	objectNamespaces:      [...schema.#DNSLabel]
	destinationNamespaces: [...schema.#DNSLabel]
	clusterKinds:          [...#Kind]
	namespacedKinds:       [...(#Kind | "*")]
	namespaceKinds?: [schema.#DNSLabel]: [...#Kind]
	serviceClusterIPOnly?:   true
	noSidecarOptOut?:        true
	ownServiceAccountsOnly?: true
	noReservedObjects?:      true
}

// #Role maps the components of a role to classes and names the harness objects that no bundle may touch
// (bundle.Role).
#Role: {
	components: [string]: or([for k, _ in allow.classes {k}])
	harnessNamespaces: [...schema.#DNSLabel]
	harnessClusterObjects: [...{kind: string, name: schema.#DNSLabel}]
	meshGuarded: [...schema.#DNSLabel]
	appComponents: [...string]
	appProjects: [...schema.#DNSLabel]
	planePolicies: [...{namespace: schema.#DNSLabel, name: schema.#DNSLabel}]
}

// The apps that some cluster of a role runs, once each, in name order.
#roleApps: {
	#role: schema.#Role
	let placed = {for c in clusters.clusters if c.role == #role for a in apps.on[c.name] {(a.name): a}}
	out: [for n in list.SortStrings([for n, _ in placed {n}]) {placed[n]}]
}
let cellApps = (#roleApps & {#role: "cell"}).out
let cpApps = (#roleApps & {#role: "cp"}).out
let tenantNamespaces = [for a in cellApps if a.kind == "tenant" {a.namespace}]
// The namespaces of the apps of a role, once each, in name order.
let cellAppNamespaces = list.SortStrings([for n, _ in {for a in cellApps {(a.namespace): true}} {n}])
let cpAppNamespaces = list.SortStrings([for n, _ in {for a in cpApps {(a.namespace): true}} {n}])

let platformNamespaces = ["argocd", "cell-system", "istio-system", "istio-egress", "observability-system", "apps-demo", "apps-sample"]
// The namespaces of the components that only the control plane runs.
let cpNamespaces = ["external-secrets", "spire-system", "relay-system"]

let platformClusterKinds = app.#ClusterKinds
let tenantKinds = app.#TenantKinds

// A platform bundle may put only policies in apps-sample and in the namespace of each tenant app: the namespaces of
// the app class.
let sampleKinds = {for n in list.Concat([["apps-sample"], tenantNamespaces]) {
	(n): ["networking.k8s.io/NetworkPolicy", "security.istio.io/AuthorizationPolicy"]
}}

// componentsOf lists the Argo CD components of a cluster: the base set, then the components of its other sets.
#componentsOf: {
	#cluster: schema.#Cluster
	out: list.Concat([
		[if list.Contains(#cluster.sets, "base-cell") for c in base.set {c.name}],
		list.Concat([for s in #cluster.sets if s != "base-cell" {[for c in platform.sets[s].components {c.name}]}]),
	])
}

// The components of a role: every cluster of the role must run the same components, or unification fails.
#roleComponents: {
	#role: schema.#Role
	let lists = [for c in clusters.clusters if c.role == #role {(#componentsOf & {#cluster: c}).out}]
	out: [...string]
	for l in lists {out: l}
}

let cellComponents = (#roleComponents & {#role: "cell"}).out
let cpComponents = (#roleComponents & {#role: "cp"}).out

// The SPIRE server of the cells admits these subjects. Each runs a plane policy in the cell.
let subjects = list.Concat([for c in clusters.clusters if c.role == "cell" {
	clusters.clusters[c.spireServerCluster].spire.cellSubjects
}])
let cellSubjectsOnce = [for i, s in subjects if !list.Contains(list.Slice(subjects, 0, i), s) {s}]

let spareHarness = [
	{kind: "ValidatingAdmissionPolicy", name: "bundles-spare-harness"},
	{kind: "ValidatingAdmissionPolicyBinding", name: "bundles-spare-harness"},
]

allow: {
	version: 1
	classes: [string]: #Class
	classes: {
		platform: {
			project:               "cell"
			// The platform components write the namespace, the network policies and the mesh policies of every app.
			objectNamespaces:      list.Concat([platformNamespaces, cellAppNamespaces])
			destinationNamespaces: list.Concat([platformNamespaces, cellAppNamespaces, ["default"]])
			clusterKinds:          platformClusterKinds
			namespacedKinds: ["*"]
			namespaceKinds: sampleKinds
		}
		"cp-platform": {
			project:               "cell"
			objectNamespaces:      list.Concat([platformNamespaces, cpAppNamespaces, cpNamespaces])
			destinationNamespaces: list.Concat([platformNamespaces, cpAppNamespaces, ["default"], cpNamespaces])
			clusterKinds:          platformClusterKinds
			namespacedKinds: ["*"]
			namespaceKinds: {"apps-sample": sampleKinds["apps-sample"]}
		}
		// The app class is what an app team may ship: plain workloads in apps-sample and in the namespaces of the
		// tenant apps, under its own project.
		app: {
			project: "cell-app"
			objectNamespaces: list.Concat([["apps-sample"], tenantNamespaces])
			destinationNamespaces: list.Concat([["apps-sample"], tenantNamespaces])
			clusterKinds: []
			namespacedKinds: tenantKinds
			serviceClusterIPOnly:   true
			noSidecarOptOut:        true
			ownServiceAccountsOnly: true
			noReservedObjects:      true
		}
	}
	roles: [schema.#Role]: #Role
	roles: {
		cell: {
			components: {
				for n in cellComponents {(n): "platform"}
				"apps-sample": "app"
				for a in cellApps {(a.name): [if a.kind == "tenant" {"app"}, "platform"][0]}
			}
			harnessNamespaces: ["cell-identity-system", "cell-ops-system", "mesh-view-system"]
			harnessClusterObjects: list.Concat([spareHarness, [
				{kind: "ValidatingAdmissionPolicy", name: "bundles-app-limits"},
				{kind: "ValidatingAdmissionPolicyBinding", name: "bundles-app-limits"},
			]])
			meshGuarded: ["argocd", "cell-system", "observability-system"]
			appComponents: list.Concat([["apps-sample"], [for a in cellApps if a.kind == "tenant" {a.name}]])
			appProjects: ["cell", "cell-app"]
			planePolicies: list.Concat([
				[for s in cellSubjectsOnce {namespace: s.namespace, name: s.serviceAccount}],
				[{namespace: "cell-system", name: "plane-celld-store"}],
			])
		}
		cp: {
			components: {
				for n in cpComponents {(n): "cp-platform"}
				for a in cpApps {(a.name): "cp-platform"}
			}
			harnessNamespaces: ["envd-system", "gateway-system", "cell-controller-system"]
			harnessClusterObjects: spareHarness
			meshGuarded: ["argocd", "cell-system", "observability-system", "spire-system", "relay-system", "external-secrets"]
			appComponents: []
			appProjects: ["cell"]
			planePolicies: [
				{namespace: "envd-system", name: "envd"},
				{namespace: "cell-system", name: "plane-envd-store"},
				{namespace: "spire-system", name: "plane-cells"},
				{namespace: "spire-system", name: "plane-envd"},
				{namespace: "spire-system", name: "plane-workloads"},
				{namespace: "relay-system", name: "plane-cells"},
				{namespace: "relay-system", name: "plane-upstream"},
			]
		}
		// The role open (management) lists no component, so it has no signed root.
		open: {
			components: {}
			harnessNamespaces: []
			harnessClusterObjects: []
			meshGuarded: []
			appComponents: []
			appProjects: []
			planePolicies: []
		}
	}
	lockedAppProjects: default: {
		description: "Allows nothing. Applications use the project cell"
		sourceRepos: []
		destinations: []
		clusterResourceWhitelist: []
		namespaceResourceWhitelist: []
	}
}

// allowSHA256 is the SHA-256 of allow.json, as bundle.AllowSHA256 gives it: the JSON of allow with two-space
// indents and a final newline. TestAppProjectsMatchBundlectl checks both.
allowSHA256: hex.Encode(sha256.Sum256(json.Indent(json.Marshal(allow), "", "  ") + "\n"))

// #kindEntries turns group/Kind strings into group and kind pairs, as bundle.kindEntries does. A kind without a
// slash is in the core group, and "*" stands for every group and kind.
#kindEntries: {
	#kinds: [...string]
	out: [for k in #kinds {
		let parts = strings.Split(k, "/")
		[
			if k == "*" {{group: "*", kind: "*"}},
			if len(parts) > 1 {{group: strings.Join(list.Slice(parts, 0, len(parts)-1), "/"), kind: parts[len(parts)-1]}},
			{group: "", kind: k},
		][0]
	}]
}

// The API group of each kind of the harness cluster objects.
let harnessGroups = {
	ValidatingAdmissionPolicy:        "admissionregistration.k8s.io"
	ValidatingAdmissionPolicyBinding: "admissionregistration.k8s.io"
}

// #AppProjects are the AppProjects of a role with signed sets, as bundlectl projects prints them and the applier
// expects them (bundle.ExpectedAppProjectSpec): for each project of the role, the destinations and kinds of the one
// class of the role with that project, and the harness cluster objects as the blacklist.
#AppProjects: {
	#role: schema.#Role
	let r = allow.roles[#role]
	out: [for name in r.appProjects {
		let classes = list.SortStrings([for cn, _ in {for _, cn in r.components if allow.classes[cn].project == name {(cn): true}} {cn}])
		// One class for each project, as bundle.ExpectedAppProjectSpec requires.
		let one = classes & [_]
		let class = allow.classes[one[0]]
		let black = [for h in r.harnessClusterObjects {group: harnessGroups[h.kind], kind: h.kind, name: h.name}]
		let dests = [for ns in class.destinationNamespaces {server: "https://kubernetes.default.svc", namespace: ns}]
		let clusterKinds = (#kindEntries & {#kinds: class.clusterKinds}).out
		let namespaced = (#kindEntries & {#kinds: class.namespacedKinds}).out
		apiVersion: "argoproj.io/v1alpha1"
		kind:       "AppProject"
		metadata: {
			"name":    name
			namespace: "argocd"
			annotations: "poc.internal/allow-sha256": allowSHA256
		}
		spec: {
			sourceRepos: ["oci://127.0.0.1:5000/bundles/*"]
			if len(dests) > 0 {destinations: dests}
			if len(clusterKinds) > 0 {clusterResourceWhitelist: clusterKinds}
			if len(namespaced) > 0 {namespaceResourceWhitelist: namespaced}
			if len(black) > 0 {clusterResourceBlacklist: black}
		}
	}]
}
