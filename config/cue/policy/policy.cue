// Package policy is the allow-list of signed bundle sets: internal/bundle/allow.json, which bundle.Policy reads
// and the Rego policy reads as data.allow. mise run config:policy writes allow.json from allow, and
// TestPolicyMatchesAllowJSON checks that the file is current.
//
// The components of each role come from the layers and the sets of the clusters of that role, so a set that
// gains a component cannot leave the policy behind. The plane policies of the cell role come from the subjects
// that the SPIRE server of the cells admits.
package policy

import (
	"list"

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

let platformNamespaces = ["argocd", "cell-system", "istio-system", "istio-egress", "observability-system", "apps-demo", "apps-sample"]
// The namespaces of the components that only the control plane runs.
let cpNamespaces = ["external-secrets", "spire-system", "relay-system"]

let platformClusterKinds = [
	"Namespace",
	"apiextensions.k8s.io/CustomResourceDefinition",
	"rbac.authorization.k8s.io/ClusterRole",
	"rbac.authorization.k8s.io/ClusterRoleBinding",
	"admissionregistration.k8s.io/ValidatingWebhookConfiguration",
	"admissionregistration.k8s.io/MutatingWebhookConfiguration",
	"admissionregistration.k8s.io/ValidatingAdmissionPolicy",
	"admissionregistration.k8s.io/ValidatingAdmissionPolicyBinding",
]

// A platform bundle may put only policies in apps-sample, the namespace of the app class.
let sampleKinds = {"apps-sample": ["networking.k8s.io/NetworkPolicy", "security.istio.io/AuthorizationPolicy"]}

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
			objectNamespaces:      platformNamespaces
			destinationNamespaces: list.Concat([platformNamespaces, ["default"]])
			clusterKinds:          platformClusterKinds
			namespacedKinds: ["*"]
			namespaceKinds: sampleKinds
		}
		"cp-platform": {
			project:               "cell"
			objectNamespaces:      list.Concat([platformNamespaces, cpNamespaces])
			destinationNamespaces: list.Concat([platformNamespaces, ["default"], cpNamespaces])
			clusterKinds:          platformClusterKinds
			namespacedKinds: ["*"]
			namespaceKinds: sampleKinds
		}
		// The app class is what an app team may ship: plain workloads in apps-sample, under its own project.
		app: {
			project: "cell-app"
			objectNamespaces: ["apps-sample"]
			destinationNamespaces: ["apps-sample"]
			clusterKinds: []
			namespacedKinds: ["ConfigMap", "Secret", "ServiceAccount", "Service", "apps/Deployment"]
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
			}
			harnessNamespaces: ["cell-identity-system", "cell-ops-system", "mesh-view-system"]
			harnessClusterObjects: list.Concat([spareHarness, [
				{kind: "ValidatingAdmissionPolicy", name: "bundles-app-limits"},
				{kind: "ValidatingAdmissionPolicyBinding", name: "bundles-app-limits"},
			]])
			meshGuarded: ["argocd", "cell-system", "observability-system"]
			appComponents: ["apps-sample"]
			appProjects: ["cell", "cell-app"]
			planePolicies: list.Concat([
				[for s in cellSubjectsOnce {namespace: s.namespace, name: s.serviceAccount}],
				[{namespace: "cell-system", name: "plane-celld-store"}],
			])
		}
		cp: {
			components: {for n in cpComponents {(n): "cp-platform"}}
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
