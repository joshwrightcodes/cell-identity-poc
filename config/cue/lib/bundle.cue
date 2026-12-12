package lib

import (
	"list"
	"strings"

	"cell.poc.internal/config/cue/policy"
	"cell.poc.internal/config/cue/schema"
)

// The helpers of the apply engines of the bundle roles: celld (role cell) and envd (role cp). They port
// components/lib/bundle-apps.sh and components/lib/bundle-guard.sh, and read the allow-list from policy.allow, the
// same data as internal/bundle/allow.json, so the guards, the Role of the engine and the engine read one list.

// #BundleArgoApps names the Argo CD Applications that the apply engine of a bundle role may patch, as bundle_argo_apps
// in components/lib/bundle-apps.sh does. The engine patches root to ask for a hard refresh, and on a rollback it
// terminates the running sync operation of root and of each component Application. The root bundle holds one
// Application for each component, named after it.
//
// Input: role. Outputs: out, root and then the components of the role in name order; checks, the refusal of
// bundle_argo_apps when the role lists no component, or a component named root.
//
//	let apps = lib.#BundleArgoApps & {role: "cell"}
#BundleArgoApps: {
	role: schema.#Role
	let names = [for k, _ in policy.allow.roles[role].components {k}]
	out: list.Concat([["root"], list.SortStrings(names)])
	checks: {
		"bundle_argo_apps \(role): the allow list names components for the role": true & len(names) > 0
		"bundle_argo_apps \(role): no component of the role is named root":       true & !list.Contains(names, "root")
	}
}

// #BundleGuard is the admission policies that keep Argo CD away from the harness of a cluster with a bundle role, as
// components/lib/bundle-guard.sh prints them. The harness applies them outside every Application.
//   - bundles-spare-harness (role cell and role cp, resources and subresources) denies each request of the application
//     controller of Argo CD that creates, changes or deletes an object in a harness namespace of the role, that touches
//     an object whose old version carries the label cell.poc.internal/harness, or that gives an object the label.
//   - bundles-app-limits (role cell only) denies, for an object in the namespace of an app class or whose tracking ID
//     starts with the name of an app component, a Service that is not ClusterIP or has externalIPs, a Deployment with
//     the sidecar opt-out, an object with the harness label, and a Secret of type kubernetes.io/service-account-token.
//     A request for a cluster scoped object has no namespace and goes to the tracking ID test.
// Each policy comes with its binding, with the action Deny.
//
// Input: role, cell or cp; role open has no signed bundle sets, so it has no guard. Outputs: objects, the policies
// and bindings in order; checks.
//
//	let guard = lib.#BundleGuard & {role: "cp"}
#BundleGuard: {
	role: schema.#Role
	checks: "bundle-guard: role \(role) has signed bundle sets, so it has a guard": true & role != "open"

	let r = policy.allow.roles[role]

	// The namespaces of the app classes, sorted and once each, as jq unique gives them.
	let appNS = list.SortStrings(list.FlattenN([for a in r.appComponents {policy.allow.classes[r.components[a]].objectNamespaces}], 1))
	let appNSOnce = [for i, n in appNS if !list.Contains(list.Slice(appNS, 0, i), n) {n}]

	let label = (_celString & {#in: "cell.poc.internal/harness"}).out
	let track = (_celString & {#in: "argocd.argoproj.io/tracking-id"}).out
	let controller = {
		name:       "argocd-controller"
		expression: "request.userInfo.username == \((_celString & {#in: "system:serviceaccount:argocd:argocd-application-controller"}).out)"
	}
	let inject = (_celString & {#in: "sidecar.istio.io/inject"}).out
	let off = (_celList & {#in: ["false", "n", "no", "off"]}).out
	let optout = {
		#field: string
		let m = "object.spec.template.metadata.\(#field)"
		out: "(has(\(m)) && \(inject) in \(m) && \(m)[\(inject)].lowerAscii() in \(off))"
	}

	objects: list.Concat([
		(_guardPolicy & {
			#name:        "bundles-spare-harness"
			#constraints: {apiGroups: ["*"], apiVersions: ["*"], operations: ["CREATE", "UPDATE", "DELETE"], resources: ["*/*"], scope: "*"}
			#conditions:  [controller]
			#validations: [
				{
					expression: "!has(request.namespace) || !(request.namespace in \((_celList & {#in: r.harnessNamespaces}).out))"
					message:    "Argo CD may not change an object in a harness namespace"
				},
				{
					expression: "oldObject == null || !has(oldObject.metadata.labels) || !(\(label) in oldObject.metadata.labels)"
					message:    "Argo CD may not change or delete an object that carries the harness label"
				},
				{
					expression: "object == null || !has(object.metadata.labels) || !(\(label) in object.metadata.labels)"
					message:    "Argo CD may not give an object the harness label"
				},
			]
		}).out,
		[if role == "cell" for o in (_guardPolicy & {
			#name:        "bundles-app-limits"
			#constraints: {apiGroups: ["*"], apiVersions: ["*"], operations: ["CREATE", "UPDATE"], resources: ["*"], scope: "*"}
			#conditions: [controller, {
				name: "app-component"
				let starts = strings.Join([for a in r.appComponents {
					"object.metadata.annotations[\(track)].startsWith(\((_celString & {#in: a + ":"}).out))"
				}], " || ")
				expression: "(has(request.namespace) && request.namespace in \((_celList & {#in: appNSOnce}).out)) || (object != null && has(object.metadata.annotations) && \(track) in object.metadata.annotations && (\(starts)))"
			}]
			#validations: [
				{
					expression: "object.kind != 'Service' || ((!has(object.spec.type) || object.spec.type == 'ClusterIP') && (!has(object.spec.externalIPs) || size(object.spec.externalIPs) == 0))"
					message:    "An app component may create only a Service of type ClusterIP with no externalIPs"
				},
				{
					expression: "object.kind != 'Deployment' || !(has(object.spec.template.metadata) && (\((optout & {#field: "labels"}).out) || \((optout & {#field: "annotations"}).out)))"
					message:    "An app component may not opt a Deployment out of the sidecar"
				},
				{
					expression: "!has(object.metadata.labels) || !(\(label) in object.metadata.labels)"
					message:    "An app component may not create an object with the harness label"
				},
				{
					expression: "object.kind != 'Secret' || !has(object.type) || object.type != 'kubernetes.io/service-account-token'"
					message:    "An app component may not create a ServiceAccount token Secret"
				},
			]
		}).out {o}],
	])
}

// _celString is a CEL string literal in single quotes. _celList is a CEL list of such strings.
_celString: {
	#in: string
	out: "'\(#in)'"
}
_celList: {
	#in: [...string]
	out: "[" + strings.Join([for s in #in {"'\(s)'"}], ", ") + "]"
}

// _guardPolicy is one ValidatingAdmissionPolicy that fails closed, with the reason Forbidden on each validation, and its
// binding with the action Deny.
_guardPolicy: {
	#name:        string
	#constraints: {...}
	#conditions:  [...]
	#validations: [...]
	out: [
		{
			apiVersion: "admissionregistration.k8s.io/v1"
			kind:       "ValidatingAdmissionPolicy"
			metadata: name: #name
			spec: {
				failurePolicy: "Fail"
				matchConstraints: resourceRules: [#constraints]
				matchConditions: #conditions
				validations:     [for v in #validations {{for k, x in v {(k): x}, reason: "Forbidden"}}]
			}
		},
		{
			apiVersion: "admissionregistration.k8s.io/v1"
			kind:       "ValidatingAdmissionPolicyBinding"
			metadata: name: #name
			spec: {policyName: #name, validationActions: ["Deny"]}
		},
	]
}

// #RegistryMirror is the registry mirror on the kind network (fact registry, mise run hostsvc -- facts --registry),
// from which an apply engine reads the signed bundle sets. The NetworkPolicy of each engine admits only this address
// on port 5000, so the render refuses another port.
//
// Inputs: values; and engine, the name of the engine for the refusal. Outputs: need; ip; port; address, ip:port.
//
//	let mirror = lib.#RegistryMirror & {values: facts.value, engine: "celld"}
#RegistryMirror: {
	values: {...}
	engine: string
	need:   ["registry"]
	let reg = values["registry"]

	// A JSON number of a fact may reach CUE as a float, so the port is compared, and the output is the constant.
	let factPort = (#Get & {in: reg, key: "port", default: 0}).out
	ip:      (#Get & {in: reg, key: "address", default: ""}).out
	port:    5000
	address: "\(ip):\(port)"
	checks: {
		"the registry mirror has an IPv4 address. Run: mise run harness:status":                 true & (ip & string) =~ "^([0-9]{1,3}\\.){3}[0-9]{1,3}$"
		"the registry mirror port is 5000, the port that the NetworkPolicy of \(engine) admits": true & factPort == port
	}
}
