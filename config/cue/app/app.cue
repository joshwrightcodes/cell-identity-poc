// Package app is the standard for onboarding an app: one spec in apps/<name>/app.cue gives the bundle of the app,
// its namespace, its network and mesh policies, its scrape targets, its entry in the allow-list of signed sets and
// its Argo CD Application. Nothing else needs an edit.
//
// An app takes one of two forms, and may mix them:
//   - workloads, for our own code: an image, a port and the callers. The standard writes the service account, a
//     hardened Deployment, the Service and the AuthorizationPolicy of each workload.
//   - objects, for third-party software: the manifests as they come, for example from schema.#Upstream. The
//     standard puts each namespaced object in the namespace of the app, and adds the rest around them.
//
// kind decides what the app may hold and where its policies live:
//   - tenant: the app class of the allow-list (project cell-app). Only #TenantKinds, every pod in the mesh, no
//     egress and no telemetry. The class may not hold policies, so the mesh-policy component renders the
//     AuthorizationPolicies of a tenant from its callers.
//   - platform: the platform class (project cell). The app holds its own AuthorizationPolicies, and may reach the
//     egress gateway and the collector.
//
// placement names the clusters that run the app. It defaults to none, so a new app renders nowhere until its
// placement names a role or a cluster. config/cue/apps resolves it against the clusters.
package app

import (
	"list"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"cell.poc.internal/config/cue/schema"
)

// #Image is an image pinned by digest.
#Image: =~"^[^@\\s]+@sha256:[0-9a-f]{64}$"

// #ClusterKinds are the cluster scoped kinds that the platform class may hold, as group/Kind.
#ClusterKinds: [
	"Namespace",
	"apiextensions.k8s.io/CustomResourceDefinition",
	"rbac.authorization.k8s.io/ClusterRole",
	"rbac.authorization.k8s.io/ClusterRoleBinding",
	"admissionregistration.k8s.io/ValidatingWebhookConfiguration",
	"admissionregistration.k8s.io/MutatingWebhookConfiguration",
	"admissionregistration.k8s.io/ValidatingAdmissionPolicy",
	"admissionregistration.k8s.io/ValidatingAdmissionPolicyBinding",
]

// #TenantKinds are the kinds that the app class may hold, as group/Kind.
#TenantKinds: ["ConfigMap", "Secret", "ServiceAccount", "Service", "apps/Deployment"]

// #KindOf gives the group/Kind of an object, as the allow-list writes it.
#KindOf: {
	#object: {apiVersion: string, kind: string, ...}
	let parts = strings.Split(#object.apiVersion, "/")
	out: [if len(parts) == 2 {"\(parts[0])/\(#object.kind)"}, #object.kind][0]
}

// #Placement names the clusters of an app. A cluster runs the app when it runs the base cell, its role is in roles
// or its name is in clusters, and its name is not in exclude. Every list defaults to empty, so an app runs nowhere
// until it says where.
#Placement: {
	roles:    [...schema.#Role] | *[]
	clusters: [...schema.#DNSLabel] | *[]
	exclude:  [...schema.#DNSLabel] | *[]
}

// #Caller is a workload that may call: the name of a workload of the same app, or <namespace>/<service account>.
#Caller: schema.#DNSLabel | =~"^[a-z0-9]([-a-z0-9]*[a-z0-9])?/[a-z0-9]([-a-z0-9]*[a-z0-9])?$"

// #Workload is one workload of our own code.
#Workload: {
	image: #Image
	// The container port, named http. A workload with a port gets a Service on servicePort.
	port?:       schema.#Port
	servicePort: schema.#Port | *80
	// The workloads that may call this one. Every other request is denied.
	callers: [...#Caller] | *[]
	replicas: int & >=0 | *1
	// The pod user and group. 65532 is the nonroot user of distroless images.
	uid: int & >0 | *65532
	gid: int & >0 | *65532
	command?: [...string]
	args?: [...string]
	env: [=~"^[A-Za-z_][A-Za-z0-9_]*$"]: string
	// The readiness probe: an HTTP GET of this path on port.
	readyPath?: =~"^/"
	// The root file system is read-only. tmp mounts an empty directory on /tmp.
	tmp: bool | *false
	resources: {
		requests: {cpu: string | *"50m", memory: string | *"64Mi"}
		limits?: {cpu?: string, memory?: string}
	}
	// mesh false keeps the pod out of the mesh. Only a platform app may do so.
	mesh: bool | *true
	// The container name; the workload name by default.
	containerName?: schema.#DNSLabel
}

// #Allow lets callers reach the pods that selector picks. The standard writes one for each workload with callers;
// an app of objects writes its own.
#Allow: {
	selector: [string]: string
	callers: [...#Caller] & [_, ...]
	// The ports that a caller in another namespace may reach. Empty lets it reach every port; the mesh still checks
	// its identity.
	ports: [...schema.#Port] | *[]
}

// #App is the spec of one app.
#App: {
	name:      schema.#DNSLabel
	kind:      *"tenant" | "platform"
	namespace: schema.#DNSLabel | *name
	// The sync wave of its Argo CD Application. 10 comes after every component of the base cell and layer 3.
	wave:      int | *10
	placement: #Placement

	// The namespace is in the mesh, so every pod gets a sidecar.
	mesh: bool | *true
	// egress lets the pods reach the egress gateway on 443, telemetry lets them send OTLP to the collector.
	egress:    bool | *false
	telemetry: bool | *false

	workloads: [schema.#DNSLabel]: #Workload
	objects: [...schema.#Object] | *[]
	allow: [schema.#DNSLabel]: #Allow
	for wname, w in workloads if len(w.callers) > 0 {
		allow: (wname): {
			selector: app: wname
			callers: w.callers
			if w.port != _|_ {ports: [w.port]}
		}
	}

	ignoreDifferences?: [...{
		group:              string
		kind:               string
		jqPathExpressions?: [...string]
		jsonPointers?:      [...string]
	}]

	// The Argo CD component of the app.
	component: schema.#Component & {
		"name":      name
		"wave":      wave
		"namespace": namespace
		if ignoreDifferences != _|_ {"ignoreDifferences": ignoreDifferences}
	}

	let isTenant = kind == "tenant"
	checks: {
		for wname, w in workloads {
			for c in w.callers if !strings.Contains(c, "/") {
				"app \(name): caller \(c) of \(wname) is a workload of the app": true & (workloads[c] != _|_)
			}
			if isTenant {
				"app \(name): tenant workload \(wname) is in the mesh": true & w.mesh
			}
		}
		if isTenant {
			"app \(name): a tenant sends no telemetry": false & telemetry
			"app \(name): a tenant reaches no egress":  false & egress
			"app \(name): a tenant namespace is in the mesh": true & mesh
			for o in objects {
				let k = (#KindOf & {#object: o}).out
				"app \(name): a tenant may hold \(k)": true & list.Contains(#TenantKinds, k)
			}
		}
		for o in objects if o.metadata.namespace != _|_ {
			"app \(name): object \(o.kind)/\(o.metadata.name) is in namespace \(namespace)": true & (o.metadata.namespace == namespace)
		}
	}
}

// #Principals gives the SPIFFE principals of callers in the trust domain.
#Principals: {
	#app:         #App
	#trustDomain: string
	#callers: [...#Caller]
	out: [for c in #callers {
		let p = strings.Split(c, "/")
		[if len(p) == 2 {"\(#trustDomain)/ns/\(p[0])/sa/\(p[1])"}, "\(#trustDomain)/ns/\(#app.namespace)/sa/\(c)"][0]
	}]
}

// #Policies are the AuthorizationPolicies of an app: one for each entry of allow. A platform app holds them in its
// bundle; the mesh-policy component holds those of a tenant.
#Policies: {
	#app:         #App
	#trustDomain: string
	let ap = #app
	let td = #trustDomain
	out: [for aname, a in #app.allow {
		apiVersion: "security.istio.io/v1"
		kind:       "AuthorizationPolicy"
		metadata: {
			name:      "\(aname)-allow-\(strings.Join([for c in a.callers {strings.Replace(c, "/", "-", -1)}], "-"))"
			namespace: #app.namespace
		}
		spec: {
			selector: matchLabels: a.selector
			action: "ALLOW"
			rules: [{from: [{source: principals: (#Principals & {#app: ap, #trustDomain: td, #callers: a.callers}).out}]}]
		}
	}]
}

// #Workloads are the objects of the workloads of an app: the service accounts, then the Deployments, then the
// Services.
#Workloads: {
	#app: #App
	let ns = #app.namespace
	let w = #app.workloads
	out: list.Concat([
		[for wname, _ in w {
			corev1.#ServiceAccount & {
				apiVersion: "v1"
				kind:       "ServiceAccount"
				metadata: {name: wname, namespace: ns}
			}
		}],
		[for wname, x in w {
			appsv1.#Deployment & {
				apiVersion: "apps/v1"
				kind:       "Deployment"
				metadata: {name: wname, namespace: ns}
				spec: {
					replicas: x.replicas
					selector: matchLabels: app: wname
					template: {
						metadata: labels: {
							app: wname
							if !x.mesh {"sidecar.istio.io/inject": "false"}
						}
						spec: {
							serviceAccountName: wname
							securityContext: {
								runAsNonRoot: true
								runAsUser:    x.uid
								runAsGroup:   x.gid
								seccompProfile: type: "RuntimeDefault"
							}
							containers: [{
								name:  [if x.containerName != _|_ {x.containerName}, wname][0]
								image: x.image
								if x.command != _|_ {command: x.command}
								if x.args != _|_ {args: x.args}
								if len(x.env) > 0 {env: [for k in list.SortStrings([for k, _ in x.env {k}]) {name: k, value: x.env[k]}]}
								if x.port != _|_ {ports: [{name: "http", containerPort: x.port}]}
								if x.readyPath != _|_ && x.port != _|_ {readinessProbe: httpGet: {path: x.readyPath, port: "http"}}
								if x.tmp {volumeMounts: [{name: "tmp", mountPath: "/tmp"}]}
								securityContext: {
									allowPrivilegeEscalation: false
									readOnlyRootFilesystem:   true
									capabilities: drop: ["ALL"]
								}
								resources: x.resources
							}]
							if x.tmp {volumes: [{name: "tmp", emptyDir: {}}]}
						}
					}
				}
			}
		}],
		[for wname, x in w if x.port != _|_ {
			corev1.#Service & {
				apiVersion: "v1"
				kind:       "Service"
				metadata: {name: wname, namespace: ns}
				spec: {
					selector: app: wname
					ports: [{name: "http", port: x.servicePort, targetPort: "http"}]
				}
			}
		}],
	])
}

// #Objects are the objects of an app as it gives them, each namespaced one in the namespace of the app. Every kind
// outside #ClusterKinds counts as namespaced: no class allows another cluster scoped kind, so the bundle engine
// refuses one anyway.
#Objects: {
	#app: #App
	out: [for o in #app.objects {
		let k = (#KindOf & {#object: o}).out
		o
		if !list.Contains(#ClusterKinds, k) {metadata: namespace: #app.namespace}
	}]
}

// #Bundle renders an app as a component: schema.#Render with the objects of its bundle.
#Bundle: schema.#Render & {
	cluster: _
	#app:    #App
	let ap = #app
	checks: ap.checks
	objects: list.Concat([
		(#Workloads & {#app: ap}).out,
		[if ap.kind == "platform" for p in (#Policies & {#app: ap, #trustDomain: cluster.meshTrustDomain}).out {p}],
		(#Objects & {#app: ap}).out,
	])
}
