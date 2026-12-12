// Package lib holds the helpers that many components share. It ports components/lib/*.sh and the parts of the
// render scripts that repeat across components. Each helper is a definition that a component unifies with
// inputs, then reads outputs from, for example:
//
//	let sc = lib.#SpireSidecar & {workload: deployment, name: "otel-uplink", ...}
//	facts: need: "sidecar": sc.need
//	checks: sidecar: sc.checks
//	objects: sc.objects
//
// Facts: a helper that reads live state takes the facts that the component holds (values: facts.value), and
// lists the fact names it reads in need. The component puts need under a label of its own in facts.need (see
// schema.#Facts). Every need of this package names only inputs, never another fact, so it is stage 1, and needs of
// several helpers may share one label. A helper output that reads a fact is incomplete until the fact arrives.
//
// Checks: a helper that ports a refusal (die in a helper of components/lib) lists it in checks, with a name that
// says which rule broke. The component must put those checks under its own checks, or they never run.
package lib

import "strings"

// The address of the SPIRE server of a plane, for a k8s_psat agent in the same cluster.
#LocalSpireServer: {address: "spire-server.spire-system.svc.cluster.local", port: 8081}

// The node port of the SPIRE server of the environment control plane, for a cluster_jwt agent in a cell.
#SpireNodePort: 30081

// The OTLP endpoint of the collector of every cluster.
#CollectorEndpoint: "http://otel-collector.observability-system.svc.cluster.local:4317"

// #Replace replaces every occurrence of each pair in order, as a chain of sed s|a|b|g does.
//
// Inputs: in, the text; pairs, a list of [token, value].
// Output: out.
//
//	(lib.#Replace & {in: _conf, pairs: [["@A@", "x"], ["@B@", "y"]]}).out
#Replace: {
	in:    string
	pairs: [...[string, string]]
	_steps: [for i, p in pairs {
		let prev = [if i == 0 {in}, _steps[i-1]][0]
		strings.Replace(prev, p[0], p[1], -1)
	}]
	out: [if len(pairs) == 0 {in}, _steps[len(pairs)-1]][0]
}

// #Harness gives every object, and the pod template of each workload, the label cell.poc.internal/harness, as the
// last yq step of each harness render does. cell:verify ties each pod of a ServiceAccount to its workload by it.
//
// Inputs: component, the harness component name; in, the objects.
// Output: out, the objects with the label.
//
//	objects: (lib.#Harness & {component: "mesh-view", in: [...]}).out
#Harness: {
	component: string
	in:        [...]
	out: [for o in in {
		o & {
			metadata: labels: "cell.poc.internal/harness": component
			if o.spec.template.metadata != _|_ {
				spec: template: metadata: labels: "cell.poc.internal/harness": component
			}
		}
	}]
}

// #StoreWriter is the user name of the one account that may write to the bundle store of a cluster, by its bundle
// role (bundle_store_writer_of in components/lib/bundle-role.sh), or "" for role open. scripts/hydrate.sh puts it
// where a render printed @BUNDLE_STORE_WRITER@.
//
// Input: role, the bundle role (cluster.role). Output: out.
//
//	(lib.#StoreWriter & {role: cluster.role}).out
#StoreWriter: {
	role: "cell" | "cp" | "open"
	out: {
		cell: "system:serviceaccount:cell-identity-system:celld"
		cp:   "system:serviceaccount:envd-system:envd"
		open: ""
	}[role]
}

// #ProjectedToken is the projected volume source that holds the same files as the automatic token mount: a
// token of the ServiceAccount, the cluster CA and the namespace. A render gives it to the one container that
// needs the API, instead of the automatic mount.
//
// Inputs: #expirationSeconds, and optionally defaultMode. Output: the value itself, to use as projected: lib.#ProjectedToken & {#expirationSeconds: 600}.
#ProjectedToken: {
	#expirationSeconds: int
	defaultMode?:       int
	sources: [
		{serviceAccountToken: {path: "token", expirationSeconds: #expirationSeconds}},
		{configMap: {name: "kube-root-ca.crt", items: [{key: "ca.crt", path: "ca.crt"}]}},
		{downwardAPI: items: [{path: "namespace", fieldRef: fieldPath: "metadata.namespace"}]},
	]
}

// #FieldEnv is an environment variable from a field of the pod, through the downward API.
//
//	lib.#FieldEnv & {name: "POD_UID", #field: "metadata.uid"}
#FieldEnv: {
	name:   string
	#field: string
	valueFrom: fieldRef: fieldPath: #field
}

// The pod identity that cell-proxy proves, and that the cluster_jwt plugin reads, as four variables.
#PodIdentityEnv: {
	podName:        #FieldEnv & {name: "POD_NAME", #field: "metadata.name"}
	podUID:         #FieldEnv & {name: "POD_UID", #field: "metadata.uid"}
	podNamespace:   #FieldEnv & {name: "POD_NAMESPACE", #field: "metadata.namespace"}
	serviceAccount: #FieldEnv & {name: "SERVICE_ACCOUNT", #field: "spec.serviceAccountName"}
}

// #Get reads an optional field: in[key] when in has the field, else default. A test with != _|_ reads an incomplete
// value as absent, so a check built on it fails on the abstract definition, before the host fills the inputs. #Get
// stays incomplete while in is.
//
// Inputs: in, a struct; key; default. Output: out.
//
//	(lib.#Get & {in: pod, key: "initContainers", default: []}).out
#Get: {
	in:      {...}
	key:     string
	default: _
	out:     [for k, v in in if k == key {v}, default][0]
}
