// Package cellidentity is the cell-identity component, a harness component of a cell: celld with a cluster_jwt SPIRE
// agent sidecar, in the namespace cell-identity-system. It ports components/cell-identity/render.sh.
//
// The agent attests to the SPIRE server of the environment (SPIRE_SERVER_CLUSTER) on its node port, and celld gets
// its X.509 SVID from the agent. The namespace stays out of the mesh, so identity does not depend on Istio. celld
// binds the cell issuer to the management plane, claims signed operations through the cell gateway on the node of
// the SPIRE server cluster (stream port 30450, bind port 30451), and applies the signed bundle sets of its cell: it
// reads them from the registry mirror (flow N45), writes them to the bundle store (flow N46), and asks Argo CD for
// the state of the Applications.
//
// The render reads these facts from outside the cell:
//   - the node address of SPIRE_SERVER_CLUSTER, from the host service. The NetworkPolicy allows only that address.
//   - the trust bundle of the SPIRE server there, as ConfigMap spire-trust-bundle (public certificates only).
//   - the public signing key of mgmtd, and while mgmtd has a staged key also that key, as ConfigMap mgmt-op-key.
//     celld trusts an operation only when one of these keys signed it.
//   - the approver directory of mgmtd, checked against those keys, as ConfigMap approvers-pin. Before mgmtd holds
//     a directory there is no ConfigMap; celld mounts it with optional: true.
//   - the registry mirror address, and the celld and plugin images, by digest.
// celld loads the trust bundle, the keys and the pin only at start, so the pod template carries the SHA-256 of
// each, and a change restarts the pod. Every object carries the harness label; the pod template does not, as in
// render.sh.
package cellidentity

import (
	sha "crypto/sha256"
	"encoding/hex"
	"list"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_namespace: "cell-identity-system"
_opsNS:     "cell-ops-system"
_envTD:     "dev.env.poc.internal"
_celld:     [{kind: "ServiceAccount", name: "celld", namespace: _namespace}]
_celldLabels: "app.kubernetes.io/name": "celld"
_defaultDeny: {
	podSelector: {}
	policyTypes: ["Ingress", "Egress"]
}
_restrictedNS: {
	"istio-injection":                    "disabled"
	"pod-security.kubernetes.io/enforce": "restricted"
}

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	common:  _
	facts:   _

	// The facts: this cluster, the node address and the trust bundle of the SPIRE server cluster, the keys and the
	// approver directory of mgmtd, the registry mirror and the images.
	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
	let envNode = lib.#NodeIP & {"cluster": cluster.spireServerCluster, values: facts.value}
	let envRoot = lib.#PeerRoot & {"cluster": cluster.spireServerCluster, trustDomain: _envTD, values: facts.value}
	let mk = lib.#MgmtSigningKey & {values: facts.value, next: true}
	let mirror = lib.#RegistryMirror & {values: facts.value, engine: "celld"}
	let celldImage = lib.#Image & {repo: "celld", values: facts.value}
	let pinFact = "approvers-pin/\(common.env)"
	facts: need: "cell-identity": list.Concat([cf.need, envNode.need, envRoot.need, mk.need, mirror.need, celldImage.need, sc.need, [pinFact]])

	let apps = lib.#BundleArgoApps & {role: "cell"}
	let guard = lib.#BundleGuard & {role: "cell"}

	checks: {
		// common.env (POC_ENV) is a short DNS label by schema.#Common, as render.sh checked.
		registry:  mirror.checks
		argocd:    apps.checks
		admission: guard.checks
		sidecar:   sc.checks
	}

	// The checksum of the keys covers the staged key too, so the stage pass and the later passes of a rotation each
	// restart celld.
	let opSum = hex.Encode(sha.Sum256(strings.Join(mk.keys, "\n")))

	// The pin holds the exact bytes of key directory.json, trailing newlines included. "" means mgmtd holds none.
	let pin = facts.value[pinFact] & string
	let hasPin = pin != ""
	let pinSum = [if hasPin {hex.Encode(sha.Sum256(pin))}, "absent"][0]

	let deployment = appsv1.#Deployment & {
		apiVersion: "apps/v1"
		kind:       "Deployment"
		metadata:   {name: "celld", namespace: _namespace, labels: _celldLabels}
		spec: {
			replicas: 1
			selector: matchLabels: _celldLabels
			template: {
				metadata: {
					labels: _celldLabels
					annotations: {
						"poc.internal/trust-bundle-sha256": envRoot.sha256
						"poc.internal/op-key-sha256":       opSum
						// celld reads the approver pin at start only, so a change of the pin restarts the pod.
						"poc.internal/approvers-pin-sha256": pinSum
					}
				}
				spec: {
					serviceAccountName:           "celld"
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [{
						// The celld entry selects unix:uid:65532, the user of the ko base image.
						name:  "celld"
						image: celldImage.ref
						// celld loads the trust bundle and the operation keys only at start, so each mount has a checksum
						// annotation on the pod template.
						args: [
							"--cell=\(cluster.name)",
							"--env=\(common.env)",
							"--gateway=\(envNode.ip):30450",
							"--gateway-bind=\(envNode.ip):30451",
							"--gateway-id=spiffe://\(_envTD)/cp/gateway",
							"--trust-bundle=/run/celld/trust-bundle/bundle.crt",
							"--op-key-dir=/run/celld/op-key",
							"--ops-namespace=\(_opsNS)",
							"--bundle-mirror=\(mirror.address)",
							"--bundle-store=bundle-store.cell-system.svc.cluster.local:5000",
							"--bundle-store-token=/var/run/secrets/bundle-store/token",
							"--bundle-health-timeout=5m",
							"--bundle-refill-every=60s",
							"--root-guard-every=10s",
							"--approval-state-configmap=\(_opsNS)/approval-state",
							"--approvers-pin=/run/celld/approvers/directory.json",
						]
						env: [
							lib.#PodIdentityEnv.podName,
							lib.#PodIdentityEnv.podUID,
							lib.#PodIdentityEnv.podNamespace,
							lib.#PodIdentityEnv.serviceAccount,
							{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
							{name: "OTEL_SERVICE_NAME", value: "celld"},
							{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
						]
						securityContext: {
							runAsUser:                65532
							runAsGroup:               65532
							allowPrivilegeEscalation: false
							readOnlyRootFilesystem:   true
							capabilities: drop: ["ALL"]
						}
						resources: {requests: {cpu: "10m", memory: "16Mi"}, limits: memory: "256Mi"}
						volumeMounts: [
							{name: "agent-socket", mountPath: "/run/spire/agent", readOnly: true},
							{name: "spire-trust-bundle", mountPath: "/run/celld/trust-bundle", readOnly: true},
							{name: "mgmt-op-key", mountPath: "/run/celld/op-key", readOnly: true},
							{name: "approvers-pin", mountPath: "/run/celld/approvers", readOnly: true},
							{name: "celld-api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
							{name: "bundle-store-token", mountPath: "/var/run/secrets/bundle-store", readOnly: true},
						]
					}]
					volumes: [
						{name: "spire-trust-bundle", configMap: name: "spire-trust-bundle"},
						{name: "mgmt-op-key", configMap: name: "mgmt-op-key"},
						// The render prints ConfigMap approvers-pin only while mgmtd holds a directory. celld starts without
						// the file.
						{name: "approvers-pin", configMap: {name: "approvers-pin", optional: true}},
						// The bundle store accepts this token only for the audience bundle-store, and only from celld.
						{name: "bundle-store-token", projected: sources: [
							{serviceAccountToken: {path: "token", audience: "bundle-store", expirationSeconds: 600}},
						]},
						{name: "celld-api-token", projected: lib.#ProjectedToken & {#expirationSeconds: 3600}},
					]
				}
			}
		}
	}

	// The sidecar keeps the M2 names of its ConfigMaps and socket volume, so the deployed pod stays the same.
	let sc = lib.#SpireSidecar & {
		workload:        deployment
		name:            "celld"
		mode:            "cluster_jwt"
		server:          {address: envNode.ip, port: lib.#SpireNodePort}
		trustDomain:     _envTD
		bundle:          envRoot.pem
		cell:            cluster.name
		env:             common.env
		values:          facts.value
		agentConfigMap:  "spire-agent"
		bundleConfigMap: "spire-trust-bundle"
		socketVolume:    "agent-socket"
	}

	let pinConfigMap = {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			name:      "approvers-pin"
			namespace: _namespace
			annotations: "poc.internal/approvers-pin-sha256": pinSum
		}
		data: "directory.json": pin
	}

	let opKey = {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			name:      "mgmt-op-key"
			namespace: _namespace
			annotations: "poc.internal/op-key-sha256": opSum
		}
		data: {
			"op.pub": mk.pub
			if mk.nextPub != "" {"op.next.pub": mk.nextPub}
		}
	}

	// The pod reaches only the SPIRE server node port, the stream and bind node ports of the cell gateway (flow N41),
	// all in the environment control plane, the API server, and the collector. It also reads the bundle sets from the
	// registry mirror (flow N45) and writes them to the bundle store (flow N46). It accepts no connections: the probes
	// run in the pod.
	let policy = netv1.#NetworkPolicy & {
		apiVersion: "networking.k8s.io/v1"
		kind:       "NetworkPolicy"
		metadata:   {name: "celld", namespace: _namespace}
		spec: {
			podSelector: matchLabels: _celldLabels
			policyTypes: ["Ingress", "Egress"]
			egress: list.Concat([
				[
					{to: [{ipBlock: cidr: "\(envNode.ip)/32"}], ports: [{protocol: "TCP", port: lib.#SpireNodePort}]},
					{to: [{ipBlock: cidr: "\(envNode.ip)/32"}], ports: [{protocol: "TCP", port: 30450}, {protocol: "TCP", port: 30451}]},
				],
				cf.apiServer,
				[
					{
						to: [{
							namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
							podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
						}]
						ports: [{protocol: "TCP", port: 4317}]
					},
					{to: [{ipBlock: cidr: "\(mirror.ip)/32"}], ports: [{protocol: "TCP", port: 5000}]},
					{
						to: [{
							namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "cell-system"
							podSelector: matchLabels: "app.kubernetes.io/name":            "bundle-store"
						}]
						ports: [{protocol: "TCP", port: 5000}]
					},
				],
			])
		}
	}

	let manifests = [
		// The pod mounts no token for this account. Only the agent container and the celld container get a
		// projected API token, each from its own volume.
		corev1.#ServiceAccount & {
			apiVersion:                   "v1"
			kind:                         "ServiceAccount"
			metadata:                     {name: "celld", namespace: _namespace}
			automountServiceAccountToken: false
		},
		netv1.#NetworkPolicy & {
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata:   {name: "default-deny", namespace: _namespace}
			spec:       _defaultDeny
		},
		// celld resolves the collector name, so the namespace needs DNS.
		netv1.#NetworkPolicy & {
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata:   {name: "allow-dns", namespace: _namespace}
			spec: {
				podSelector: {}
				policyTypes: ["Egress"]
				egress:      [cf.dns]
			}
		},
		policy,
		// The bundle store admits celld on port 5000. This is a harness plane policy: every pod of cell-system is
		// selected, so a bundle cannot move the store out of the policy by a label, and the apply engine refuses a
		// bundle that names this policy.
		netv1.#NetworkPolicy & {
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata:   {name: "plane-celld-store", namespace: "cell-system"}
			spec: {
				podSelector: {}
				policyTypes: ["Ingress"]
				ingress: [{
					from: [{
						namespaceSelector: matchLabels: "kubernetes.io/metadata.name": _namespace
						podSelector: matchLabels: _celldLabels
					}]
					ports: [{protocol: "TCP", port: 5000}]
				}]
			}
		},
		// The operation records and the demo target of celld. The namespace holds no pod and stays out of the mesh.
		corev1.#Namespace & {
			apiVersion: "v1"
			kind:       "Namespace"
			metadata:   {name: _opsNS, labels: _restrictedNS}
		},
		netv1.#NetworkPolicy & {
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata:   {name: "default-deny", namespace: _opsNS}
			spec:       _defaultDeny
		},
		// celld keeps one record for each operation, and the demo log, as ConfigMaps in this namespace only.
		rbacv1.#Role & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "Role"
			metadata:   {name: "celld-ops", namespace: _opsNS}
			rules:      [{apiGroups: [""], resources: ["configmaps"], verbs: ["create", "get", "list", "update", "delete"]}]
		},
		rbacv1.#RoleBinding & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "RoleBinding"
			metadata:   {name: "celld-ops", namespace: _opsNS}
			roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "celld-ops"}
			subjects:   _celld
		},
		// The apply engine lists the Applications and asks Argo CD for a hard refresh of root. On a rollback it
		// terminates the running sync operation of root and of the component Applications. Nothing else in argocd.
		// The right to patch also covers the spec of these Applications, which is no more than patch on root gives,
		// because root writes the spec of each component Application.
		rbacv1.#Role & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "Role"
			metadata:   {name: "celld-argocd", namespace: "argocd"}
			rules: [
				{apiGroups: ["argoproj.io"], resources: ["applications"], verbs: ["list"]},
				{apiGroups: ["argoproj.io"], resources: ["applications"], resourceNames: apps.out, verbs: ["patch"]},
			]
		},
		rbacv1.#RoleBinding & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "RoleBinding"
			metadata:   {name: "celld-argocd", namespace: "argocd"}
			roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "celld-argocd"}
			subjects:   _celld
		},
		// The engine reads the NetworkPolicies that carry the harness label in every namespace, so that no bundle
		// blocks a plane flow.
		rbacv1.#ClusterRole & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "ClusterRole"
			metadata: name: "celld-netpol-read"
			rules: [{apiGroups: ["networking.k8s.io"], resources: ["networkpolicies"], verbs: ["list"]}]
		},
		rbacv1.#ClusterRoleBinding & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "ClusterRoleBinding"
			metadata: name: "celld-netpol-read"
			roleRef:  {apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "celld-netpol-read"}
			subjects: _celld
		},
	]

	// The namespace comes first, then the pin, then the Deployment, so the first pod finds the pin file.
	objects: [for o in list.Concat([
		[corev1.#Namespace & {
			apiVersion: "v1"
			kind:       "Namespace"
			metadata:   {name: _namespace, labels: _restrictedNS}
		}],
		[if hasPin {pinConfigMap}],
		manifests,
		sc.objects,
		[opKey],
		guard.objects,
	]) {o & {metadata: labels: "cell.poc.internal/harness": "cell-identity"}}]
}
