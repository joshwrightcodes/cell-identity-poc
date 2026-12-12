// Package cellcontroller is the cell-controller component, a harness component of dev-cp in the namespace
// cell-controller-system. It ports components/cell-controller/render.sh.
//
// The cell controller reads the signed steps that envd keeps in ConfigMap cell-steps, verifies each one under its
// own pinned copy of the management key, sends it to the host service over mutual TLS and writes the progress to
// ConfigMap step-status. Its SVID is spiffe://dev.env.poc.internal/cp/cell-controller, from a k8s_psat SPIRE agent
// sidecar. The bundle also holds the Role and RoleBinding envd-steps of envd, so the namespace exists before envd
// uses it.
//
// The facts: the address and the certificate of the host service (ConfigMap hostsvc-pin), the public signing key of
// mgmtd and the staged next key (ConfigMap mgmt-spec-key), the roots of the environment trust domain for the
// sidecar, and the cell-controller image. The pod template carries the SHA-256 of the pin and of the keys, so a
// change restarts the pod. Every object and the pod template carry the harness label.
package cellcontroller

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

_namespace: "cell-controller-system"
_envTD:     "dev.env.poc.internal"
_name: "app.kubernetes.io/name": "cell-controller"

// _configMaps grants create, which cannot name the object, then get and the verbs of each named ConfigMap.
_configMaps: {
	#named: [string]: [...string]
	out: list.Concat([
		[{apiGroups: [""], resources: ["configmaps"], verbs: ["create"]}],
		[for n, v in #named {apiGroups: [""], resources: ["configmaps"], resourceNames: [n], verbs: v}],
	])
}

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	common:  _
	facts:   _

	checks: {
		"POC_ENV is a short DNS label":                                    true & (common.env =~ "^[a-z0-9][a-z0-9-]{0,30}$")
		"SPIRE_TRUST_DOMAIN is \(_envTD), the domain of the cell controller ID": true & cluster.spire.trustDomain == _envTD
		// render.sh read the API server facts and the node addresses, which the policy uses.
		"the cluster facts hold the API server addresses and port": true & len(cf.apiServer) == 2
		sidecar:                                                    sc.checks
	}

	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
	let host = lib.#HostsvcAddress & {"cluster": cluster.name, port: common.hostsvcPort, values: facts.value}
	let pin = lib.#HostsvcPin & {namespace: _namespace, values: facts.value}
	let mk = lib.#MgmtSigningKey & {values: facts.value, next: true}
	let ownRoot = lib.#PeerRoot & {"cluster": cluster.name, trustDomain: cluster.spire.trustDomain, values: facts.value}
	let ctlImage = lib.#Image & {repo: "cell-controller", values: facts.value}
	facts: need: "cell-controller": list.Concat([cf.need, host.need, pin.need, mk.need, ownRoot.need, ctlImage.need, sc.need])

	// The checksum covers the staged key too, so the stage pass and the later passes of a rotation each restart the
	// pod.
	let specSum = hex.Encode(sha.Sum256(strings.Join(mk.keys, "\n")))
	let specKey = corev1.#ConfigMap & {
		apiVersion: "v1"
		kind:       "ConfigMap"
		metadata: {
			name:      "mgmt-spec-key"
			namespace: _namespace
			annotations: "poc.internal/spec-key-sha256": specSum
		}
		data: {
			"spec.pub": mk.pub
			if mk.nextPub != "" {"next.pub": mk.nextPub}
		}
	}

	let deployment = appsv1.#Deployment & {
		apiVersion: "apps/v1"
		kind:       "Deployment"
		metadata: {
			name:      "cell-controller"
			namespace: _namespace
			labels:    _name
		}
		spec: {
			replicas: 1
			// One host client at a time: the new pod starts after the old one stops.
			strategy: type: "Recreate"
			selector: matchLabels: _name
			template: {
				metadata: {
					labels: _name
					annotations: {
						"poc.internal/hostsvc-pin-sha256": pin.sha256
						"poc.internal/spec-key-sha256":    specSum
					}
				}
				spec: {
					serviceAccountName: "cell-controller"
					// Only the cell-controller container mounts the token, as the projected volume cell-controller-api-token.
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						runAsUser:    65532
						runAsGroup:   65532
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [{
						name:  "cell-controller"
						image: ctlImage.ref
						args: [
							"run",
							"--env=\(common.env)",
							"--steps-configmap=cell-controller-system/cell-steps",
							"--status-configmap=cell-controller-system/step-status",
							"--spec-key-dir=/run/cell-controller/spec-key",
							"--hostsvc-addr=\(host.addr)",
							"--hostsvc-server-name=host.docker.internal",
							"--hostsvc-pin=/run/cell-controller/hostsvc-pin/hostsvc.crt",
							"--health-listen=:8080",
						]
						env: [
							{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
							{name: "OTEL_SERVICE_NAME", value: "cell-controller"},
							{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
						]
						ports: [{name: "health", containerPort: 8080}]
						// The kubelet reaches the health port from the node (flow N23). The pod is Ready after its first
						// read of cell-steps, also while the host service is down.
						readinessProbe: {
							httpGet: {path: "/healthz", port: 8080}
							periodSeconds:  10
							timeoutSeconds: 5
						}
						livenessProbe: {
							httpGet: {path: "/healthz", port: 8080}
							initialDelaySeconds: 30
							periodSeconds:       30
							timeoutSeconds:      5
						}
						securityContext: {
							allowPrivilegeEscalation: false
							readOnlyRootFilesystem:   true
							capabilities: drop: ["ALL"]
						}
						resources: {requests: {cpu: "10m", memory: "32Mi"}, limits: memory: "128Mi"}
						volumeMounts: [
							{name: "spire-agent-socket", mountPath: "/run/spire/agent", readOnly: true},
							{name: "spec-key", mountPath: "/run/cell-controller/spec-key", readOnly: true},
							{name: "hostsvc-pin", mountPath: "/run/cell-controller/hostsvc-pin", readOnly: true},
							{name: "cell-controller-api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
						]
					}]
					volumes: [
						{name: "spec-key", configMap: name: "mgmt-spec-key"},
						{name: "hostsvc-pin", configMap: name: "hostsvc-pin"},
						{name: "cell-controller-api-token", projected: lib.#ProjectedToken & {#expirationSeconds: 3600}},
					]
				}
			}
		}
	}

	let sc = lib.#SpireSidecar & {
		workload:    deployment
		name:        "cell-controller"
		mode:        "k8s_psat"
		server:      lib.#LocalSpireServer
		trustDomain: cluster.spire.trustDomain
		bundle:      ownRoot.pem
		"cluster":   cluster.name
		values:      facts.value
	}

	// Flow N42 reaches the host service on its port, at the one address that the node resolves, and no other port
	// of it. Flow N43 reaches the API server for the two ConfigMaps: its node address, and the ClusterIP of its
	// Service on 443. Flow N8 reaches the SPIRE server for the sidecar, and N11 the collector. Flow N23 admits the
	// node addresses on the health port for the kubelet probes. Flow N44 is allow-dns.
	let policy = netv1.#NetworkPolicy & {
		apiVersion: "networking.k8s.io/v1"
		kind:       "NetworkPolicy"
		metadata: {name: "cell-controller", namespace: _namespace}
		spec: {
			podSelector: matchLabels: _name
			policyTypes: ["Ingress", "Egress"]
			ingress: [{from: cf.nodePeers, ports: [{protocol: "TCP", port: 8080}]}]
			egress: list.Concat([
				[host.egress],
				cf.apiServer,
				[
					{
						to: [{
							namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "spire-system"
							podSelector: matchLabels: "app.kubernetes.io/name":            "spire-server"
						}]
						ports: [{protocol: "TCP", port: 8081}]
					},
					{
						to: [{
							namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
							podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
						}]
						ports: [{protocol: "TCP", port: 4317}]
					},
				],
			])
		}
	}

	let account = [{kind: "ServiceAccount", name: "cell-controller", namespace: _namespace}]
	objects: (lib.#Harness & {component: "cell-controller", in: list.Concat([
		[
			corev1.#Namespace & {
				apiVersion: "v1"
				kind:       "Namespace"
				metadata: {
					name: _namespace
					labels: {
						"istio-injection":                    "disabled"
						"pod-security.kubernetes.io/enforce": "restricted"
					}
				}
			},
			corev1.#ServiceAccount & {
				apiVersion:                   "v1"
				kind:                         "ServiceAccount"
				metadata: {name: "cell-controller", namespace: _namespace}
				automountServiceAccountToken: false
			},
			// The cell controller reads cell-steps and writes step-status.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata: {name: "cell-controller", namespace: _namespace}
				rules: (_configMaps & {#named: {"cell-steps": ["get"], "step-status": ["get", "update"]}}).out
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata: {name: "cell-controller", namespace: _namespace}
				roleRef: {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "cell-controller"}
				subjects: account
			},
			// envd writes ConfigMap cell-steps here and reads ConfigMap step-status: Get, Create and Update on
			// cell-steps, and Get on step-status.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata: {name: "envd-steps", namespace: _namespace}
				rules: (_configMaps & {#named: {"cell-steps": ["get", "update"], "step-status": ["get"]}}).out
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata: {name: "envd-steps", namespace: _namespace}
				roleRef: {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "envd-steps"}
				subjects: [{kind: "ServiceAccount", name: "envd", namespace: "envd-system"}]
			},
		],
		sc.objects,
		[pin.configMap, specKey, policy],
		(_basePolicies & {namespace: _namespace, dns: cf.dns}).out,
	])}).out
}

// _basePolicies are default-deny and allow-dns of the namespace. Flow N44: every pod of the namespace resolves names
// through the cluster DNS.
_basePolicies: {
	namespace: string
	dns: {...}
	out: [
		{
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata: {name: "default-deny", "namespace": namespace}
			spec: {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
		},
		{
			apiVersion: "networking.k8s.io/v1"
			kind:       "NetworkPolicy"
			metadata: {name: "allow-dns", "namespace": namespace}
			spec: {podSelector: {}, policyTypes: ["Egress"], egress: [dns]}
		},
	]
}
