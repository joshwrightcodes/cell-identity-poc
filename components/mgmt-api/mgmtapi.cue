// Package mgmtapi is the mgmt-api component, the management plane stand-in of management: a link component in the
// namespace mgmt-system. It ports components/mgmt-api/render.sh.
//
// mgmtd signs the spec and the records of the environment. It serves the spec, the operations and the reports to
// envd on the API node port 31446, and reads the keys of each cell from the host service on this Mac. Its SVID is
// spiffe://mgmt.poc.internal/api, from a k8s_psat SPIRE agent sidecar. The signing key lives on the data volume only,
// and no Secret exists in the namespace. mgmtd makes ConfigMap mgmt-signing-pub itself, and ConfigMap cell-registry
// in the namespaces of the view servers.
//
// The inputs:
//   - the intent, the catalog of cells that the portal may request: every cluster with the cell-identity set, whether
//     it exists or not, with its cluster object, and the subjects of SPIRE_CELL_SUBJECTS of dev-cp for each.
//   - the address and the certificate of the host service (ConfigMap hostsvc-pin).
//   - the environment control plane (view.controlPlane): while its kind cluster exists, its node address goes into
//     the ingress rule of flow N26, and, while its SPIRE server StatefulSet exists, the roots of the environment trust
//     domain go into ConfigMap peer-root. Otherwise the rule, and the ConfigMap, are left out.
//   - the operator keys, through the pin of mgmtd, as ConfigMap operator-key. With no ConfigMap
//     mgmt-system/operator-pub yet, the render leaves out the file and its flag, and mgmtd adopts no local revocation.
//     The owner creates the key once with mise run operator:create-key.
//   - the roots of the management trust domain for the sidecar, and the mgmtd image.
// The pod template carries the SHA-256 of the peer root, the host service certificate, the intent and the operator
// keys ("absent" for one that is left out), so a change restarts the pod. Every object and the pod template carry
// the harness label.
package mgmtapi

import (
	sha "crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"list"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"cell.poc.internal/config/cue/lib"
	"cell.poc.internal/config/cue/schema"
)

_namespace: "mgmt-system"
_mgmtTD:    "mgmt.poc.internal"
_envTD:     "dev.env.poc.internal"
_name: "app.kubernetes.io/name": "mgmtd"

// The subject that celld binds with, which every cell of the intent must allow.
_bindSubject: {namespace: "cell-identity-system", serviceAccount: "celld"}

// render.sh read SPIRE_CELL_SUBJECTS of cells/dev-cp.env, the cluster of the SPIRE server that the cells attest to.
_subjectsCluster: "dev-cp"

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster:  _
	clusters: _
	common:   _
	facts:    _

	let envCluster = cluster.view.controlPlane

	// The intent: the catalog of cells with the cell-identity set, the cluster object of each, and the subjects that
	// each may present.
	let catalog = [for n, c in clusters if list.Contains(c.sets, "cell-identity") {
		name: n
		"cluster": {podSubnet: c.podSubnet, serviceSubnet: c.serviceSubnet, issuer: c.issuer}
	}]
	let cellSubjects = [for s in clusters[_subjectsCluster].spire.cellSubjects {namespace: s.namespace, serviceAccount: s.serviceAccount}]
	let intent = json.Marshal({
		env:         common.env
		bindSubject: _bindSubject
		cells: [for c in catalog {name: c.name, subjects: cellSubjects, "cluster": c.cluster}]
	})
	let intentSum = hex.Encode(sha.Sum256(intent))

	checks: {
		"POC_ENV is a short DNS label":                                 true & (common.env =~ "^[a-z0-9][a-z0-9-]{0,30}$")
		"SPIRE_TRUST_DOMAIN is \(_mgmtTD), the domain of the mgmtd ID": true & cluster.spire.trustDomain == _mgmtTD
		"the cluster facts hold the API server addresses and port":     true & len(cf.apiServer) == 2
		// clusters is abstract while the host builds the definition, which gives an empty catalog, so the check waits
		// for the cluster.
		"a cluster of harness/topology.yaml has the cell-identity set, so the intent has a cell": true & [if cluster.name != "" {len(catalog) > 0}][0]
		// A step signs the cluster object, so each must hold the two subnets as CIDR blocks and an https issuer.
		for c in catalog {
			"cell \(c.name) has a podSubnet, serviceSubnet and issuer in the form that a step needs": true &
				(c.cluster.podSubnet =~ "^([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}$") &&
				(c.cluster.serviceSubnet =~ "^([0-9]{1,3}\\.){3}[0-9]{1,3}/[0-9]{1,2}$") &&
				(c.cluster.issuer =~ "^https://[a-z0-9.-]+$")
		}
		"cells/\(_subjectsCluster).env sets SPIRE_CELL_SUBJECTS": true & len(cellSubjects) > 0
		"SPIRE_CELL_SUBJECTS in cells/\(_subjectsCluster).env holds the bind subject \(_bindSubject.namespace)/\(_bindSubject.serviceAccount)": true &
			list.Contains([for s in cellSubjects {"\(s.namespace)/\(s.serviceAccount)"}], "\(_bindSubject.namespace)/\(_bindSubject.serviceAccount)")
		sidecar: sc.checks
	}

	// Stage 1: the cluster facts, the host service, the own roots, the image, the kind clusters and operator-pub.
	let cf = lib.#ClusterFacts & {"cluster": cluster.name, values: facts.value}
	let host = lib.#HostsvcAddress & {"cluster": cluster.name, port: common.hostsvcPort, values: facts.value}
	let pin = lib.#HostsvcPin & {namespace: _namespace, values: facts.value}
	let ownRoot = lib.#PeerRoot & {"cluster": cluster.name, trustDomain: cluster.spire.trustDomain, values: facts.value}
	let mgmtdImage = lib.#Image & {repo: "mgmtd", values: facts.value}
	facts: need: "mgmt-api": list.Concat([cf.need, host.need, pin.need, ownRoot.need, mgmtdImage.need, sc.need,
		["kind-clusters", "operator-pub"]])

	// Stage 2: the node address and the SPIRE server of the environment control plane, while its cluster exists.
	// kind_clusters fails when kind does not answer, so a read error never reads as an absent cluster.
	let envExists = list.Contains(facts.value["kind-clusters"], envCluster)
	let envNode = lib.#NodeIP & {"cluster": envCluster, values: facts.value}
	facts: need: "mgmt-api/env": [if envExists for n in list.Concat([envNode.need, ["spire-server-exists/\(envCluster)"]]) {n}]

	// Stage 3: the roots of the environment trust domain, while the SPIRE server StatefulSet exists. A failed read
	// stops the render.
	let hasEnvRoot = [if envExists {len(facts.value["spire-server-exists/\(envCluster)"]) > 0}, false][0]
	let envRoot = lib.#PeerRoot & {
		"cluster":   envCluster
		trustDomain: _envTD
		values:      facts.value
		name:        "peer-root"
		namespace:   _namespace
	}
	facts: need: "mgmt-api/env-root": [if hasEnvRoot for n in envRoot.need {n}]

	// Stage 2: the operator keys through the pin of mgmtd, once operator-pub exists. The fact is null while the
	// ConfigMap is absent, and null reaches CUE as top, which unifies with a struct as one with no field. render.sh
	// read any output of operator_pub_cm as present.
	let operatorPub = {...} & facts.value["operator-pub"]
	let hasOperator = len([for k, _ in operatorPub {k}]) > 0
	let ok = lib.#OperatorKeys & {"cluster": cluster.name, values: facts.value, pins: "mgmtd"}
	facts: need: "mgmt-api/operator": [if hasOperator for n in ok.need {n}]
	// mgmtd reads one file: the keys, one on each line.
	let operatorKeys = strings.Join(ok.keys, "\n") + "\n"

	let statefulSet = appsv1.#StatefulSet & {
		apiVersion: "apps/v1"
		kind:       "StatefulSet"
		metadata: {
			name:      "mgmtd"
			namespace: _namespace
			labels:    _name
		}
		spec: {
			replicas:    1
			serviceName: "mgmtd"
			selector: matchLabels: _name
			volumeClaimTemplates: [{
				metadata: name: "state"
				spec: {
					accessModes: ["ReadWriteOnce"]
					resources: requests: storage: "64Mi"
				}
			}]
			template: {
				metadata: {
					labels: _name
					annotations: {
						"poc.internal/peer-root-sha256":   [if hasEnvRoot {envRoot.sha256}, "absent"][0]
						"poc.internal/hostsvc-pin-sha256": pin.sha256
						"poc.internal/intent-sha256":      intentSum
						// mgmtd reads the operator keys at start only, so a rotation restarts the pod.
						"poc.internal/operator-key-sha256": [if hasOperator {hex.Encode(sha.Sum256(operatorKeys))}, "absent"][0]
					}
				}
				spec: {
					serviceAccountName: "mgmtd"
					// Only the mgmtd container mounts the token, as the projected volume mgmtd-api-token.
					automountServiceAccountToken: false
					securityContext: {
						runAsNonRoot: true
						runAsUser:    65532
						runAsGroup:   65532
						fsGroup:      65532
						seccompProfile: type: "RuntimeDefault"
					}
					containers: [{
						name:  "mgmtd"
						image: mgmtdImage.ref
						args: list.Concat([
							[
								"serve",
								"--intent=/etc/mgmtd/intent/intent.json",
								"--data-dir=/var/lib/mgmtd",
								"--peer-bundle=/etc/mgmtd/peer-root/root.crt",
								"--peer-trust-domain=\(_envTD)",
								"--allow-id=spiffe://\(_envTD)/envd",
								"--hostsvc-addr=\(host.addr)",
								"--hostsvc-server-name=host.docker.internal",
								"--hostsvc-pin=/etc/mgmtd/hostsvc-pin/hostsvc.crt",
								"--public-configmap=mgmt-system/mgmt-signing-pub",
								// mgmtd publishes the approver directory only while it holds one. The cell renders pin it from
								// this ConfigMap.
								"--approvers-configmap=mgmt-system/approvers",
								// mgmtd publishes ConfigMap cell-registry into the namespaces of the view servers. The Role
								// cell-registry-publish of each view component lets it write there.
								"--registry-namespaces=central-view-system,observability-system,mesh-view-system",
							],
							// mgmtd verifies the local revocations of envd reports with the operator keys before it adopts
							// one.
							[if hasOperator {"--operator-key-file=/etc/mgmtd/operator-key/keys.pub"}],
						])
						env: [
							{name: "SPIFFE_ENDPOINT_SOCKET", value: "unix:///run/spire/agent/agent.sock"},
							{name: "OTEL_SERVICE_NAME", value: "mgmtd"},
							{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: lib.#CollectorEndpoint},
							{name: "OTEL_METRIC_EXPORT_INTERVAL", value: "15000"},
						]
						ports: [{name: "api", containerPort: 8446}, {name: "health", containerPort: 8080}]
						// The kubelet reaches the health port from the node (flow N23). The liveness probe answers while
						// mgmtd waits for its first SVID, and the readiness probe answers after the state is loaded.
						readinessProbe: {
							httpGet: {path: "/healthz", port: 8080}
							periodSeconds:  10
							timeoutSeconds: 5
						}
						livenessProbe: {
							httpGet: {path: "/livez", port: 8080}
							initialDelaySeconds: 10
							periodSeconds:       30
							timeoutSeconds:      5
						}
						securityContext: {
							allowPrivilegeEscalation: false
							readOnlyRootFilesystem:   true
							capabilities: drop: ["ALL"]
						}
						resources: {requests: {cpu: "20m", memory: "64Mi"}, limits: memory: "256Mi"}
						volumeMounts: list.Concat([
							[
								{name: "spire-agent-socket", mountPath: "/run/spire/agent", readOnly: true},
								{name: "state", mountPath: "/var/lib/mgmtd"},
								{name: "intent", mountPath: "/etc/mgmtd/intent", readOnly: true},
								{name: "peer-root", mountPath: "/etc/mgmtd/peer-root", readOnly: true},
								{name: "hostsvc-pin", mountPath: "/etc/mgmtd/hostsvc-pin", readOnly: true},
							],
							[if hasOperator {name: "operator-key", mountPath: "/etc/mgmtd/operator-key", readOnly: true}],
							[
								// The admin socket lives at /run/mgmtd/ctl/admin.sock. Only this container mounts the volume.
								{name: "admin", mountPath: "/run/mgmtd"},
								{name: "mgmtd-api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
							],
						])
					}]
					volumes: list.Concat([
						[
							{name: "intent", configMap: name: "mgmt-intent"},
							// The ConfigMap exists once the dev-cp server answers. Until then mgmtd refuses the API.
							{name: "peer-root", configMap: {name: "peer-root", optional: true}},
							{name: "hostsvc-pin", configMap: name: "hostsvc-pin"},
						],
						[if hasOperator {name: "operator-key", configMap: name: "operator-key"}],
						[
							{name: "admin", emptyDir: sizeLimit: "1Mi"},
							{name: "mgmtd-api-token", projected: lib.#ProjectedToken & {#expirationSeconds: 3600}},
						],
					])
				}
			}
		}
	}

	let sc = lib.#SpireSidecar & {
		workload:    statefulSet
		name:        "mgmtd"
		mode:        "k8s_psat"
		server:      lib.#LocalSpireServer
		trustDomain: cluster.spire.trustDomain
		bundle:      ownRoot.pem
		"cluster":   cluster.name
		values:      facts.value
	}

	// Flow N8 (the sidecar to the SPIRE server), N28 (key requests to the host service), N29 (ConfigMaps
	// mgmt-signing-pub and cell-registry through the API server) and N11 (OTLP to the collector) leave the pod. Flow
	// N26 admits only the node of the environment control plane, which the local traffic policy keeps as the source
	// address. While that cluster does not exist, the pod admits no peer on the API port. Flow N23 admits the node
	// addresses on the health port for the kubelet probes.
	let policy = netv1.#NetworkPolicy & {
		apiVersion: "networking.k8s.io/v1"
		kind:       "NetworkPolicy"
		metadata: {name: "mgmtd", namespace: _namespace}
		spec: {
			podSelector: matchLabels: _name
			policyTypes: ["Ingress", "Egress"]
			ingress: list.Concat([
				[if envExists {from: [{ipBlock: cidr: "\(envNode.ip)/32"}], ports: [{protocol: "TCP", port: 8446}]}],
				[{from: cf.nodePeers, ports: [{protocol: "TCP", port: 8080}]}],
			])
			egress: list.Concat([
				[{
					to: [{
						namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "spire-system"
						podSelector: matchLabels: "app.kubernetes.io/name":            "spire-server"
					}]
					ports: [{protocol: "TCP", port: 8081}]
				}],
				[host.egress],
				cf.apiServer,
				[{
					to: [{
						namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
						podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
					}]
					ports: [{protocol: "TCP", port: 4317}]
				}],
			])
		}
	}

	objects: (lib.#Harness & {component: "mgmt-api", in: list.Concat([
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
				metadata: {name: "mgmtd", namespace: _namespace}
				automountServiceAccountToken: false
			},
			// mgmtd publishes its public key as ConfigMap mgmt-signing-pub and the approver directory as ConfigMap
			// approvers. Create cannot name the object, and get and update name only these two.
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata: {name: "mgmtd-publish", namespace: _namespace}
				rules: [
					{apiGroups: [""], resources: ["configmaps"], verbs: ["create"]},
					{apiGroups: [""], resources: ["configmaps"], resourceNames: ["mgmt-signing-pub", "approvers"], verbs: ["get", "update"]},
				]
			},
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata: {name: "mgmtd-publish", namespace: _namespace}
				roleRef: {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "mgmtd-publish"}
				subjects: [{kind: "ServiceAccount", name: "mgmtd", namespace: _namespace}]
			},
			// Flow N26: envd in dev-cp reaches the API through the node port. The local traffic policy keeps the
			// source address, so the NetworkPolicy can admit only the dev-cp node.
			corev1.#Service & {
				apiVersion: "v1"
				kind:       "Service"
				metadata: {name: "mgmt-api", namespace: _namespace}
				spec: {
					type:                  "NodePort"
					externalTrafficPolicy: "Local"
					selector:              _name
					ports: [{name: "api", port: 8446, targetPort: 8446, nodePort: 31446}]
				}
			},
		],
		sc.objects,
		[
			corev1.#ConfigMap & {
				apiVersion: "v1"
				kind:       "ConfigMap"
				metadata: {
					name:      "mgmt-intent"
					namespace: _namespace
					annotations: "poc.internal/intent-sha256": intentSum
				}
				data: "intent.json": intent
			},
			pin.configMap,
		],
		[if hasOperator {
			corev1.#ConfigMap & {
				apiVersion: "v1"
				kind:       "ConfigMap"
				metadata: {name: "operator-key", namespace: _namespace}
				data: "keys.pub": operatorKeys
			}
		}],
		[if hasEnvRoot {envRoot.configMap}],
		[policy],
		(_basePolicies & {namespace: _namespace, dns: cf.dns}).out,
	])}).out
}

// _basePolicies are default-deny and allow-dns of the namespace. Flow N36: every pod of the namespace resolves names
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
