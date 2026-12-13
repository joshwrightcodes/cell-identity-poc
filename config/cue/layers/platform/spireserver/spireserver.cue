@extern(embed)

// Package spireserver is the spire-server component of layer 3: the SPIRE server of one trust domain.
// It ports components/spire-server/render.sh. Each object, container and volume that a cluster does not
// need is left out with a condition, instead of deleted afterwards:
//   - with no live agent cell: the plugin installer, the ban container, the attest gate, the record and
//     plugin volumes, the node port and the OTLP policy.
//   - with no upstream authority: ExternalSecret spire-upstream, the init container stage and its volumes.
//   - with SQLite: the objects of datastore.yaml.
//   - with no local workload: the API token, the k8s_psat RBAC and the policies of flows N8 and N9.
//   - when the external-secrets bundle holds Namespace spire-system: the Namespace.
// server.conf, controller-manager.yaml and datastore.yaml are the files of components/spire-server, embedded as text.
package spireserver

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/yaml"
	"list"
	"regexp"
	"strconv"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	es "cell.poc.internal/config/crd/external-secrets.io/v1"
	spire "cell.poc.internal/config/crd/spire.spiffe.io/v1alpha1"

	"cell.poc.internal/config/schema"
)

_serverConf:     _ @embed(file="server.conf", type=text)
_controllerConf: _ @embed(file="controller-manager.yaml", type=text)
_datastoreYAML:  _ @embed(file="datastore.yaml", type=text)

// Every ko image runs as this user, the nonroot user of the distroless base image in .ko.yaml.
_workloadUID: 65532
_namespace:   "spire-system"
_otelEnv: [
	{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: "http://otel-collector.observability-system.svc.cluster.local:4317"},
	{name: "OTEL_METRIC_EXPORT_INTERVAL", value: "15000"},
	_podName,
	{name: "OTEL_RESOURCE_ATTRIBUTES", value: "service.instance.id=$(POD_NAME)"},
]
_podName: {name: "POD_NAME", valueFrom: fieldRef: fieldPath: "metadata.name"}
_db:      {host: "spire-datastore.spire-system.svc.cluster.local", port: "5432", name: "spire", user: "spire"}
_restricted: {
	allowPrivilegeEscalation: false
	readOnlyRootFilesystem:   true
	capabilities: drop: ["ALL"]
}
_collectorPeer: {
	namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "observability-system"
	podSelector: matchLabels: "app.kubernetes.io/name":            "otel-collector"
}

#SpireServer: {
	cluster: schema.#Cluster & {spire: _}
	facts:   schema.#Facts
	// The environment name, POC_ENV.
	env: string
	// The namespace of the External Secrets Operator in this cluster, from the external-secrets set.
	esoNamespace: *"" | string
	if cluster.externalSecretsNamespace != _|_ {esoNamespace: cluster.externalSecretsNamespace}
	if cluster.secretStoreNamespaces != _|_ {esoNamespace: cluster.secretStoreNamespaces[0]}

	let s = cluster.spire
	let td = s.trustDomain
	let disk = s.upstream == "disk"
	let postgres = s.datastore == "postgres"
	let psat = len(s.localWorkloads) > 0

	// Stage 1: the cluster facts, the live cells when the catalog names any, and the plugin image for the
	// init container stage.
	facts: need: "spire-server": list.Concat([
		["cluster/\(cluster.name)"],
		[if len(s.agentCells) > 0 {"live-cells"}],
		[if disk {"image/cluster-jwt-server"}],
	])
	let f = facts.value["cluster/\(cluster.name)"]

	// Only a live cell attests, so the cluster_jwt section follows the live cells of the catalog.
	live: [...string]
	if len(s.agentCells) == 0 {live: []}
	if len(s.agentCells) > 0 {live: [for c in s.agentCells if list.Contains(facts.value["live-cells"], c) {c}]}
	let hasLive = len(live) > 0

	// With a live cell the server binds the loopback, and container attest-gate takes the API on 8082.
	let apiPort = [if hasLive {8082}, 8081][0]

	// Each server takes its share of the per-cell budgets of the cluster_jwt plugin: ceil(8 / n) in flight,
	// 2 / n each second and a burst of ceil(10 / n).
	let perCell = {
		inflight: div(8+s.replicas-1, s.replicas)
		burst:    div(10+s.replicas-1, s.replicas)
		rate:     regexp.ReplaceAll("\\.$", regexp.ReplaceAll("0+$", strconv.FormatFloat(2/s.replicas, 102, 6, 64), ""), ".0")
	}

	// Stage 2, which needs the live cells: the signing key of mgmtd, the operator keys, the plugin image
	// and the node of each live cell, checked for traces of the M2 key rotation test.
	facts: need: "spire-server/live": [if hasLive for n in list.Concat([
		["mgmt-signing-pub", "operator-keys/\(cluster.name)", "image/cluster-jwt-server"],
		[for c in live {"keytest/\(c)"}],
	]) {n}]
	let pluginImage = [if hasLive || disk {facts.value["image/cluster-jwt-server"]}, {ref: "", sha256: ""}][0]

	// checks holds the refusals of render.sh. The render package exports it, so every check runs.
	checks: {
		for c in live {
			// While the M2 key rotation test has changed a cell, its API server publishes the test key, so the
			// render stops until mise run gate:m2:repair repairs the node.
			"no M2 key test traces on \(c)": true & len(facts.value["keytest/\(c)"]) == 0
		}
	}

	// The entries: two for each subject of each cell of the catalog, live or not, and two for each local
	// workload. Each becomes one YAML file in ConfigMap spire-entries.
	entries: [string]: spire.#ClusterStaticEntry
	for c in s.agentCells for sub in s.cellSubjects {
		let alias = "spiffe://\(td)/cell/\(c)/agents/\(sub.role)"
		entries: "\(c)-agents-\(sub.role)": {
			apiVersion: "spire.spiffe.io/v1alpha1"
			kind:       "ClusterStaticEntry"
			metadata: name: "\(c)-agents-\(sub.role)"
			spec: {
				spiffeID:  alias
				parentID:  "spiffe://\(td)/spire/server"
				selectors: ["cluster_jwt:cell:\(c)", "cluster_jwt:sa:\(sub.namespace):\(sub.serviceAccount)"]
			}
		}
		entries: "\(c)-\(sub.role)": {
			apiVersion: "spire.spiffe.io/v1alpha1"
			kind:       "ClusterStaticEntry"
			metadata: name: "\(c)-\(sub.role)"
			spec: {
				spiffeID:  "spiffe://\(td)/cell/\(c)/\(sub.role)"
				parentID:  alias
				selectors: ["unix:uid:\(_workloadUID)"]
			}
		}
	}
	for w in s.localWorkloads {
		let aliasName = "agents-\(w.namespace)-\(w.serviceAccount)"
		let entryName = "workload-" + strings.Replace(w.path, "/", "-", -1)
		let alias = "spiffe://\(td)/agents/\(w.namespace)/\(w.serviceAccount)"
		entries: (aliasName): {
			apiVersion: "spire.spiffe.io/v1alpha1"
			kind:       "ClusterStaticEntry"
			metadata: name: aliasName
			spec: {
				spiffeID:  alias
				parentID:  "spiffe://\(td)/spire/server"
				selectors: ["k8s_psat:cluster:\(cluster.name)", "k8s_psat:agent_ns:\(w.namespace)", "k8s_psat:agent_sa:\(w.serviceAccount)"]
			}
		}
		entries: (entryName): {
			apiVersion: "spire.spiffe.io/v1alpha1"
			kind:       "ClusterStaticEntry"
			metadata: name: entryName
			spec: {
				spiffeID:  "spiffe://\(td)/\(w.path)"
				parentID:  alias
				selectors: ["unix:uid:\(_workloadUID)"]
			}
		}
	}

	// The accounts and peers of the local workloads, sorted and without repeats, as jq unique gives them.
	let sortedAccounts = list.SortStrings([for w in s.localWorkloads {"\(w.namespace):\(w.serviceAccount)"}])

	// CUE evaluates both sides of ||, so the previous item is read only when there is one.
	let accounts = [for i, a in sortedAccounts let prev = [if i > 0 {sortedAccounts[i-1]}, ""][0] if prev != a {a}]
	let peers = [for a in accounts {
		let p = strings.SplitN(a, ":", 2)
		namespaceSelector: matchLabels: "kubernetes.io/metadata.name": p[0]
		podSelector: matchLabels: "app.kubernetes.io/name":            p[1]
	}]

	// server.conf keeps the sections of this cluster, without their marker lines, as the awk of render.sh does.
	sections: {
		keys_memory:        disk
		upstream_disk:      disk
		keys_disk:          !disk
		cluster_jwt:        hasLive
		k8s_psat:           psat
		bind_gate:          hasLive
		bind_open:          !hasLive
		datastore_sqlite3:  !postgres
		datastore_postgres: postgres
	}
	let conf0 = _serverConf
	let conf1 = (#section & {in: conf0, name: "keys_memory", keep: sections.keys_memory}).out
	let conf2 = (#section & {in: conf1, name: "keys_disk", keep: sections.keys_disk}).out
	let conf3 = (#section & {in: conf2, name: "cluster_jwt", keep: sections.cluster_jwt}).out
	let conf4 = (#section & {in: conf3, name: "k8s_psat", keep: sections.k8s_psat}).out
	let conf5 = (#section & {in: conf4, name: "upstream_disk", keep: sections.upstream_disk}).out
	let conf6 = (#section & {in: conf5, name: "bind_gate", keep: sections.bind_gate}).out
	let conf7 = (#section & {in: conf6, name: "bind_open", keep: sections.bind_open}).out
	let conf8 = (#section & {in: conf7, name: "datastore_sqlite3", keep: sections.datastore_sqlite3}).out
	let conf9 = (#section & {in: conf8, name: "datastore_postgres", keep: sections.datastore_postgres}).out
	let quoted = {
		#in: [...string]
		out: "[" + strings.Join([for k in #in {"\"\(k)\""}], ", ") + "]"
	}
	let conf10 = strings.TrimRight(regexp.ReplaceAll("\n{3,}", conf9, "\n\n"), "\n")
	let conf11 = (#replace & {in: conf10, pairs: [
		["@SPIRE_TRUST_DOMAIN@", td],
		["@SPIRE_CA_TTL@", s.caTTL],
		["@SPIRE_PLUGIN_CHECKSUM@", pluginImage.sha256],
		["@SPIRE_RECORD_PUBLIC_KEYS@", (quoted & {#in: [if hasLive {facts.value["mgmt-signing-pub"]}]}).out],
		["@SPIRE_OPERATOR_PUBLIC_KEYS@", (quoted & {#in: [if hasLive for k in facts.value["operator-keys/\(cluster.name)"] {k}]}).out],
		["@SPIRE_PSAT_ACCOUNTS@", (quoted & {#in: accounts}).out],
		["@SPIRE_SVID_TTL@", s.svidTTL],
		["@POC_ENV@", env],
		["@SPIRE_PER_CELL_INFLIGHT@", "\(perCell.inflight)"],
		["@SPIRE_PER_CELL_RATE@", perCell.rate],
		["@SPIRE_PER_CELL_BURST@", "\(perCell.burst)"],
		["@SPIRE_DB_HOST@", _db.host],
		["@SPIRE_DB_PORT@", _db.port],
		["@SPIRE_DB_NAME@", _db.name],
		["@SPIRE_DB_USER@", _db.user],
		["@CELL_NAME@", cluster.name],
	]}).out

	// The key hint needs the API token, so the line stays only with live cells and local workloads.
	serverConf: [
		if hasLive && psat {conf11},
		regexp.ReplaceAll("(?m)^ *hint_configmap = .*\n", conf11, ""),
	][0]
	controllerConf: strings.TrimRight((#replace & {in: _controllerConf, pairs: [
		["@SPIRE_TRUST_DOMAIN@", td],
		["@CELL_NAME@", cluster.name],
	]}).out, "\n")

	let configMaps = [
		corev1.#ConfigMap & {
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata:   {name: "spire-server", namespace: _namespace}
			data: "server.conf": serverConf
		},
		corev1.#ConfigMap & {
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata:   {name: "spire-controller-manager", namespace: _namespace}
			data: "config.yaml": controllerConf
		},
	]

	// SPIRE reads its configuration only at start, so a change of either ConfigMap restarts the pod. The writer
	// (render.Finalise) puts the SHA-256 of the two ConfigMaps here, so the sum does not depend on the language.
	let configChecksum = "$checksum:\(_namespace)/spire-server,\(_namespace)/spire-controller-manager"

	// The volumes that this cluster leaves out, with their mounts.
	let dropped = list.Concat([
		[if !hasLive for v in ["plugins", "records"] {v}],
		[if !disk for v in ["upstream-all", "staged"] {v}],
		[if !postgres {"datastore"}],
		[if !psat {"api-token"}],
	])
	let mounts = {
		#in: [...]
		out: [for m in #in if !list.Contains(dropped, m.name) {m}]
	}

	// The PostgreSQL that the servers share. The sum is the one of the file, as render.sh takes it.
	let datastoreObjects = [if postgres for o in yaml.UnmarshalStream((#replace & {in: _datastoreYAML, pairs: [
		["@SPIRE_DATASTORE_CHECKSUM@", hex.Encode(sha256.Sum256(_datastoreYAML))],
		["@DNS_SERVICE_IP@", f.DNS_SERVICE_IP & schema.#IPv4],
	]}).out) {o}]

	objects: list.Concat([[
		if esoNamespace != _namespace {
			corev1.#Namespace & {
				apiVersion: "v1"
				kind:       "Namespace"
				metadata: {
					name: _namespace
					labels: {
						"istio-injection":                    "disabled"
						"pod-security.kubernetes.io/enforce": "restricted"
					}
					// A bundle that drops the namespace, or a deleted Application, must not delete it and
					// the CA key on the data volume.
					annotations: "argocd.argoproj.io/sync-options": "Prune=false,Delete=false"
				}
			}
		},
		corev1.#ServiceAccount & {
			apiVersion:                   "v1"
			kind:                         "ServiceAccount"
			metadata:                     {name: "spire-server", namespace: _namespace}
			automountServiceAccountToken: false
		},
		// The External Secrets Operator copies the upstream CA from the secret manager into Secret
		// spire-upstream. Remote keys follow <cluster>/<service>/<key>.
		if disk {
			es.#ExternalSecret & {
				apiVersion: "external-secrets.io/v1"
				kind:       "ExternalSecret"
				metadata: {
					name:      "spire-upstream"
					namespace: _namespace
					annotations: "argocd.argoproj.io/sync-options": "SkipDryRunOnMissingResource=true"
				}
				spec: {
					refreshInterval: "1h"
					secretStoreRef:  {kind: "SecretStore", name: "poc-secrets"}
					target: {
						name:           "spire-upstream"
						creationPolicy: "Owner"
						deletionPolicy: "Retain"
						// With a template, ESO does not copy the labels and annotations of this object, Argo CD
						// tracking included, to the Secret. The template has no data, so the keys pass through.
						template: {
							type: "Opaque"
							metadata: labels: "app.kubernetes.io/name": "spire-server"
						}
					}
					// Each server signs through an intermediate of its own, under the one root.
					data: list.Concat([
						[for i in list.Range(0, s.replicas, 1) for k in ["intermediate-key", "intermediate-cert"] {
							secretKey: "\(k)-\(i)"
							remoteRef: key: "\(cluster.name)/spire-server-\(i)/\(k)"
						}],
						[{secretKey: "root-cert", remoteRef: key: "\(cluster.name)/spire-server/root-cert"}],
					])
				}
			}
		},
		// The k8s_psat plugin reviews each agent token, and reads the pod and the node of the agent.
		if psat {
			rbacv1.#ClusterRole & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "ClusterRole"
				metadata: name: "spire-server-psat"
				rules: [
					{apiGroups: ["authentication.k8s.io"], resources: ["tokenreviews"], verbs: ["create"]},
					{apiGroups: [""], resources: ["pods"], verbs: ["get"]},
					{apiGroups: [""], resources: ["nodes"], verbs: ["get"]},
				]
			}
		},
		if psat {
			rbacv1.#ClusterRoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "ClusterRoleBinding"
				metadata: name: "spire-server-psat"
				roleRef:  {apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "spire-server-psat"}
				subjects: [{kind: "ServiceAccount", name: "spire-server", namespace: _namespace}]
			}
		},
		// The cluster_jwt plugin writes a key hint with a merge patch of ConfigMap attest-hints, which envd
		// creates. It reads and patches that one object and no other.
		if hasLive && psat {
			rbacv1.#Role & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {name: "spire-server-hints", namespace: _namespace}
				rules:      [{apiGroups: [""], resources: ["configmaps"], resourceNames: ["attest-hints"], verbs: ["get", "patch"]}]
			}
		},
		if hasLive && psat {
			rbacv1.#RoleBinding & {
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {name: "spire-server-hints", namespace: _namespace}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", name: "spire-server-hints"}
				subjects:   [{kind: "ServiceAccount", name: "spire-server", namespace: _namespace}]
			}
		},
		// One ClusterStaticEntry per key. Each key name ends in .yaml.
		corev1.#ConfigMap & {
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata:   {name: "spire-entries", namespace: _namespace}
			data:       {for name, e in entries {"\(name).yaml": "$yaml:" + json.Marshal(e)}}
		},
		appsv1.#StatefulSet & {
			apiVersion: "apps/v1"
			kind:       "StatefulSet"
			metadata: {
				name:      "spire-server"
				namespace: _namespace
				labels: "app.kubernetes.io/name": "spire-server"
			}
			spec: {
				serviceName: "spire-server"
				replicas:    s.replicas
				selector: matchLabels: "app.kubernetes.io/name": "spire-server"
				template: {
					metadata: {
						labels: "app.kubernetes.io/name":                 "spire-server"
						annotations: "cell.poc.internal/config-checksum": configChecksum
					}
					spec: {
						serviceAccountName:           "spire-server"
						automountServiceAccountToken: false
						securityContext: {
							runAsNonRoot: true
							runAsUser:    1000
							runAsGroup:   1000
							fsGroup:      1000
							seccompProfile: type: "RuntimeDefault"
						}
						if hasLive || disk {
							initContainers: list.Concat([
								// The plugin image copies its static binary into the shared plugin volume.
								[if hasLive {
									name:            "install-plugin"
									image:           pluginImage.ref
									args:            ["install", "/run/spire/plugins"]
									securityContext: _restricted
									resources:       {requests: {cpu: "10m", memory: "16Mi"}, limits: memory: "64Mi"}
									volumeMounts:    [{name: "plugins", mountPath: "/run/spire/plugins"}]
								}],
								// The pod stages the intermediate of its own ordinal, and the datastore password.
								[if disk {
									name:  "stage"
									image: pluginImage.ref
									args: list.Concat([
										["stage", "--pod", "$(POD_NAME)", "--pod-prefix", "spire-server", "--upstream", "/run/spire/upstream-all", "--to", "/run/spire/staged"],
										[if postgres for a in ["--datastore", "/run/spire/datastore", "--db-host", _db.host, "--db-port", _db.port, "--db-name", _db.name, "--db-user", _db.user] {a}],
									])
									env:             [_podName]
									securityContext: _restricted
									resources:       {requests: {cpu: "10m", memory: "16Mi"}, limits: memory: "64Mi"}
									volumeMounts: (mounts & {
										#in: [
											{name: "upstream-all", mountPath: "/run/spire/upstream-all", readOnly: true},
											{name: "datastore", mountPath: "/run/spire/datastore", readOnly: true},
											{name: "staged", mountPath: "/run/spire/staged"},
										]
									}).out
								}],
							])
						}
						containers: list.Concat([[
								{
									name:  "spire-server"
									image: "ghcr.io/spiffe/spire-server:1.15.5@sha256:584a9c5cc95b9457f5033e7e4488d603fffe5ec48a80c4dba14b05c5e1c2c384"
									args:  ["-config", "/run/spire/config/server.conf"]
									// The cluster_jwt plugin inherits this environment and exports through the collector.
									if hasLive {env: _otelEnv}
									ports: [{name: "grpc", containerPort: 8081}]
									// The image has no shell. The probes run the server binary against the admin socket.
									readinessProbe: {
										exec: command: ["/opt/spire/bin/spire-server", "healthcheck", "-socketPath", "/run/spire/sockets/api.sock"]
										periodSeconds:    5
										timeoutSeconds:   5
										failureThreshold: 2
									}
									livenessProbe: {
										exec: command: ["/opt/spire/bin/spire-server", "healthcheck", "-shallow", "-socketPath", "/run/spire/sockets/api.sock"]
										initialDelaySeconds: 15
										periodSeconds:       30
										timeoutSeconds:      5
										failureThreshold:    12
									}
									securityContext: _restricted
									resources:       {requests: {cpu: "50m", memory: "64Mi"}, limits: memory: "256Mi"}
									volumeMounts: (mounts & {
										#in: [
											{name: "config", mountPath: "/run/spire/config", readOnly: true},
											{name: "data", mountPath: "/run/spire/data"},
											{name: "sockets", mountPath: "/run/spire/sockets"},
											{name: "plugins", mountPath: "/run/spire/plugins", readOnly: true},
											{name: "staged", mountPath: "/run/spire/staged", readOnly: true},
											{name: "records", mountPath: "/run/spire/records", readOnly: true},
											// go-plugin creates the plugin socket in the temporary directory.
											{name: "tmp", mountPath: "/tmp"},
											// The k8s_psat plugin uses the in-cluster API client. Only this container gets the token.
											{name: "api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
										]
									}).out
								},
								{
									name:            "spire-controller-manager"
									image:           "ghcr.io/spiffe/spire-controller-manager:0.8.0@sha256:19e418e9d7f23fe82cbabccdc3e71861590f69a1fa8451bfdb267d7371b2b73e"
									args:            ["--config", "/run/spire/controller-manager/config.yaml"]
									securityContext: _restricted
									resources:       {requests: {cpu: "10m", memory: "32Mi"}, limits: memory: "128Mi"}
									volumeMounts: [
										{name: "controller-manager-config", mountPath: "/run/spire/controller-manager", readOnly: true},
										{name: "entries", mountPath: "/run/spire/entries", readOnly: true},
										{name: "sockets", mountPath: "/run/spire/sockets"},
									]
								},
							],
							// The ban container reads the cells that the cluster_jwt plugin refuses and bans their
							// agents through the admin socket every 10 s.
							[if hasLive {
								name:            "agent-ban"
								image:           pluginImage.ref
								args:            ["ban-agents", "--server-config", "/run/spire/config/server.conf", "--socket", "/run/spire/sockets/api.sock", "--every", "10s", "--health", "127.0.0.1:8086"]
								env:             _otelEnv
								securityContext: _restricted
								resources:       {requests: {cpu: "5m", memory: "16Mi"}, limits: memory: "64Mi"}
								volumeMounts: [
									{name: "config", mountPath: "/run/spire/config", readOnly: true},
									{name: "data", mountPath: "/run/spire/data", readOnly: true},
									{name: "records", mountPath: "/run/spire/records", readOnly: true},
									{name: "sockets", mountPath: "/run/spire/sockets", readOnly: true},
								]
							}],
							// The gate limits the connections of each source before TLS, and passes the source address in a
							// PROXY header.
							[if hasLive {
								name:  "attest-gate"
								image: pluginImage.ref
								args:  ["attest-gate", "--listen", "0.0.0.0:8082", "--upstream", "127.0.0.1:8081", "--max-conns", "256", "--source-conns", "16", "--source-rate", "5", "--source-burst", "20", "--first-record", "5s", "--health", "127.0.0.1:8088"]
								env:   _otelEnv
								ports: [{name: "gate", containerPort: 8082}]
								readinessProbe: {
									exec: command: ["/ko-app/cluster-jwt-server", "attest-gate-probe", "--health", "127.0.0.1:8088", "--timeout", "2s"]
									periodSeconds:    5
									timeoutSeconds:   3
									failureThreshold: 2
								}
								securityContext: _restricted
								resources:       {requests: {cpu: "10m", memory: "16Mi"}, limits: memory: "64Mi"}
							}],
						])
						volumes: (mounts & {
							#in: [
								{name: "config", configMap: name: "spire-server"},
								{name: "controller-manager-config", configMap: name: "spire-controller-manager"},
								{name: "entries", configMap: name: "spire-entries"},
								{name: "sockets", emptyDir: {medium: "Memory", sizeLimit: "1Mi"}},
								{name: "plugins", emptyDir: sizeLimit: "128Mi"},
								{name: "tmp", emptyDir: {medium: "Memory", sizeLimit: "16Mi"}},
								{name: "upstream-all", secret: {secretName: "spire-upstream", defaultMode: 0o440}},
								{name: "datastore", secret: {
									secretName:  "spire-datastore"
									defaultMode: 0o440
									items:       [{key: "password", path: "password"}]
								}},
								// The disk UpstreamAuthority reads the key, the certificate and the root that stage puts here.
								{name: "staged", emptyDir: {medium: "Memory", sizeLimit: "1Mi"}},
								// envd writes ConfigMap cell-records. The plugin accepts no cell until it exists.
								{name: "records", configMap: {name: "cell-records", optional: true}},
								// The same files as the automatic token mount, for the server container only.
								{name: "api-token", projected: sources: [
									{serviceAccountToken: {path: "token", expirationSeconds: 600}},
									{configMap: {name: "kube-root-ca.crt", items: [{key: "ca.crt", path: "ca.crt"}]}},
									{downwardAPI: items: [{path: "namespace", fieldRef: fieldPath: "metadata.namespace"}]},
								]},
							]
						}).out
					}
				}
				volumeClaimTemplates: [{
					metadata: name: "data"
					spec: {
						accessModes: ["ReadWriteOnce"]
						resources: requests: storage: "1Gi"
					}
				}]
			}
		},
		// Agents in the cell clusters reach the server API on node port 30081. Local traffic policy keeps the
		// client address, so the NetworkPolicy can match the agent node addresses. Without live cells the
		// Service has the type ClusterIP, and only the local plane workloads use it.
		corev1.#Service & {
			apiVersion: "v1"
			kind:       "Service"
			metadata: {
				name:      "spire-server"
				namespace: _namespace
				labels: "app.kubernetes.io/name": "spire-server"
			}
			spec: {
				if hasLive {
					type:                  "NodePort"
					externalTrafficPolicy: "Local"
				}
				if !hasLive {type: "ClusterIP"}
				selector: "app.kubernetes.io/name": "spire-server"
				ports: [{
					name:       "grpc"
					port:       8081
					targetPort: [if hasLive {"gate"}, "grpc"][0]
					if hasLive {nodePort: 30081}
				}]
			}
		},
		_policy & {
			metadata: name: "default-deny"
			spec: {podSelector: {}, policyTypes: ["Ingress", "Egress"]}
		},
		// Flow N8: the SPIRE agent sidecar of each local plane workload reaches the server API. In a cluster
		// with role cp, envd prints this rule as a harness plane policy instead.
		if psat && cluster.role != "cp" {
			_policy & {
				metadata: name: "spire-server-workloads"
				spec: {
					podSelector: matchLabels: "app.kubernetes.io/name": "spire-server"
					policyTypes: ["Ingress"]
					ingress:     [{from: peers, ports: [{protocol: "TCP", port: apiPort}]}]
				}
			}
		},
		// Flow N15: the collector of the cluster scrapes the metrics port, and no other pod reaches it.
		_policy & {
			metadata: name: "spire-server-metrics"
			spec: {
				podSelector: matchLabels: "app.kubernetes.io/name": "spire-server"
				policyTypes: ["Ingress"]
				ingress:     [{from: [_collectorPeer], ports: [{protocol: "TCP", port: 9988}]}]
			}
		},
		// Container agent-ban sends OTLP to the collector (flow N11) and resolves its name through the cluster
		// DNS. The policy stays only with the ban container, so only with a live cell.
		if hasLive {
			_policy & {
				metadata: name: "spire-server-otlp"
				spec: {
					podSelector: matchLabels: "app.kubernetes.io/name": "spire-server"
					policyTypes: ["Egress"]
					egress: [
						{to: [_collectorPeer], ports: [{protocol: "TCP", port: 4317}]},
						{
							to: [
								{
									namespaceSelector: matchLabels: "kubernetes.io/metadata.name": "kube-system"
									podSelector: matchLabels: "k8s-app":                           "kube-dns"
								},
								{ipBlock: cidr: "\(f.DNS_SERVICE_IP & schema.#IPv4)/32"},
							]
							ports: [{protocol: "UDP", port: 53}, {protocol: "TCP", port: 53}]
						},
					]
				}
			}
		},
		// Flow N9: the k8s_psat plugin reaches the API server for TokenReview and the pod and node reads.
		if psat {
			_policy & {
				metadata: name: "spire-server-api"
				spec: {
					podSelector: matchLabels: "app.kubernetes.io/name": "spire-server"
					policyTypes: ["Egress"]
					egress: [
						{
							to:    [for ip in strings.Fields(f.API_SERVER_IPS) {ipBlock: cidr: "\(ip & schema.#IPv4)/32"}]
							ports: [{protocol: "TCP", port: strconv.Atoi(f.API_SERVER_PORT)}]
						},
						{
							to:    [{ipBlock: cidr: "\(f.API_SERVICE_IP & schema.#IPv4)/32"}]
							ports: [{protocol: "TCP", port: 443}]
						},
					]
				}
			}
		},
	], datastoreObjects, configMaps])
}

_policy: netv1.#NetworkPolicy & {
	apiVersion: "networking.k8s.io/v1"
	kind:       "NetworkPolicy"
	metadata: namespace: _namespace
}

// #section keeps or drops one "# section: <name>" ... "# end: <name>" block of server.conf.
#section: {
	in:   string
	name: string
	keep: bool
	out: [
		if keep {regexp.ReplaceAll("(?m)^ *# (section|end): \(name)\n", in, "")},
		regexp.ReplaceAll("(?ms)^ *# section: \(name)\n.*?^ *# end: \(name)\n", in, ""),
	][0]
}

// #replace replaces every occurrence of each pair in order, as the sed of render.sh does.
#replace: {
	in:    string
	pairs: [...[string, string]]
	_steps: [for i, p in pairs {
		let prev = [if i == 0 {in}, _steps[i-1]][0]
		strings.Replace(prev, p[0], p[1], -1)
	}]
	out: [if len(pairs) == 0 {in}, _steps[len(pairs)-1]][0]
}
