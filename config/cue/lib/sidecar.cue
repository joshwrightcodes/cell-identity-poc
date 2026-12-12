@extern(embed)

package lib

import (
	"list"
	"strconv"
	"strings"

	"cell.poc.internal/config/cue/schema"
)

// The agent configurations. They are copies of components/lib/spire-agent-*.conf, which spire-sidecar.sh still
// reads: an embed cannot reach that directory. The parity test of each component with a sidecar keeps them equal.
_agentConf: {
	cluster_jwt: _ @embed(file="spire-agent-cluster-jwt.conf", type=text)
	k8s_psat:    _ @embed(file="spire-agent-k8s-psat.conf", type=text)
}

_spireAgentImage: "ghcr.io/spiffe/spire-agent:1.15.5@sha256:3652c732b0f0d36f4dd78394230a1b1cd0ddcc29548a46c67a996b1a78c14481"

// #SpireSidecar adds a SPIRE agent sidecar to one Deployment or StatefulSet, as spire_sidecar in
// components/lib/spire-sidecar.sh does. The workload gets:
//   - shareProcessNamespace: true, so the unix workload attestor reads the uid of each caller from /proc of the
//     agent container.
//   - the spire-agent container first, as user 1000 with no capabilities. It runs as another user than each
//     workload entry selects, so no entry matches the agent process.
//   - memory volumes for the agent data and the Workload API socket, the config and the trust bundle, and a
//     projected token that only the agent container mounts.
//   - the annotation cell.poc.internal/config-checksum on the pod template, over the two ConfigMaps. SPIRE reads
//     its config and the trust bundle only at start, so a change restarts the pod.
//   - cluster_jwt only: the init container that installs the plugin from the cluster-jwt-agent image, and the
//     downward API variables that the plugin reads.
// Each container that needs an SVID mounts the socket volume at /run/spire/agent itself. Each container of the
// workload sets a runAsUser other than 0 and 1000, directly or in the pod.
//
// Inputs:
//   - workload: the Deployment or StatefulSet, with metadata.namespace and spec.template.spec.serviceAccountName.
//   - name: the workload name of the helper, which names the ConfigMaps and the Role (often metadata.name).
//   - mode: "cluster_jwt" (an agent in a cell, which attests to the server of the environment control plane) or
//     "k8s_psat" (an agent in a plane, which attests to the server of its own cluster).
//   - server: {address, port}. #LocalSpireServer for k8s_psat; the node address and #SpireNodePort for cluster_jwt.
//   - trustDomain, and bundle: the PEM roots of that trust domain (#PeerRoot.pem).
//   - cluster_jwt: cell, the cell name, and env, the environment (common.env). k8s_psat: cluster, the cluster name
//     in the k8s_psat config of the server.
//   - values: facts.value (cluster_jwt reads the plugin image and its checksum).
//   - optional: agentConfigMap (default spire-agent-<name>), bundleConfigMap (default spire-trust-bundle-<name>),
//     socketVolume (default spire-agent-socket).
//
// Outputs:
//   - need: the facts to fetch (cluster_jwt: image and binary-sha256 of cluster-jwt-agent; k8s_psat: none).
//   - checks: the refusals of spire_sidecar. Put them under the checks of the component.
//   - out: the workload with the sidecar.
//   - objects: out, then (cluster_jwt) Role and RoleBinding <name>-token, which let the agent request tokens for the
//     ServiceAccount of the workload only, then the ConfigMaps with agent.conf and bundle.crt.
//
//	let sc = lib.#SpireSidecar & {
//		workload: _deployment, name: "otel-uplink", mode: "k8s_psat", server: lib.#LocalSpireServer,
//		trustDomain: s.trustDomain, bundle: ownRoot.pem, cluster: cluster.name, values: facts.value,
//	}
#SpireSidecar: {
	workload:    {...}
	name:        schema.#DNSLabel
	mode:        "cluster_jwt" | "k8s_psat"
	server:      {address: =~"^[a-z0-9.-]+$", port: schema.#Port}
	trustDomain: schema.#TrustDomain
	bundle:      string
	values:      {...}
	cell?:       string & !=""
	env?:        =~"^[a-z0-9][a-z0-9-]{0,30}$"
	cluster?:    =~"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
	// A mode without its inputs stays incomplete, so the render stops.
	if mode == "cluster_jwt" {
		cell: _
		env:  _
	}
	if mode == "k8s_psat" {
		cluster: _
	}
	agentConfigMap:  schema.#DNSLabel | *"spire-agent-\(name)"
	bundleConfigMap: schema.#DNSLabel | *"spire-trust-bundle-\(name)"
	socketVolume:    schema.#DNSLabel | *"spire-agent-socket"

	let jwt = mode == "cluster_jwt"
	let plugin = #Image & {repo: "cluster-jwt-agent", binary: true, "values": values}
	need: [if jwt for n in plugin.need {n}]

	let ns = (#Get & {in: workload.metadata, key: "namespace", default: ""}).out
	let tmpl = workload.spec.template
	let pod = tmpl.spec
	let sa = (#Get & {in: pod, key: "serviceAccountName", default: ""}).out
	let mainContainers = pod.containers
	let workloadInit = (#Get & {in: pod, key: "initContainers", default: []}).out
	let workloadVolumes = (#Get & {in: pod, key: "volumes", default: []}).out

	// The volume and container names of the sidecar must be free in the workload.
	let tokenVolume = [if jwt {"api-token"}, "agent-token"][0]
	let own = list.Concat([
		["agent-config", "trust-bundle", "data", socketVolume, "spire-agent"],
		[if jwt for n in ["plugins", "tmp", "install-agent-plugin"] {n}],
		[tokenVolume],
	])
	let taken = list.Concat([
		[for v in workloadVolumes {v.name}],
		[for c in (#Get & {in: workload.spec, key: "volumeClaimTemplates", default: []}).out {c.metadata.name}],
		[for c in workloadInit {c.name}],
		[for c in mainContainers {c.name}],
	])
	let userOf = {
		#in:      {...}
		#default: _
		out:      (#Get & {in: (#Get & {in: #in, key: "securityContext", default: {}}).out, key: "runAsUser", default: #default}).out
	}
	let podUser = (userOf & {#in: pod, #default: null}).out
	let users = {for c in list.Concat([workloadInit, mainContainers]) {
		(c.name): (userOf & {#in: c, #default: podUser}).out
	}}

	checks: {
		"spire_sidecar \(name): the input is one Deployment or StatefulSet":             true & list.Contains(["Deployment", "StatefulSet"], workload.kind)
		"spire_sidecar \(name): the workload sets a namespace and a serviceAccountName": true & ns != "" && sa != ""
		"spire_sidecar \(name): SPIRE_SIDECAR_BUNDLE holds a PEM certificate":           true & (bundle =~ "-----BEGIN CERTIFICATE-----")
		for n in own {
			"spire_sidecar \(name): the workload has no volume or container named \(n)": true & !list.Contains(taken, n)
		}
		"spire_sidecar \(name): a container mounts \(socketVolume), so it can reach the Workload API": true & list.Contains(
			[for c in mainContainers for m in (#Get & {in: c, key: "volumeMounts", default: []}).out {m.name}], socketVolume,
		)
		// The pod shares one process namespace. A container that runs as the agent user could read the agent key and
		// token through /proc, and one with no fixed user runs as the image default.
		for c, uid in users {
			"spire_sidecar \(name): container \(c) sets a runAsUser other than 0 and the agent user 1000": true & uid != null && uid != 0 && uid != 1000
		}
	}

	// A command substitution read the config in spire-sidecar.sh, so it ends without a newline.
	// The cluster_jwt config names @CELL_NAME@ in a comment, which hydrate replaced.
	agentConf: strings.TrimRight((#Replace & {in: _agentConf[mode], pairs: list.Concat([[
		["@SPIRE_WORKLOAD@", name],
		["@SPIRE_TRUST_DOMAIN@", trustDomain],
		["@SPIRE_SERVER_ADDRESS@", server.address],
		["@SPIRE_SERVER_PORT@", strconv.FormatInt(server.port, 10)],
		["@SPIRE_AGENT_PLUGIN_CHECKSUM@", [if jwt {plugin.sha256}, ""][0]],
		["@SPIRE_CELL@", [if jwt {cell}, ""][0]],
		["@SPIRE_CLUSTER@", [if !jwt {cluster}, ""][0]],
		["@POC_ENV@", [if jwt {env}, ""][0]],
	], [if jwt {["@CELL_NAME@", cell]}]])}).out, "\n")

	let configMaps = [
		{
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata:   {name: agentConfigMap, namespace: ns}
			data: "agent.conf": agentConf
		},
		{
			apiVersion: "v1"
			kind:       "ConfigMap"
			metadata:   {name: bundleConfigMap, namespace: ns}
			data: "bundle.crt": bundle
		},
	]

	// The agent image runs as root by default. The sidecar runs as user 1000. The image has no shell, so the probes
	// run the agent binary against the Workload API socket. The socket exists only after the attestation, so the
	// startup probe gives an agent that attests 120 s, for example after an island heals, before the liveness and
	// readiness probes run.
	let healthcheck = ["/opt/spire/bin/spire-agent", "healthcheck", "-socketPath", "/run/spire/agent/agent.sock"]
	let agent = {
		name:  "spire-agent"
		image: _spireAgentImage
		args:  ["-config", "/run/spire/config/agent.conf"]
		startupProbe: {
			exec: command: healthcheck
			periodSeconds:    10
			timeoutSeconds:   5
			failureThreshold: 12
		}
		readinessProbe: {
			exec: command: healthcheck
			periodSeconds:  10
			timeoutSeconds: 5
		}
		livenessProbe: {
			exec: command: ["/opt/spire/bin/spire-agent", "healthcheck", "-shallow", "-socketPath", "/run/spire/agent/agent.sock"]
			initialDelaySeconds: 30
			periodSeconds:       30
			timeoutSeconds:      5
		}
		securityContext: {
			runAsUser:                1000
			runAsGroup:               1000
			allowPrivilegeEscalation: false
			readOnlyRootFilesystem:   true
			capabilities: drop: ["ALL"]
		}
		resources: {requests: {cpu: "20m", memory: "32Mi"}, limits: memory: "128Mi"}
		// The cluster_jwt plugin binds its token to this pod and names it in the TokenRequest.
		if jwt {
			env: [#PodIdentityEnv.podName, #PodIdentityEnv.podUID, #PodIdentityEnv.podNamespace, #PodIdentityEnv.serviceAccount]
		}
		volumeMounts: list.Concat([
			[
				{name: "agent-config", mountPath: "/run/spire/config", readOnly: true},
				{name: "trust-bundle", mountPath: "/run/spire/bundle", readOnly: true},
				{name: "data", mountPath: "/run/spire/data"},
				{name: socketVolume, mountPath: "/run/spire/agent"},
			],
			// go-plugin creates the plugin socket in the temporary directory. The token volume has the same files as
			// the automatic token mount, for the agent container only.
			[if jwt for m in [
				{name: "plugins", mountPath: "/run/spire/plugins", readOnly: true},
				{name: "tmp", mountPath: "/tmp"},
				{name: "api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true},
			] {m}],
			// The k8s_psat token has the audience that the server plugin checks.
			[if !jwt {name: "agent-token", mountPath: "/var/run/secrets/tokens", readOnly: true}],
		])
	}
	let agentVolumes = list.Concat([
		[
			{name: "agent-config", configMap: name: agentConfigMap},
			{name: "trust-bundle", configMap: name: bundleConfigMap},
			{name: "data", emptyDir: {medium: "Memory", sizeLimit: "1Mi"}},
			{name: socketVolume, emptyDir: {medium: "Memory", sizeLimit: "1Mi"}},
		],
		[if jwt for v in [
			{name: "plugins", emptyDir: sizeLimit: "128Mi"},
			{name: "tmp", emptyDir: {medium: "Memory", sizeLimit: "16Mi"}},
			{name: "api-token", projected: #ProjectedToken & {#expirationSeconds: 600}},
		] {v}],
		[if !jwt {name: "agent-token", projected: sources: [
			{serviceAccountToken: {path: "spire-agent", audience: "spire-server", expirationSeconds: 600}},
		]}],
	])

	// The plugin image copies its static binary into the shared plugin volume, read-only for every user. User 1001
	// matches neither the agent nor a workload entry.
	let install = {
		name:  "install-agent-plugin"
		image: plugin.ref
		args:  ["install", "/run/spire/plugins"]
		securityContext: {
			runAsUser:                1001
			runAsGroup:               1001
			allowPrivilegeEscalation: false
			readOnlyRootFilesystem:   true
			capabilities: drop: ["ALL"]
		}
		resources:    {requests: {cpu: "10m", memory: "16Mi"}, limits: memory: "64Mi"}
		volumeMounts: [{name: "plugins", mountPath: "/run/spire/plugins"}]
	}

	let podSpec = {
		for k, v in pod if !list.Contains(["containers", "volumes", "initContainers", "shareProcessNamespace"], k) {(k): v}
		shareProcessNamespace: true
		containers:            list.Concat([[agent], mainContainers])
		volumes:               list.Concat([workloadVolumes, agentVolumes])
		if jwt {initContainers: list.Concat([[install], workloadInit])}
		if !jwt && len(workloadInit) > 0 {initContainers: workloadInit}
	}
	out: {
		for k, v in workload if k != "spec" {(k): v}
		spec: {
			for k, v in workload.spec if k != "template" {(k): v}
			template: {
				for k, v in tmpl if k != "spec" {(k): v}
				metadata: annotations: "cell.poc.internal/config-checksum": "$checksum:\(ns)/\(agentConfigMap),\(ns)/\(bundleConfigMap)"
				spec: podSpec
			}
		}
	}

	objects: list.Concat([
		[out],
		[if jwt for o in [
			{
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "Role"
				metadata:   {"name": "\(name)-token", namespace: ns}
				rules:      [{apiGroups: [""], resources: ["serviceaccounts/token"], resourceNames: [sa], verbs: ["create"]}]
			},
			{
				apiVersion: "rbac.authorization.k8s.io/v1"
				kind:       "RoleBinding"
				metadata:   {"name": "\(name)-token", namespace: ns}
				roleRef:    {apiGroup: "rbac.authorization.k8s.io", kind: "Role", "name": "\(name)-token"}
				subjects:   [{kind: "ServiceAccount", name: sa, namespace: ns}]
			},
		] {o}],
		configMaps,
	])
}
