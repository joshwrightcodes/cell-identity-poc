package render

import (
	"strings"

	"cell.poc.internal/config/cue/clusters"
)

// env holds the settings of the target as cells/<target>.env writes them, and commonEnv those of
// cells/common.env. The scripts still read the env files; TestSettingsMatchEnv checks that each file holds exactly
// these values, so config/cue and the env files cannot drift. A setting at its default is not written, as the
// files leave it out.
env: {
	CELL_NAME: cluster.name
	if cluster.meshTrustDomain != _|_ {CELL_MESH_TRUST_DOMAIN: cluster.meshTrustDomain}
	if cluster.bundleStorePort != _|_ {CELL_BUNDLE_STORE_PORT: "\(cluster.bundleStorePort)"}
	if cluster.spireServerCluster != _|_ {SPIRE_SERVER_CLUSTER: cluster.spireServerCluster}
	if cluster.spire != _|_ {
		let s = cluster.spire
		SPIRE_TRUST_DOMAIN: s.trustDomain
		SPIRE_SVID_TTL:     s.svidTTL
		if s.caTTL != "24h" {SPIRE_CA_TTL: s.caTTL}
		if s.upstream != "none" {SPIRE_UPSTREAM: s.upstream}
		if len(s.agentCells) > 0 {SPIRE_AGENT_CELLS: strings.Join(s.agentCells, " ")}
		if len(s.cellSubjects) > 0 {
			SPIRE_CELL_SUBJECTS: strings.Join([for x in s.cellSubjects {"\(x.namespace)/\(x.serviceAccount)=\(x.role)"}], " ")
		}
		if len(s.localWorkloads) > 0 {
			SPIRE_LOCAL_WORKLOADS: strings.Join([for w in s.localWorkloads {"\(w.path)=\(w.namespace)/\(w.serviceAccount)"}], " ")
		}
	}
	if cluster.relay != _|_ {
		let route = {
			#in: _
			out: strings.Join([for r in #in {"\(r.nodePort):\(r.containerPort)=\(r.targetNodePort)"}], " ")
		}
		RELAY_TARGET:           cluster.relay.target
		RELAY_VIEW_ROUTES:      (route & {#in: cluster.relay.viewRoutes}).out
		RELAY_TELEMETRY_ROUTES: (route & {#in: cluster.relay.telemetryRoutes}).out
	}
	if cluster.secretStoreNamespaces != _|_ {SECRET_STORE_NAMESPACES: strings.Join(cluster.secretStoreNamespaces, " ")}
	if cluster.externalSecretsNamespace != _|_ {EXTERNAL_SECRETS_NAMESPACE: cluster.externalSecretsNamespace}
	if cluster.view != _|_ {
		VIEW_CELLS:           strings.Join(cluster.view.cells, " ")
		VIEW_CONTROL_PLANE:   cluster.view.controlPlane
		MESH_VIEW_CELLS:      strings.Join([for c, p in cluster.view.meshCells {"\(c)=\(p)"}], " ")
		MESH_VIEW_NAMESPACES: strings.Join(cluster.view.meshNamespaces, " ")
	}
	if cluster.collector != _|_ {
		let c = cluster.collector
		COLLECTOR_PLANE:   c.plane
		COLLECTOR_SENDERS: strings.Join(c.senders, " ")
		COLLECTOR_JOBS:    strings.Join(c.jobs, " ")
		if c.store != _|_ {COLLECTOR_STORE: c.store}
		if c.cluster != _|_ {COLLECTOR_CLUSTER: c.cluster}
	}
}

commonEnv: {
	let c = clusters.common
	POC_ENV:                       c.env
	ARGOCD_VERSION:                c.argocdVersion
	ARGOCD_AGENT_VERSION:          c.argocdAgent.version
	ARGOCD_AGENT_MANIFESTS_SHA256: c.argocdAgent.manifestsSHA256
	ARGOCD_AGENT_IMAGE:            c.argocdAgent.image
	ISTIO_VERSION:                 c.istioVersion
	EXTERNAL_SECRETS_VERSION:      c.externalSecrets.version
	EXTERNAL_SECRETS_CHART_SHA256: c.externalSecrets.chartSHA256
	KIALI_VERSION:                 c.kiali.version
	KIALI_CHART_SHA256:            c.kiali.chartSHA256
	KIALI_IMAGE:                   c.kiali.image
	HOSTSVC_PORT:                  "\(c.hostsvcPort)"
}
