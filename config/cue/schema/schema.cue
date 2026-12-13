// Package schema types the cluster settings that cells/*.env hold today, and the parts that every
// layer shares: components, sets and facts.
package schema

import (
	"list"
	"net"
	"strings"
	"time"
)

#DNSLabel:    =~"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$" & strings.MaxRunes(63)
#TrustDomain: =~"^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$"

// A lifetime of the form <n>s, <n>m or <n>h, as SPIRE takes it.
#Duration: =~"^[1-9][0-9]*[smh]$"
#Port:     int & >0 & <=65535
#NodePort: int & >=30000 & <=32767
#IPv4:     net.IPv4 & string
#CIDR:     net.IPCIDR & string

// The bundle role decides which signed sets a cluster accepts (internal/bundle/allow.json).
#Role: "cell" | "cp" | "open"

// The set names of harness/topology.yaml.
#SetName: "base-cell" | "external-secrets" | "spire-server" | "relay-system" | "observability-store" |
	"cell-identity" | "argocd-agent" | "mesh-view" | "otel-uplink" | "telemetry-uplink" | "cell-controller" |
	"envd" | "cell-gateway" | "mgmt-plane" | "central-view" | "telemetry-gateway" | "mesh-view-hub" | "admission"

// #Common holds the settings of cells/common.env.
#Common: {
	env:             =~"^[a-z0-9][a-z0-9-]{0,30}$"
	argocdVersion:   =~"^v[0-9]+\\.[0-9]+\\.[0-9]+$"
	istioVersion:    =~"^[0-9]+\\.[0-9]+\\.[0-9]+$"
	hostsvcPort:     #Port
	argocdAgent:     {version: string, image: =~"@sha256:[0-9a-f]{64}$", manifestsSHA256: =~"^[0-9a-f]{64}$"}
	externalSecrets: {version: string, chartSHA256: =~"^[0-9a-f]{64}$"}
	kiali:           {version: string, image: =~"@sha256:[0-9a-f]{64}$", chartSHA256: =~"^[0-9a-f]{64}$"}
}

// #Subject is one entry of SPIRE_CELL_SUBJECTS: <namespace>/<service account>=<role>.
#Subject: {
	namespace:      #DNSLabel
	serviceAccount: #DNSLabel
	// agents is the path of the node aliases, so no role may take it.
	role: #DNSLabel & !~"^agents(-|$)"
}

// #LocalWorkload is one entry of SPIRE_LOCAL_WORKLOADS: <spiffe path>=<namespace>/<service account>.
#LocalWorkload: {
	// spire, cell and agents are reserved for agents and cells.
	path:           =~"^[a-z0-9-]+(/[a-z0-9-]+)*$" & !~"^(spire|cell|agents)(/|$)"
	namespace:      #DNSLabel
	serviceAccount: #DNSLabel
}

// #Spire holds the settings of the SPIRE server of a cluster (SPIRE_*).
#Spire: {
	trustDomain: #TrustDomain
	svidTTL:     #Duration
	caTTL:       #Duration | *"24h"
	upstream:    *"none" | "disk"
	// The servers of the cluster share one PostgreSQL, or one server keeps SQLite on its data volume.
	datastore:      *"sqlite3" | "postgres"
	replicas:       int & >=1 & <=9 | *1
	agentCells:     [...#DNSLabel]
	cellSubjects:   [...#Subject]
	localWorkloads: [...#LocalWorkload]

	// The checks of components/spire-server/render.sh, named so that a failure says which rule broke.
	let svid = time.ParseDuration(svidTTL)
	let ca = time.ParseDuration(caTTL)
	_rules: {
		svidAtLeastOneMinute:     true & svid >= 60*time.Second
		svidAtMostCAOverSix:      true & svid*6 <= ca
		caCoversDefaultJWTSVID:   true & 300*time.Second*6 <= ca
		cellsAndSubjectsTogether: true & ((len(agentCells) > 0) == (len(cellSubjects) > 0))
		// The init container stage stages the password with the intermediate.
		postgresNeedsUpstream: true & (datastore == "sqlite3" || upstream == "disk")
		// SQLite serves one server only.
		replicasNeedPostgres:  true & (replicas == 1 || datastore == "postgres")
		someAgentCanAttest:    true & (len(agentCells) > 0 || len(localWorkloads) > 0)
		uniqueSubjectRoles:    true & list.UniqueItems([for s in cellSubjects {s.role}])
		uniqueSubjectAccounts: true & list.UniqueItems([for s in cellSubjects {s.namespace + "/" + s.serviceAccount}])
		uniqueWorkloadPaths:   true & list.UniqueItems([for w in localWorkloads {strings.Replace(w.path, "/", "-", -1)}])
	}
}

// #Route is one relay route: <node port>:<container port>=<node port of RELAY_TARGET>.
#Route: {nodePort: #NodePort, containerPort: #Port, targetNodePort: #NodePort}

// #Collector holds COLLECTOR_*.
#Collector: {
	plane:    "cell" | "environment" | "management"
	senders:  [...#DNSLabel]
	jobs:     [...#DNSLabel]
	store?:   string
	cluster?: #DNSLabel
}

// #Cluster is one cluster: its topology entry, its settings and the role that its sets give it.
#Cluster: {
	name:          #DNSLabel
	podSubnet:     #CIDR
	serviceSubnet: #CIDR
	issuer:        "https://\(name).issuer.poc.internal"
	sets:          [...#SetName]

	// The role follows the sets, as bundle_role_of in components/lib/bundle-role.sh does.
	role: #Role
	role: [
		if list.Contains(sets, "cell-identity") {"cell"},
		if list.Contains(sets, "envd") {"cp"},
		"open",
	][0]

	// The rest only applies to a cluster with components.
	meshTrustDomain?: "\(name).mesh.poc.internal"
	bundleStorePort?: #Port
	spire?:           #Spire
	// A cell attests to the SPIRE server of this cluster.
	spireServerCluster?: #DNSLabel
	relay?: {
		target:          #DNSLabel
		viewRoutes:      [...#Route]
		telemetryRoutes: [...#Route]
	}
	// SECRET_STORE_NAMESPACES takes exactly one namespace.
	secretStoreNamespaces?:    [#DNSLabel]
	externalSecretsNamespace?: #DNSLabel
	collector?:                #Collector
	view?: {
		cells:        [...#DNSLabel]
		controlPlane: #DNSLabel
		meshCells: [#DNSLabel]: #Port
		meshNamespaces: [...#DNSLabel]
	}
}

// #Component is one bundle of a set: the name, the sync wave and the destination namespace of its
// Argo CD Application, and the extra Application fields of components/<name>/application.yaml.
#Component: {
	name:      #DNSLabel
	wave:      int
	namespace: #DNSLabel
	ignoreDifferences?: [...{
		group:              string
		kind:               string
		jqPathExpressions?: [...string]
		jsonPointers?:      [...string]
	}]
}

// #HarnessComponent is applied by the harness, outside Argo CD.
#HarnessComponent: {
	name:      #DNSLabel
	namespace: #DNSLabel
	// late renders read the live SPIRE server of the cluster itself, so they render after the waves.
	late: bool | *false
}

// #Facts is how a render reads live state. A component asks for facts by name in need, under a label
// of its own. The host (internal/render) fetches every concrete name, fills value, and evaluates again,
// until no new name appears. A need that depends on another fact stays incomplete until that fact
// arrives, so a label holds one stage: a need that reads a fact goes under a label of its own.
#Facts: {
	need: [string]:  [...string]
	value: [string]: _
}
