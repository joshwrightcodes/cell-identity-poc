// Package cellsystem is the cell-system component of the base cell: the in-cluster bundle store. Argo CD reads
// hydrated bundles from it, and the applier of the cluster writes them. Bundles live on a PersistentVolumeClaim
// from the default StorageClass, so they survive a pod restart.
//
// The registry listens on the loopback address of the pod only. Container store-proxy listens on port 5000, asks
// the TokenReview API who owns the bearer token of each request, and passes a read only for the repo server of
// Argo CD and a write only for the writer of the role. A cluster with no writer gets no --writer flag, so the
// proxy refuses every write. Only store-proxy gets an API token. The bootstrap publish reaches the registry
// through a port-forward to port 5001 of the pod.
package cellsystem

import (
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"

	"cell.poc.internal/config/cue/schema"
)

_namespace: "cell-system"
_restricted: {
	allowPrivilegeEscalation: false
	readOnlyRootFilesystem:   true
	capabilities: drop: ["ALL"]
}

// _writers is the account of the applier of each bundle role, as bundle_store_writer_of in
// components/lib/bundle-role.sh gives it. Role open has no writer.
_writers: {
	cell: "system:serviceaccount:cell-identity-system:celld"
	cp:   "system:serviceaccount:envd-system:envd"
}

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _
	facts:   _

	// The pinned image of cell-proxy, which hydrate put in for @CELL_PROXY_IMAGE@.
	facts: need: "cell-system": ["image/cell-proxy"]
	let proxyImage = facts.value["image/cell-proxy"]

	checks: {}

	let labels = {"app.kubernetes.io/name": "bundle-store"}

	objects: [
		corev1.#ServiceAccount & {
			apiVersion:                   "v1"
			kind:                         "ServiceAccount"
			metadata:                     {name: "bundle-store", namespace: _namespace}
			automountServiceAccountToken: false
		},
		// store-proxy asks the TokenReview API about each token, so its account needs that one right.
		rbacv1.#ClusterRoleBinding & {
			apiVersion: "rbac.authorization.k8s.io/v1"
			kind:       "ClusterRoleBinding"
			metadata: name: "bundle-store-auth-delegator"
			roleRef:  {apiGroup: "rbac.authorization.k8s.io", kind: "ClusterRole", name: "system:auth-delegator"}
			subjects: [{kind: "ServiceAccount", name: "bundle-store", namespace: _namespace}]
		},
		appsv1.#StatefulSet & {
			apiVersion: "apps/v1"
			kind:       "StatefulSet"
			metadata:   {name: "bundle-store", namespace: _namespace, "labels": labels}
			spec: {
				serviceName: "bundle-store"
				replicas:    1
				selector: matchLabels: labels
				template: {
					metadata: "labels": labels
					spec: {
						serviceAccountName:           "bundle-store"
						automountServiceAccountToken: false
						securityContext: {
							runAsNonRoot: true
							runAsUser:    65534
							runAsGroup:   65534
							fsGroup:      65534
							seccompProfile: type: "RuntimeDefault"
						}
						containers: [
							{
								name:  "bundle-store"
								image: "docker.io/library/registry:3.1.2@sha256:38907510915c3f1604c7e83d6ab602ab3020d092f73bdaed8696773693ff768c"
								env: [
									{name: "OTEL_SERVICE_NAME", value: "bundle-store"},
									{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: "http://otel-collector.observability-system.svc.cluster.local:4318"},
									{name: "REGISTRY_HTTP_ADDR", value: "127.0.0.1:5001"},
									{name: "REGISTRY_HTTP_DEBUG_ADDR", value: ""},
								]
								securityContext: _restricted
								resources:       {requests: {cpu: "50m", memory: "64Mi"}, limits: memory: "256Mi"}
								volumeMounts:    [{name: "data", mountPath: "/var/lib/registry"}]
							},
							{
								name:  "store-proxy"
								image: proxyImage
								args: [
									"token",
									"--listen=:5000",
									"--upstream=127.0.0.1:5001",
									"--audience=bundle-store",
									"--reader=system:serviceaccount:argocd:argocd-repo-server",
									if _writers[cluster.role] != _|_ {"--writer=\(_writers[cluster.role])"},
									"--health=:8080",
								]
								ports: [
									{name: "http", containerPort: 5000},
									{name: "health", containerPort: 8080},
								]
								env: [
									{name: "OTEL_SERVICE_NAME", value: "store-proxy"},
									{name: "OTEL_EXPORTER_OTLP_ENDPOINT", value: "http://otel-collector.observability-system.svc.cluster.local:4317"},
								]
								readinessProbe: {
									httpGet: {path: "/healthz", port: "health"}
									// The check of the proxy on the registry takes at most 2 s, so the probe waits longer.
									timeoutSeconds: 3
								}
								securityContext: _restricted
								resources:       {requests: {cpu: "5m", memory: "16Mi"}, limits: memory: "64Mi"}
								volumeMounts:    [{name: "api-token", mountPath: "/var/run/secrets/kubernetes.io/serviceaccount", readOnly: true}]
							},
						]
						volumes: [{name: "api-token", projected: sources: [
							{serviceAccountToken: {path: "token", expirationSeconds: 3600}},
							{configMap: {name: "kube-root-ca.crt", items: [{key: "ca.crt", path: "ca.crt"}]}},
							{downwardAPI: items: [{path: "namespace", fieldRef: fieldPath: "metadata.namespace"}]},
						]}]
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
		corev1.#Service & {
			apiVersion: "v1"
			kind:       "Service"
			metadata:   {name: "bundle-store", namespace: _namespace, "labels": labels}
			spec: {
				selector: labels
				ports:    [{name: "http", port: 5000, targetPort: "http"}]
			}
		},
	]
}
