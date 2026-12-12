// Package appsdemo is the apps-demo component of the base cell: the demo workloads that the checks use.
// echo is the server, and client may call it. intruder is in the mesh but has no permission. plaintext has
// no mesh proxy.
package appsdemo

import (
	"list"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"

	"cell.poc.internal/config/cue/schema"
)

_namespace: "apps-demo"
_curlImage: "docker.io/curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"

#Component: schema.#Render & {
	// The inputs of schema.#Render, declared so that the fields below can refer to them.
	cluster: _

	checks: {}

	// Each workload: its account, the pod user and the container. The curl clients only sleep, so a check can
	// exec into them.
	let sleeper = {
		name:    "curl"
		image:   _curlImage
		command: ["sleep", "100000000"]
	}
	workloads: [string]: {
		uid:       int | *100
		gid:       int | *101
		mesh:      bool | *true
		container: {...}
	}
	workloads: {
		echo: {
			uid: 65534
			gid: 65534
			container: {
				name:  "echo"
				image: "registry.k8s.io/e2e-test-images/agnhost:2.61@sha256:101f3357d1ad890c3090e78ea6c6a47dc5137cbe19836796e13d5dcb2b84d2e6"
				args:  ["netexec", "--http-port=8080"]
				ports: [{name: "http", containerPort: 8080}]
			}
		}
		client: container:   sleeper
		intruder: container: sleeper
		plaintext: {
			mesh:      false
			container: sleeper
		}
	}

	objects: list.Concat([
		[for wname, _ in workloads {
			corev1.#ServiceAccount & {
				apiVersion: "v1"
				kind:       "ServiceAccount"
				metadata:   {name: wname, namespace: _namespace}
			}
		}],
		[for wname, w in workloads {
			appsv1.#Deployment & {
				apiVersion: "apps/v1"
				kind:       "Deployment"
				metadata:   {name: wname, namespace: _namespace}
				spec: {
					replicas: 1
					selector: matchLabels: app: wname
					template: {
						metadata: labels: {
							app: wname
							if !w.mesh {"sidecar.istio.io/inject": "false"}
						}
						spec: {
							serviceAccountName: wname
							securityContext: {
								runAsNonRoot: true
								runAsUser:    w.uid
								runAsGroup:   w.gid
								seccompProfile: type: "RuntimeDefault"
							}
							containers: [w.container & {
								securityContext: {
									allowPrivilegeEscalation: false
									readOnlyRootFilesystem:   true
									capabilities: drop: ["ALL"]
								}
								resources: requests: {cpu: "10m", memory: "16Mi"}
							}]
						}
					}
				}
			}
		}],
		[
			corev1.#Service & {
				apiVersion: "v1"
				kind:       "Service"
				metadata:   {name: "echo", namespace: _namespace}
				spec: {
					selector: app: "echo"
					ports: [{name: "http", port: 80, targetPort: "http"}]
				}
			},
			// Only the client service account may call echo.
			{
				apiVersion: "security.istio.io/v1"
				kind:       "AuthorizationPolicy"
				metadata:   {name: "echo-allow-client", namespace: _namespace}
				spec: {
					selector: matchLabels: app: "echo"
					action: "ALLOW"
					rules:  [{from: [{source: principals: ["\(cluster.meshTrustDomain)/ns/\(_namespace)/sa/client"]}]}]
				}
			},
			// A Secret that the central view must never show. The e2e tests read it as the admin of the cell, and
			// check that no central object holds the marker. The value is a test marker, not a credential.
			corev1.#Secret & {
				apiVersion: "v1"
				kind:       "Secret"
				metadata:   {name: "view-canary", namespace: _namespace}
				type:       "Opaque"
				stringData: marker: "canary-5f6bf0988bf835e13923e52e"
			},
		],
	])
}
