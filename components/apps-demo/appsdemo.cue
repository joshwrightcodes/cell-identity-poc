// Package appsdemo is the apps-demo component of the base cell: the demo workloads that the checks use.
// echo is the server, and client may call it. intruder is in the mesh but has no permission. plaintext has
// no mesh proxy.
//
// It is a platform app of the standard in config/cue/app. The base set lists it, so it has no placement.
package appsdemo

import "cell.poc.internal/config/cue/app"

_curlImage: "docker.io/curlimages/curl:8.23.0@sha256:3fb7e13e5d179a845c97d78204f3f1064d1907037f26a3ebf91710571151fd93"

App: app.#App & {
	name:      "apps-demo"
	kind:      "platform"
	wave:      5
	egress:    true
	telemetry: true

	// The curl clients only sleep, so a check can exec into them.
	let small = {resources: requests: {cpu: "10m", memory: "16Mi"}}
	let sleeper = small & {
		image:         _curlImage
		containerName: "curl"
		command: ["sleep", "100000000"]
		uid: 100
		gid: 101
	}
	workloads: {
		echo: small & {
			image: "registry.k8s.io/e2e-test-images/agnhost:2.61@sha256:101f3357d1ad890c3090e78ea6c6a47dc5137cbe19836796e13d5dcb2b84d2e6"
			args: ["netexec", "--http-port=8080"]
			port: 8080
			// Only the client service account may call echo.
			callers: ["client"]
			uid: 65534
			gid: 65534
		}
		client:   sleeper
		intruder: sleeper
		plaintext: sleeper & {mesh: false}
	}

	objects: [
		// A Secret that the central view must never show. The e2e tests read it as the admin of the cell, and
		// check that no central object holds the marker. The value is a test marker, not a credential.
		{
			apiVersion: "v1"
			kind:       "Secret"
			metadata: name: "view-canary"
			type: "Opaque"
			stringData: marker: "canary-5f6bf0988bf835e13923e52e"
		},
	]
}

#Component: app.#Bundle & {#app: App}
