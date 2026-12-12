package shop

import "cell.poc.internal/config/cue/app"

App: app.#App & {
	placement: roles: ["cell"]
	workloads: {
		web: {
			image: "registry.example/shop/web@sha256:1111111111111111111111111111111111111111111111111111111111111111"
			port:  8080
			callers: ["edge-proxy/proxy"]
		}
		api: {
			image: "registry.example/shop/api@sha256:2222222222222222222222222222222222222222222222222222222222222222"
			port:  9090
			callers: ["web"]
			readyPath: "/healthz"
			env: {LOG_LEVEL: "info"}
			tmp: true
		}
	}
}
