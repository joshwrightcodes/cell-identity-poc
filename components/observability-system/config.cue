package observabilitysystem

import (
	"regexp"
	"strings"
)

// The collector config, as text. The pod annotation is the SHA-256 of this text, as render.sh computed it, so the
// text keeps the bytes of render.sh. The config has these parts:
//   - receivers: OTLP on 4317 (gRPC) and 4318 (HTTP, for the bundle store only), the prometheus receiver with the
//     jobs of this cluster, and k8s_objects for the Kubernetes events.
//   - processors: memory_limiter, the transform processors that strip every form of the source attributes at
//     every level that the processor reaches, and the resource processor that sets the values of this cluster. A
//     form is the key with any of . _ - as separator, in any case, with separators at the ends. Span links and
//     exemplars are not reachable. transform/otlp also strips source_cluster and destination_cluster.
//     transform/scrape keeps them, because Envoy sets them from the cluster name of Istio, and the gateway checks
//     them again. Management also drops the spoof alarm counter of a gateway that a sender forges.
//   - one exporter, otlp_grpc, with the limits that the gateway needs: a timeout of 15 s, no end to the retries,
//     client keepalive, 4 consumers, and requests of at most _exportBytesCap bytes. Management exports to the
//     store, and every other cluster exports to its uplink.
//   - the own metrics of the collector go as OTLP to its own port 4317.

// The gateway refuses 3,670,016 bytes after its attribute reset, which can add 400 bytes for each resource, so a
// request stays below _exportBytesCap. The gateway also refuses a request of more than 1,024 resources, with
// ResourceExhausted and no RetryInfo, and the OTLP exporter then drops the whole batch as a permanent error. The
// batcher appends the resources of merged requests and bounds bytes only. So the byte bound is also the resource
// bound: every resource carries at least the attributes that the resource processor sets, and a batch of at most
// _resourceBudget times that size holds at most _resourceBudget resources. A record larger than the bound is
// dropped by the batcher, with a log line.
_exportBytesCap: 3000000
_resourceBudget: 1000
_receiveMaxMiB:  3

// The exporter has one queue for each signal, and the three queues share the volume of 2 GiB. Each holds at most
// 384 MiB, so together they stay below 1.5 GiB. The rest is room for the file storage to grow between two
// compactions.
_queueMaxBytes: 402653184

// _sep is any character outside [A-Za-z0-9], a non-ASCII rune included. Prometheus turns each such character into
// an underscore, so any run of them is a separator.
_sep: "[^A-Za-z0-9]"

// #ci spells each letter of a word as an ASCII class, so a pattern needs no (?i). Go folds case inside a class
// under (?i), which takes U+212A and U+017F out of a negated class, and Prometheus maps both to an underscore.
#ci: {
	#w: string
	out: strings.Join([for ch in strings.Split(#w, "") {
		[if regexp.Match("^[A-Za-z]$", ch) {"[\(strings.ToLower(ch))\(strings.ToUpper(ch))]"}, ch][0]
	}], "")
}

// #words joins words with a run of separators.
#words: {
	#in: [...string]
	out: strings.Join([for w in #in {(#ci & {#w: w}).out}], _sep+"+")
}

// The four source attributes and the two Istio labels, in every flattened form.
_srcForms: strings.Join([
	(#words & {#in: ["k8s", "cluster", "name"]}).out,
	(#words & {#in: ["platform", "plane"]}).out,
	(#words & {#in: ["platform", "cell"]}).out,
	(#words & {#in: ["deployment", "environment", "name"]}).out,
], "|")
_reAll:    "^\(_sep)*(\(_srcForms)|\((#words & {#in: ["source", "cluster"]}).out)|\((#words & {#in: ["destination", "cluster"]}).out))\(_sep)*$"
_reSource: "^\(_sep)*(\(_srcForms))\(_sep)*$"

// The gateway counter that raises the spoof alarm. The filter reads the name and the unit joined by an underscore,
// because Prometheus builds the series cellproxy_gateway_attribute_overwrites_total from the name, the unit and
// _total.
_reAlarm: "^\((#words & {#in: ["cellproxy", "gateway", "attribute", "overwrites"]}).out)(\(_sep)+\((#ci & {#w: "total"}).out))*\(_sep)*$"

// #strip prints one statement list for each of the given contexts.
#strip: {
	#re:       string
	#contexts: [...string]
	out: strings.Join([for ctx in #contexts {"""
		      - context: \(ctx)
		        statements: [ 'delete_matching_keys(attributes, "\(#re)")' ]
		"""}], "\n")
}

// _podLabels copies pod and namespace into the labels of each data point, and drops pods that do not run.
_podLabels: """
	            - source_labels: [__meta_kubernetes_pod_phase]
	              regex: Pending|Succeeded|Failed|Unknown
	              action: drop
	            - source_labels: [__meta_kubernetes_pod_name]
	              target_label: pod
	            - source_labels: [__meta_kubernetes_namespace]
	              target_label: namespace
	"""

// The collector reads $$ as one $ in its config, and the Prometheus relabeling then sees ${1}.
_d: "$$"

// #scrapeHead starts a job over the pods of the namespaces.
#scrapeHead: {
	#name: string

	// The metrics path, or "" for the default.
	#path:       *"" | string
	#namespaces: [...string]
	out: strings.Join([
		"        - job_name: \(#name)",
		"          scrape_interval: 30s",
		if #path != "" {"          metrics_path: \(#path)"},
		"          kubernetes_sd_configs:",
		"            - role: pod",
		"              namespaces:",
		"                names: [\(strings.Join(#namespaces, ", "))]",
		"          relabel_configs:",
	], "\n")
}

// #addressRule keeps the pods whose app label and container match, and scrapes the pod address on the port.
#addressRule: {
	#match: string
	#port:  int
	out: """
		            - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name, __meta_kubernetes_pod_container_name]
		              regex: \(#match)
		              action: keep
		            - source_labels: [__meta_kubernetes_pod_ip]
		              regex: (.+)
		              replacement: \(_d)1:\(#port)
		              target_label: __address__
		"""
}

// #ScrapeJobs is the scrape config of the prometheus receiver, for the jobs that hasJob names.
#ScrapeJobs: {
	hasJob: [string]: bool
	// The namespaces whose Envoy metrics the collector scrapes.
	meshNamespaces: [...string]
	out: strings.Join([
		// Envoy of every pod with an istio-proxy container. The sidecar is an init container or a regular one.
		(#scrapeHead & {#name: "envoy", #path: "/stats/prometheus", #namespaces: meshNamespaces}).out,
		"""
			            - source_labels: [__meta_kubernetes_pod_container_name, __meta_kubernetes_pod_container_port_number]
			              regex: istio-proxy;15090
			              action: keep
			""",
		_podLabels,
		// The certificate expiry of the proxy lives on 15020 only. The port is not declared on the container, so the
		// job starts from the declared port 15090 and rewrites the address. The keep filter leaves one series for
		// each pod.
		(#scrapeHead & {#name: "istio-agent", #path: "/stats/prometheus", #namespaces: meshNamespaces}).out,
		"""
			            - source_labels: [__meta_kubernetes_pod_container_name, __meta_kubernetes_pod_container_port_number]
			              regex: istio-proxy;15090
			              action: keep
			            - source_labels: [__meta_kubernetes_pod_ip]
			              regex: (.+)
			              replacement: \(_d)1:15020
			              target_label: __address__
			""",
		_podLabels,
		"""
			          metric_relabel_configs:
			            - source_labels: [__name__, resource_name]
			              regex: istio_agent_cert_expiry_seconds;default
			              action: keep
			""",
		(#scrapeHead & {#name: "istiod", #namespaces: ["istio-system"]}).out,
		"""
			            - source_labels: [__meta_kubernetes_pod_label_app, __meta_kubernetes_pod_container_name]
			              regex: istiod;discovery
			              action: keep
			            - source_labels: [__meta_kubernetes_pod_ip]
			              regex: (.+)
			              replacement: \(_d)1:15014
			              target_label: __address__
			""",
		_podLabels,
		(#scrapeHead & {#name: "argocd", #namespaces: ["argocd", if hasJob["argocd-central"] {"central-view-system"}]}).out,
		"""
			            - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name]
			              regex: argocd-application-controller|argocd-repo-server|argocd-server
			              action: keep
			            - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name, __meta_kubernetes_pod_ip]
			              regex: argocd-application-controller;(.+)
			              replacement: \(_d)1:8082
			              target_label: __address__
			            - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name, __meta_kubernetes_pod_ip]
			              regex: argocd-repo-server;(.+)
			              replacement: \(_d)1:8084
			              target_label: __address__
			            - source_labels: [__meta_kubernetes_pod_label_app_kubernetes_io_name, __meta_kubernetes_pod_ip]
			              regex: argocd-server;(.+)
			              replacement: \(_d)1:8083
			              target_label: __address__
			""",
		_podLabels,
		for j in [
			{name: "argocd-agent", namespace: "argocd", port: 8181},
			{name: "argocd-agent-principal", namespace: "central-view-system", port: 8000},
			{name: "spire-server", namespace: "spire-system", port: 9988},
		] if hasJob[j.name] {
			strings.Join([
				(#scrapeHead & {#name: j.name, #namespaces: [j.namespace]}).out,
				(#addressRule & {#match: "\(j.name);\(j.name)", #port: j.port}).out,
				_podLabels,
			], "\n")
		},
	], "\n")
}

// #Config is the text of config.yaml.
#Config: {
	in: {
		scrapeJobs: string
		// alarm drops the spoof alarm counter, in management only.
		alarm:      bool
		attributes: [...{key: string, value: string}]
		endpoint:   string
		minSize:    int
		maxSize:    int
	}
	// Outside management the line of the alarm filter stays empty, as in render.sh.
	let alarmFilter = [if in.alarm {"""
		  filter/alarm:
		    error_mode: propagate
		    metrics:
		      metric:
		        - 'IsMatch(name, "\(_reAlarm)")'
		        - 'IsMatch(Concat([name, "_", unit], ""), "\(_reAlarm)")'
		"""}, ""][0]
	let alarmStep = [if in.alarm {"filter/alarm, "}, ""][0]
	let resourceAttributes = strings.Join([for a in in.attributes {"""
		      - key: \(a.key)
		        value: \(a.value)
		        action: upsert
		"""}], "\n")

	text: """
		extensions:
		  file_storage:
		    directory: /var/lib/otelcol/queue
		    create_directory: true
		    timeout: 10s
		    compaction:
		      directory: /var/lib/otelcol/compaction
		      on_start: true
		      on_rebound: true
		      rebound_needed_threshold_mib: 100
		      rebound_trigger_threshold_mib: 10
		receivers:
		  otlp:
		    protocols:
		      grpc:
		        endpoint: 0.0.0.0:4317
		        max_recv_msg_size_mib: \(_receiveMaxMiB)
		      http:
		        endpoint: 0.0.0.0:4318
		  prometheus:
		    config:
		      scrape_configs:
		\(in.scrapeJobs)
		  k8s_objects:
		    auth_type: serviceAccount
		    objects:
		      - name: events
		        group: events.k8s.io
		        mode: watch
		processors:
		  memory_limiter:
		    check_interval: 1s
		    limit_mib: 512
		    spike_limit_mib: 128
		  transform/otlp:
		    error_mode: propagate
		    trace_statements:
		\((#strip & {#re: _reAll, #contexts: ["resource", "scope", "span", "spanevent"]}).out)
		    metric_statements:
		\((#strip & {#re: _reAll, #contexts: ["resource", "scope", "datapoint"]}).out)
		    log_statements:
		\((#strip & {#re: _reAll, #contexts: ["resource", "scope", "log"]}).out)
		  transform/scrape:
		    error_mode: propagate
		    metric_statements:
		\((#strip & {#re: _reSource, #contexts: ["resource", "scope", "datapoint"]}).out)
		\(alarmFilter)
		  resource:
		    attributes:
		\(resourceAttributes)
		exporters:
		  otlp_grpc:
		    endpoint: \(in.endpoint)
		    tls:
		      insecure: true
		    timeout: 15s
		    keepalive:
		      time: 30s
		      timeout: 10s
		      permit_without_stream: true
		    retry_on_failure:
		      enabled: true
		      initial_interval: 5s
		      max_interval: 30s
		      max_elapsed_time: 0
		    sending_queue:
		      enabled: true
		      num_consumers: 4
		      queue_size: \(_queueMaxBytes)
		      sizer: bytes
		      storage: file_storage
		      batch:
		        flush_timeout: 5s
		        min_size: \(in.minSize)
		        max_size: \(in.maxSize)
		        sizer: bytes
		service:
		  extensions: [file_storage]
		  telemetry:
		    logs:
		      encoding: json
		    metrics:
		      level: normal
		      readers:
		        - periodic:
		            interval: 30000
		            exporter:
		              otlp:
		                protocol: grpc
		                endpoint: http://127.0.0.1:4317
		  pipelines:
		    traces:
		      receivers: [otlp]
		      processors: [memory_limiter, transform/otlp, resource]
		      exporters: [otlp_grpc]
		    logs:
		      receivers: [otlp, k8s_objects]
		      processors: [memory_limiter, transform/otlp, resource]
		      exporters: [otlp_grpc]
		    metrics:
		      receivers: [otlp]
		      processors: [memory_limiter, \(alarmStep)transform/otlp, resource]
		      exporters: [otlp_grpc]
		    metrics/scrape:
		      receivers: [prometheus]
		      processors: [memory_limiter, \(alarmStep)transform/scrape, resource]
		      exporters: [otlp_grpc]
		"""
}
