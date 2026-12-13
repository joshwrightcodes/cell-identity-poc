package dashboards

// refusalSource is one counter of refusals and the service that it names.
type refusalSource struct{ service, expr string }

func refusalSources() []refusalSource {
	inc := func(name string, matchers ...string) string {
		return "sum(" + Born(S(name, matchers...), rng) + ")"
	}
	return []refusalSource{
		{"approval checks", inc("bundle_approval_checks_total", clusterRe, `outcome="refused"`)},
		{"approver directory", inc("celld_approvers_refused_total", clusterRe)},
		{"cellgw", inc("cellgw_refusals_total", pinCP)},
		{"envd spec", inc("envd_spec_refusals_total", pinCP)},
		{"envd revocations", inc("envd_revocations_refused_total", pinCP)},
		{"cellctl", inc("cellctl_refusals_total", pinCP)},
		{"store proxy", inc("store_proxy_denials_total", clusterRe)},
		{"cell proxy tunnel", inc("cell_proxy_tunnel_refused_requests_total", clusterRe)},
		{"telemetry gateway", inc("cellproxy_gateway_exports_denied_total", pinMgmt)},
		{"key sets", inc("celld_keysets_refused_total", clusterRe)},
		{"epoch", inc("envd_epoch_refused_total", pinCP)},
		{"record frames", inc("cellgw_record_frames_refused_total", pinCP)},
		{"cluster_jwt", inc("cluster_jwt_attestations_total", pinCP, `result="refused"`)},
		{"relay", inc("relay_connections_total", pinCP, `result=~"overloaded|source_limit|upstream_write_failed"`)},
	}
}

func refusalsBoard() Dashboard {
	service := Variable{
		Name: "service", Label: "Service", Type: "query", Datasource: lokiDS, Query: "label_values(service_name)", Definition: "label_values(service_name)",
		Refresh: 1, Multi: true, IncludeAll: true, Sort: 1, Current: &Current{Text: "All", Value: "$__all"},
	}
	b := newBoard("refusals.json", "poc-refusals", "Refusals across the PoC", "24h", clusterVar("Cluster"), service)
	var targets []Target
	for _, r := range refusalSources() {
		targets = append(targets, event(instant(r.expr, r.service), false))
	}
	byService := barGauge("Refusals by service", "Refusals in the time range, one bar for each service. The variable Service filters the log table only.", 0, 0, 12, 10, "none", targets...)
	byService.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colWarning}
	b.add(byService)

	logs := newPanel("table", "Latest refusals", "Log lines of Loki that carry a reason. Lines with the reason library_log are debug lines and stay out.", 12, 0, 12, 10)
	logs.Datasource = lokiDS
	logs.Targets = []Target{{
		RefID: "A", QueryType: "range",
		Expr: `{k8s_cluster_name=~"$cluster", service_name=~"$service"} | reason != "" | reason != "library_log"`,
	}}
	logs.FieldConfig.Defaults = FieldDefaults{Custom: map[string]any{"align": "auto", "cellOptions": map[string]any{"type": "auto"}}}
	logs.Options = map[string]any{"showHeader": true, "sortBy": []map[string]any{{"displayName": "Time", "desc": true}}}
	logs.Transformations = []map[string]any{
		{"id": "extractFields", "options": map[string]any{"source": "labels", "format": "json"}},
		{"id": "filterFieldsByName", "options": map[string]any{"include": map[string]any{"names": []string{"timestamp", "Time", "service_name", "reason", "request_id"}}}},
		{"id": "organize", "options": map[string]any{
			"excludeByName": map[string]bool{},
			"indexByName":   map[string]int{"timestamp": 0, "Time": 0, "service_name": 1, "reason": 2, "request_id": 3},
			"renameByName":  map[string]string{"timestamp": "Time", "service_name": "Service", "reason": "Reason", "request_id": "Request ID"},
		}},
	}
	b.add(logs)

	approvals := barGauge("Approval refusals", "Floor and approval checks that the appliers refused in the time range (bundle_approval_checks_total, outcome refused), by cell and detail, which includes floor. The directory refusals of celld_approvers_refused_total carry the details of the change rule, and also record, unpinned and state.", 0, 10, 24, 9, "none",
		event(instant("sum by (k8s_cluster_name, detail) ("+Born(S("bundle_approval_checks_total", clusterRe, `outcome="refused"`), rng)+")", "{{k8s_cluster_name}} {{detail}}"), true),
		event(instant("sum by (k8s_cluster_name, detail) ("+Born(S("celld_approvers_refused_total", clusterRe), rng)+")", "{{k8s_cluster_name}} directory {{detail}}"), true))
	approvals.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colWarning}
	b.add(approvals)

	keysets := barGauge("Key set refusals", "Key sets and epoch statements that celld refused in the time range (celld_keysets_refused_total), by cell, class and detail.", 0, 19, 10, 8, "none",
		event(instant("sum by (k8s_cluster_name, class, detail) ("+Born(S("celld_keysets_refused_total", clusterRe), rng)+")", "{{k8s_cluster_name}} {{class}} {{detail}}"), true))
	keysets.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colWarning}
	b.add(keysets)
	epoch := barGauge("Epoch refusals", "Rounds in which envd refused the spec because the epoch statement is missing or does not verify (envd_epoch_refused_total), by detail.", 10, 19, 7, 8, "none",
		event(instant("sum by (detail) ("+Born(S("envd_epoch_refused_total", pinCP), rng)+")", "{{detail}}"), true))
	epoch.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colWarning}
	b.add(epoch)
	frames := barGauge("Record frames refused", "Record frames above the frame limit that the gateway refused (cellgw_record_frames_refused_total), by cell. The counter counts attempts, and it rises again on each new stream.", 17, 19, 7, 8, "none",
		event(instant("sum by (cell) ("+Born(S("cellgw_record_frames_refused_total", pinCP), rng)+")", "{{cell}}"), true))
	frames.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colWarning}
	b.add(coloured(frames))
	admission := barGauge("Admission denials by policy", "Requests that a ValidatingAdmissionPolicy denied in the time range (apiserver_validating_admission_policy_check_total, enforcement_action deny), by cluster and policy. The counter does not count a refusal for a missing param, so a refusal for a missing default-deny does not show here.", 0, 27, 24, 8, "none",
		event(instant("sum by (k8s_cluster_name, policy) ("+Born(S("apiserver_validating_admission_policy_check_total", clusterRe, `enforcement_action="deny"`), rng)+")", "{{k8s_cluster_name}} {{policy}}"), true))
	admission.FieldConfig.Defaults.Color = map[string]any{"mode": "fixed", "fixedColor": colWarning}
	b.add(admission)
	return b.d
}
