package dashboards

// Rule group settings.
const (
	ruleGroupName   = "cell-identity"
	ruleFolderTitle = "Cell identity PoC alerts"
	ruleInterval    = "30s"
	ruleRangeFrom   = 600
)

// ruleSpec is one alert rule of the table: the query A, the threshold of C and the settings.
type ruleSpec struct {
	uid, title, expr, evaluator, summary, severity, hold string
	threshold                                            float64
}

// islandRuleExpr is the query A of rule A2. It shares IslandAge with "Islands now", and it also reads the synthetic series of the gate.
func islandRuleExpr() string {
	return IslandAge(IslandScope{Cell: `platform_cell!=""`})
}

func kmsStatus(window string) string {
	return `max by (cluster) (increase(kmsd_requests_total{k8s_cluster_name="management", op="status", cluster!="unknown"}[` + window + `])) > 0`
}

var kmsScraped = `label_replace(max by (k8s_cluster_name) (` + fresh(`up{job="apiserver", k8s_cluster_name!=""}`, freshSlow) + `) == 1, "cluster", "$1", "k8s_cluster_name", "(.+)")`

func ruleSpecs() []ruleSpec {
	return []ruleSpec{
		{"poc-svid-low", "SVID under a quarter of its lifetime",
			`min by (platform_cell) (celld_svid_remaining_seconds{platform_cell!=""} / clamp_min(celld_svid_lifetime_seconds{platform_cell!=""}, 1))`,
			"lt", "The SVID of cell {{ $labels.platform_cell }} has less than a quarter of its lifetime left.", "warning", "5m", 0.25},
		{"poc-island", "Island started", islandRuleExpr(),
			"gt", "Layer {{ $labels.cluster }} has lost its upstream for more than 2 minutes.", "warning", "0s", 120},
		{"poc-intermediate-ca", "Intermediate CA under 7 days",
			`min by (trust_domain) (` + fresh(`trust_ca_not_after_seconds{ca="intermediate", trust_domain!=""}`, freshSlow) + `) - time()`,
			"lt", "The intermediate CA of trust domain {{ $labels.trust_domain }} expires within 7 days.", "critical", "0s", 604800},
		{"poc-attest-refusals", "Attestation refusals over 10 in 5 minutes",
			`sum by (cell) (` + Born(`cluster_jwt_attestations_total{k8s_cluster_name="dev-cp", result="refused"}`, "5m") + `)`,
			"gt", "The control plane refused more than 10 attestations of cell {{ $labels.cell }} in 5 minutes.", "warning", "0s", 10},
		{"poc-spire-server-down", "SPIRE server down",
			`count(` + fresh(`up{job="spire-server", k8s_cluster_name="dev-cp"}`, freshSlow) + ` == 1) or vector(0)`,
			"lt", "Fewer SPIRE servers than the replica count of dev-cp report up for 2 minutes. It also fires when the dev-cp collector stops scraping the servers.", "critical", "2m", spireServerReplicas},
		{"poc-attest-gate-refusals", "Attest gate refusals over 50 in 5 minutes",
			`sum by (k8s_cluster_name) (` + Born(`attestgate_refusals_total{k8s_cluster_name="dev-cp"}`, "5m") + `)`,
			"gt", "The attest gate of {{ $labels.k8s_cluster_name }} refused more than 50 connections in 5 minutes.", "warning", "0s", 50},
		{"poc-source-limited", "Source limited",
			`max by (k8s_cluster_name) (` + fresh(`cluster_jwt_sources_limited{k8s_cluster_name="dev-cp"}`, freshSlow) + `)`,
			"gt", "The cluster_jwt plugin of {{ $labels.k8s_cluster_name }} limits a source for 5 minutes.", "warning", "5m", 0},
		{"poc-set-not-applied", "Set not applied, or a rollback",
			`count_over_time((count by (k8s_cluster_name) (argocd_app_info{job="argocd", sync_status!="Synced", k8s_cluster_name!=""}))[10m:1m]) >= 10 or ` +
				`sum by (k8s_cluster_name) (` + Born(`bundle_apply_outcomes_total{outcome="rolled_back", k8s_cluster_name!=""}`, "10m") + `) > 0`,
			"gt", "Cluster {{ $labels.k8s_cluster_name }} has not applied the set for 10 minutes, or it rolled back.", "warning", "0s", 0},
		{"poc-collector-queue", "Collector queue over 80% of its cap",
			`max by (k8s_cluster_name, data_type) (otelcol_exporter_queue_size{k8s_cluster_name!=""} / otelcol_exporter_queue_capacity{k8s_cluster_name!=""})`,
			"gt", "The exporter queue of the collector in {{ $labels.k8s_cluster_name }} is over 80% of its cap.", "warning", "1m", 0.8},
		{"poc-tag-overwrite", "Source tag overwritten",
			`sum by (sender_cluster) (` + Born(`cellproxy_gateway_attribute_overwrites_total{k8s_cluster_name="management", sender_cluster!=""}`, "5m") + `)`,
			"gt", "The telemetry gateway overwrote the source tag of sender {{ $labels.sender_cluster }}.", "critical", "0s", 0},
		{"poc-approval-refused", "Approval refused",
			`sum by (k8s_cluster_name) (` + Born(`bundle_approval_checks_total{outcome="refused", k8s_cluster_name!=""}`, "5m") + `)`,
			"gt", "The applier in {{ $labels.k8s_cluster_name }} refused a set at the floor or approval check.", "warning", "0s", 0},
		{"poc-root-tag-restored", "Root tag restored",
			`sum by (k8s_cluster_name) (` + Born(`bundle_root_restores_total{outcome="restored", k8s_cluster_name!=""}`, "5m") + `)`,
			"gt", "The root guard in {{ $labels.k8s_cluster_name }} moved the root tag back to the signed root.", "warning", "0s", 0},
		{"poc-approvers-lag", "Approvers behind mgmtd",
			`scalar(max(` + fresh(`mgmtd_approvers_version{k8s_cluster_name="management"}`, freshFast) + `)) - max by (platform_cell) (` + fresh(`celld_approvers_version{platform_cell!=""}`, freshSlow) + `)`,
			"gt", "Cell {{ $labels.platform_cell }} holds an older approver directory than mgmtd for 10 minutes.", "warning", "10m", 0},
		{"poc-tunnel-down", "Kiali tunnel down",
			`min by (cell) (cell_proxy_tunnel_up{k8s_cluster_name="management", side="hub", cell!=""})`,
			"lt", "The Kiali tunnel of cell {{ $labels.cell }} is down.", "warning", "5m", 1},
		{"poc-keyset-refused", "Key set refused",
			`sum by (k8s_cluster_name) (` + Born(`celld_keysets_refused_total{k8s_cluster_name!=""}`, "5m") + `)`,
			"gt", "Cell {{ $labels.k8s_cluster_name }} refused a key set or an epoch statement.", "warning", "0s", 0},
		{"poc-keyset-unacked", "Key set unacknowledged",
			`max by (class) (` + fresh(`mgmtd_keysets_unacked{k8s_cluster_name="management"}`, freshFast) + `)`,
			"gt", "Cells have not acknowledged the key set of class {{ $labels.class }} for 30 minutes.", "warning", "30m", 0},
		{"poc-state-behind", "State behind",
			`max by (k8s_cluster_name) (` + fresh(`mgmtd_state_behind{k8s_cluster_name="management"}`, freshFast) + `)`,
			"gt", "The plane in {{ $labels.k8s_cluster_name }} is behind the state of its cells and refuses changes.", "warning", "2m", 0},
		{"poc-keys-held", "Held keys",
			`sum by (k8s_cluster_name) (` + Born(`mgmtd_keycheck_results_total{k8s_cluster_name="management", result="keys_held"}`, "5m") + `)`,
			"gt", "A key check in {{ $labels.k8s_cluster_name }} found held cluster keys.", "warning", "0s", 0},
		{"poc-gateway-restoring", "Gateway restoring",
			`max by (k8s_cluster_name) (` + fresh(`cellgw_queue_restoring{k8s_cluster_name="dev-cp"}`, freshFast) + `)`,
			"gt", "The gateway of {{ $labels.k8s_cluster_name }} has run on a restored queue store for 5 minutes without an envd sync.", "warning", "5m", 0},
		{"poc-record-frame-refused", "Record frame refused",
			`sum by (cell) (` + Born(`cellgw_record_frames_refused_total{k8s_cluster_name="dev-cp", cell!=""}`, "5m") + `)`,
			"gt", "The gateway refused a record frame of cell {{ $labels.cell }}.", "warning", "0s", 0},
		{"poc-admission-warn-only", "Admission policy only warns",
			`sum by (k8s_cluster_name, policy) (` + Born(`apiserver_validating_admission_policy_check_total{enforcement_action="warn", policy!~"m12-probe-.+", k8s_cluster_name!=""}`, "10m") + `)`,
			"gt", "Policy {{ $labels.policy }} in {{ $labels.k8s_cluster_name }} warned in the last 10 minutes. After the rollout every binding denies.", "warning", "0s", 0},
		{"poc-kms-unhealthy", "KMS unhealthy",
			`sum by (cluster) (` + Born(`kmsd_requests_total{k8s_cluster_name="management", outcome=~"error|no_kek|denied"}`, "5m") + `) > 0 or ` +
				`(1 - clamp_max(max by (cluster) (` + fresh(`kmsd_keys{k8s_cluster_name="management", state="active"}`, freshSlow) + `), 1)) > 0 or ` +
				`((` + kmsStatus("6h") + `) unless (` + kmsStatus("5m") + `)) and on (cluster) ` + kmsScraped,
			"gt", "The KMS service failed requests of cluster {{ $labels.cluster }} in 5 minutes, the cluster has no active key, or the status calls of the cluster stopped reaching kmsd. It also fires when kmsd or its telemetry stops.", "critical", "0s", 0},
	}
}

// ruleGroupLabel is the label that each query A groups by.
var ruleGroupLabel = map[string]string{
	"poc-svid-low": "platform_cell", "poc-island": "cluster", "poc-intermediate-ca": "trust_domain", "poc-attest-refusals": "cell",
	"poc-set-not-applied": "k8s_cluster_name", "poc-collector-queue": "k8s_cluster_name", "poc-tag-overwrite": "sender_cluster", "poc-tunnel-down": "cell",
	"poc-approval-refused": "k8s_cluster_name", "poc-root-tag-restored": "k8s_cluster_name", "poc-approvers-lag": "platform_cell",
	"poc-keyset-refused": "k8s_cluster_name", "poc-keyset-unacked": "class", "poc-state-behind": "k8s_cluster_name",
	"poc-keys-held": "k8s_cluster_name", "poc-gateway-restoring": "k8s_cluster_name", "poc-record-frame-refused": "cell",
	"poc-admission-warn-only": "k8s_cluster_name", "poc-kms-unhealthy": "cluster",
	"poc-spire-server-down": "k8s_cluster_name", "poc-attest-gate-refusals": "k8s_cluster_name", "poc-source-limited": "k8s_cluster_name",
}

// marked adds the label synthetic="true" to each series whose group label holds a value of the gate (m15-<hex>).
// It adds no split, so a later contact point can drop the gate alerts and a real alert stays one instance.
func marked(expr, label string) string {
	return `label_replace(` + expr + `, "synthetic", "true", "` + label + `", "m15-.+")`
}

func (s ruleSpec) rule() Rule {
	s.expr = marked(s.expr, ruleGroupLabel[s.uid])
	return Rule{
		UID: s.uid, Title: s.title, Condition: "C", NoDataState: "OK", ExecErrState: "Error", For: s.hold,
		Data: []RuleQuery{
			{RefID: "A", DatasourceUID: DSPrometheus, RelativeTimeRange: &RelativeRange{From: ruleRangeFrom},
				Model: map[string]any{
					"refId": "A", "expr": s.expr, "instant": true, "intervalMs": 1000, "maxDataPoints": 43200,
					"datasource": map[string]any{"type": "prometheus", "uid": DSPrometheus},
				}},
			{RefID: "C", DatasourceUID: "__expr__",
				Model: map[string]any{
					"refId": "C", "type": "threshold", "expression": "A",
					"datasource": map[string]any{"type": "__expr__", "uid": "__expr__"},
					"conditions": []any{map[string]any{"evaluator": map[string]any{"type": s.evaluator, "params": []float64{s.threshold}}}},
				}},
		},
		Labels:      map[string]string{"severity": s.severity},
		Annotations: map[string]string{"summary": s.summary},
	}
}

// Rules returns the alert rule file that the generator writes.
func Rules() RuleFile {
	var rules []Rule
	for _, s := range ruleSpecs() {
		rules = append(rules, s.rule())
	}
	return RuleFile{APIVersion: 1, Groups: []RuleGroup{{
		OrgID: 1, Name: ruleGroupName, Folder: ruleFolderTitle, Interval: ruleInterval, Rules: rules,
	}}}
}
