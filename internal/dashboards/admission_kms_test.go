package dashboards

import (
	"strings"
	"testing"
)

func panelExprs(p Panel) string {
	var all []string
	for _, tg := range p.Targets {
		all = append(all, tg.Expr)
	}
	return strings.Join(all, "\n")
}

func TestAdmissionPanelQuery(t *testing.T) {
	p := panelByTitle(t, boardByUID(t, "poc-refusals"), "Admission denials by policy")
	sel := `apiserver_validating_admission_policy_check_total{k8s_cluster_name=~"$cluster", enforcement_action="deny", ` + notSynth + `}`
	e := panelExprs(p)
	for _, want := range []string{Born(sel, rng), "sum by (k8s_cluster_name, policy)"} {
		if !strings.Contains(e, want) {
			t.Errorf("expr lacks %s: %s", want, e)
		}
	}
	if !strings.Contains(p.Description, "apiserver_validating_admission_policy_check_total") {
		t.Errorf("description does not name the series: %s", p.Description)
	}
}

func TestAdmissionPanelNamesDefaultDenyGap(t *testing.T) {
	p := panelByTitle(t, boardByUID(t, "poc-refusals"), "Admission denials by policy")
	if !strings.Contains(p.Description, "default-deny") || !strings.Contains(p.Description, "missing") || !strings.Contains(p.Description, "not count") {
		t.Errorf("description does not say that a refusal for a missing default-deny is not counted: %s", p.Description)
	}
}

func TestKmsPanelQuery(t *testing.T) {
	p := panelByTitle(t, boardByUID(t, "poc-spiffe"), "KMS requests by outcome")
	sel := `kmsd_requests_total{k8s_cluster_name="management", ` + notSynth + `}`
	e := panelExprs(p)
	for _, want := range []string{Born(sel, rng), "sum by (outcome)"} {
		if !strings.Contains(e, want) {
			t.Errorf("expr lacks %s: %s", want, e)
		}
	}
	if strings.Contains(e, "kmsd_keys") {
		t.Errorf("the panel reads kmsd_keys: %s", e)
	}
	for _, other := range boardByUID(t, "poc-spiffe").Panels {
		if other.Title != p.Title && strings.Contains(panelExprs(other), "kmsd_") {
			t.Errorf("panel %q depends on a kmsd series", other.Title)
		}
	}
}

func TestAdmissionWarnRule(t *testing.T) {
	r := ruleByUID(t, "poc-admission-warn-only")
	e := ruleExpr(r)
	born := Born(`apiserver_validating_admission_policy_check_total{enforcement_action="warn", policy!~"m12-probe-.+", k8s_cluster_name!=""}`, "10m")
	if !strings.Contains(e, born) || !strings.Contains(e, "sum by (k8s_cluster_name, policy)") {
		t.Errorf("expr = %s", e)
	}
	ev := r.Data[1].Model["conditions"].([]any)[0].(map[string]any)["evaluator"].(map[string]any)
	if ev["type"] != "gt" || ev["params"].([]float64)[0] != 0 || r.For != "0s" || r.Labels["severity"] != "warning" {
		t.Errorf("rule = %+v %v", r, ev)
	}
}

func TestKmsUnhealthyRule(t *testing.T) {
	r := ruleByUID(t, "poc-kms-unhealthy")
	e := ruleExpr(r)
	born := Born(`kmsd_requests_total{k8s_cluster_name="management", outcome=~"error|no_kek|denied"}`, "5m")
	keys := fresh(`kmsd_keys{k8s_cluster_name="management", state="active"}`, freshSlow)
	for _, want := range []string{born, "sum by (cluster)", keys, "max by (cluster)", " or "} {
		if !strings.Contains(e, want) {
			t.Errorf("expr lacks %s: %s", want, e)
		}
	}
	if strings.Contains(e, `outcome=~"error|no_kek|denied|`) || strings.Contains(e, "retired") {
		t.Errorf("expr reads more than the rule says: %s", e)
	}
	ev := r.Data[1].Model["conditions"].([]any)[0].(map[string]any)["evaluator"].(map[string]any)
	if ev["type"] != "gt" || ev["params"].([]float64)[0] != 0 || r.Labels["severity"] != "critical" {
		t.Errorf("rule = %+v %v", r, ev)
	}
}

func TestKmsUnhealthyRuleFiresWhenStatusCallsStop(t *testing.T) {
	r := ruleByUID(t, "poc-kms-unhealthy")
	e := ruleExpr(r)
	sel := func(w string) string {
		return `max by (cluster) (increase(kmsd_requests_total{k8s_cluster_name="management", op="status", cluster!="unknown"}[` + w + `])) > 0`
	}
	guard := `label_replace(max by (k8s_cluster_name) (last_over_time(up{job="apiserver", k8s_cluster_name!=""}[2m])) == 1, "cluster", "$1", "k8s_cluster_name", "(.+)")`
	if want := "((" + sel("6h") + ") unless (" + sel("5m") + ")) and on (cluster) " + guard; !strings.Contains(e, want) {
		t.Errorf("expr lacks the absence branch %s: %s", want, e)
	}
	if !strings.Contains(r.Annotations["summary"], "telemetry stops") || !strings.Contains(r.Annotations["summary"], "stopped reaching kmsd") {
		t.Errorf("summary does not describe the absence branch: %s", r.Annotations["summary"])
	}
}
