package admission

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func rawDefaultDeny(t *testing.T, role string, warn bool) (policy, binding map[string]any) {
	t.Helper()
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	subjects, _ := ParseSubjects(cellSubjects, "")
	docs, err := Render(r, Inputs{Role: role, Cluster: "c1", Subjects: subjects, WarnOnly: warn})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range docs {
		raw, _ := json.Marshal(d)
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		name := m["metadata"].(map[string]any)["name"]
		if name != "namespace-default-deny" {
			continue
		}
		if m["kind"] == "ValidatingAdmissionPolicy" {
			policy = m
		} else {
			binding = m
		}
	}
	if policy == nil || binding == nil {
		t.Fatalf("role %s: policy %v binding %v", role, policy != nil, binding != nil)
	}
	return policy, binding
}

func TestDefaultDenyParamRefShape(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		policy, binding := rawDefaultDeny(t, role, false)
		kind := policy["spec"].(map[string]any)["paramKind"].(map[string]any)
		if kind["apiVersion"] != "networking.k8s.io/v1" || kind["kind"] != "NetworkPolicy" || len(kind) != 2 {
			t.Errorf("%s: paramKind = %v", role, kind)
		}
		ref := binding["spec"].(map[string]any)["paramRef"].(map[string]any)
		if ref["name"] != "default-deny" || ref["parameterNotFoundAction"] != "Deny" || len(ref) != 2 {
			t.Errorf("%s: paramRef = %v", role, ref)
		}
		if _, ok := ref["namespace"]; ok {
			t.Errorf("%s: paramRef holds a namespace", role)
		}
	}
}

func TestDefaultDenyPolicyShape(t *testing.T) {
	p := policyOf(t, "namespace-default-deny")
	if len(p.Spec.MatchConstraints.ResourceRules) != 1 || !p.covers("CREATE", "", "pods") || p.covers("UPDATE", "", "pods") {
		t.Errorf("rules = %v", p.Spec.MatchConstraints.ResourceRules)
	}
	e := validationOf(t, p, "namespace-default-deny: ")
	for _, want := range []string{
		"!has(params.spec.podSelector.matchLabels) || size(params.spec.podSelector.matchLabels) == 0",
		"!has(params.spec.podSelector.matchExpressions) || size(params.spec.podSelector.matchExpressions) == 0",
		"'Ingress' in params.spec.policyTypes", "'Egress' in params.spec.policyTypes",
		"!has(params.spec.ingress) || size(params.spec.ingress) == 0",
		"!has(params.spec.egress) || size(params.spec.egress) == 0",
	} {
		if !strings.Contains(e, want) {
			t.Errorf("validation lacks %s: %s", want, e)
		}
	}
	if len(p.Spec.Validations) != 2 {
		t.Errorf("validations = %d", len(p.Spec.Validations))
	}
}

func TestDefaultDenyAdmitsMirrorPods(t *testing.T) {
	p := policyOf(t, "namespace-default-deny")
	if len(p.Spec.MatchConditions) != 1 || p.Spec.MatchConditions[0].Expression != "!('system:nodes' in request.userInfo.groups)" {
		t.Errorf("matchConditions = %v", p.Spec.MatchConditions)
	}
}

func TestDefaultDenyFailClosed(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		for _, warn := range []bool{false, true} {
			policy, binding := rawDefaultDeny(t, role, warn)
			if got := policy["spec"].(map[string]any)["failurePolicy"]; got != "Fail" {
				t.Errorf("%s warn=%v: failurePolicy = %v", role, warn, got)
			}
			want := "Deny"
			if warn {
				want = "Warn"
			}
			actions := binding["spec"].(map[string]any)["validationActions"].([]any)
			if len(actions) != 1 || actions[0] != want {
				t.Errorf("%s warn=%v: actions = %v", role, warn, actions)
			}
		}
	}
}

func TestDefaultDenyBindingStaged(t *testing.T) {
	r, _ := Load()
	subjects, _ := ParseSubjects(cellSubjects, "")
	docs, _ := Render(r, Inputs{Role: RoleCell, Cluster: "c1", Subjects: subjects})
	for _, d := range docs {
		labels, _ := d["metadata"].(map[string]any)["labels"].(map[string]any)
		name := d["metadata"].(map[string]any)["name"]
		staged := d["kind"] == "ValidatingAdmissionPolicyBinding" && name == "namespace-default-deny"
		if got := labels["cell.poc.internal/admission-stage"]; staged && got != "after-check" || !staged && got != nil {
			t.Errorf("%v %v: stage label = %v", d["kind"], name, got)
		}
		if labels[harnessLabelKey] != harnessLabelValue {
			t.Errorf("%v %v: harness label = %v", d["kind"], name, labels[harnessLabelKey])
		}
	}
}

func TestDefaultDenyNetworkPolicyMatchesShape(t *testing.T) {
	p := policyOf(t, "namespace-default-deny")
	e := validationOf(t, p, "namespace-default-deny: ")
	obj := DefaultDenyNetworkPolicy("ns-a")
	spec := obj["spec"].(map[string]any)
	meta := obj["metadata"].(map[string]any)
	if meta["name"] != "default-deny" || meta["namespace"] != "ns-a" || obj["kind"] != "NetworkPolicy" {
		t.Errorf("metadata = %v", meta)
	}
	selector := spec["podSelector"].(map[string]any)
	if len(selector) != 0 {
		t.Errorf("podSelector = %v, want empty", selector)
	}
	types := spec["policyTypes"].([]any)
	for _, term := range []string{"'Ingress' in params.spec.policyTypes", "'Egress' in params.spec.policyTypes"} {
		kind := strings.Fields(term)[0]
		kind = strings.Trim(kind, "'")
		if !strings.Contains(e, term) || !slices.Contains(types, any(kind)) {
			t.Errorf("term %q: in expression %v, in object %v", term, strings.Contains(e, term), types)
		}
	}
	for _, field := range []string{"ingress", "egress", "podSelector.matchLabels", "podSelector.matchExpressions"} {
		if !strings.Contains(e, "has(params.spec."+field+")") {
			t.Errorf("the expression does not read %s", field)
		}
	}
	for _, field := range []string{"ingress", "egress"} {
		if _, ok := spec[field]; ok {
			t.Errorf("the object holds %s", field)
		}
	}
	if len(spec) != 2 {
		t.Errorf("spec holds %v, want podSelector and policyTypes only", spec)
	}
}

const wantKubeSystemClause = "(params.metadata.namespace == 'kube-system' && size(params.spec.podSelector.matchExpressions) == 2 && " +
	"params.spec.podSelector.matchExpressions.exists(e, e.key == 'tier' && e.operator == 'DoesNotExist' && (!has(e.values) || size(e.values) == 0)) && " +
	"params.spec.podSelector.matchExpressions.exists(e, e.key == 'k8s-app' && e.operator == 'NotIn' && has(e.values) && size(e.values) == 1 && e.values[0] == 'kube-proxy'))"

// TestDefaultDenyKubeSystemSelector: the one non-empty selector is the exact pair of expressions, and only in kube-system.
func TestDefaultDenyKubeSystemSelector(t *testing.T) {
	p := policyOf(t, "namespace-default-deny")
	e := validationOf(t, p, "namespace-default-deny: ")
	orEmpty := "((!has(params.spec.podSelector.matchExpressions) || size(params.spec.podSelector.matchExpressions) == 0) || " + wantKubeSystemClause + ")"
	if !strings.Contains(e, orEmpty) {
		t.Errorf("the expression lacks the empty-or-kube-system selector clause:\n%s", e)
	}
	if !strings.HasPrefix(e, "(!has(params.spec.podSelector.matchLabels) || size(params.spec.podSelector.matchLabels) == 0) && ") {
		t.Errorf("matchLabels is not refused unconditionally: %s", e)
	}
	if strings.Count(e, "params.metadata.namespace") != 1 {
		t.Errorf("the namespace is read %d times, want once", strings.Count(e, "params.metadata.namespace"))
	}
}

func TestDefaultDenyNetworkPolicyKubeSystemSelector(t *testing.T) {
	p := policyOf(t, "namespace-default-deny")
	e := validationOf(t, p, "namespace-default-deny: ")
	spec := DefaultDenyNetworkPolicy("kube-system")["spec"].(map[string]any)
	sel := spec["podSelector"].(map[string]any)
	if _, ok := sel["matchLabels"]; ok || len(sel) != 1 {
		t.Fatalf("podSelector = %v, want matchExpressions only", sel)
	}
	exprs := sel["matchExpressions"].([]any)
	if len(exprs) != 2 {
		t.Fatalf("matchExpressions = %v", exprs)
	}
	tier := exprs[0].(map[string]any)
	app := exprs[1].(map[string]any)
	if tier["key"] != "tier" || tier["operator"] != "DoesNotExist" || tier["values"] != nil ||
		app["key"] != "k8s-app" || app["operator"] != "NotIn" || !slices.Equal(app["values"].([]any), []any{"kube-proxy"}) {
		t.Errorf("matchExpressions = %v", exprs)
	}
	for _, term := range []string{"'tier'", "'DoesNotExist'", "'k8s-app'", "'NotIn'", "'kube-proxy'", "'kube-system'"} {
		if !strings.Contains(e, term) {
			t.Errorf("the expression lacks %s", term)
		}
	}
	other := DefaultDenyNetworkPolicy("kube-public")["spec"].(map[string]any)["podSelector"].(map[string]any)
	if len(other) != 0 {
		t.Errorf("kube-public podSelector = %v, want empty", other)
	}
}

const wantPodClause = "request.namespace != 'kube-system' || (has(object.spec.hostNetwork) && object.spec.hostNetwork) || !has(object.metadata.labels) || " +
	"(!('tier' in object.metadata.labels) && (!('k8s-app' in object.metadata.labels) || object.metadata.labels['k8s-app'] != 'kube-proxy'))"

// TestDefaultDenyPodsOutsideSelectorAreHostNetwork: in kube-system a pod that the pinned selector does not select must be a hostNetwork pod.
func TestDefaultDenyPodsOutsideSelectorAreHostNetwork(t *testing.T) {
	p := policyOf(t, "namespace-default-deny")
	if len(p.Spec.Validations) != 2 || p.Spec.Validations[1].Expression != wantPodClause {
		t.Errorf("validations = %v, want the pod clause second", p.Spec.Validations)
	}
	if m := p.Spec.Validations[1].Message; !strings.Contains(m, "hostNetwork") || !strings.Contains(m, "kube-system") {
		t.Errorf("pod message = %q", m)
	}
}

func TestDefaultDenyMessagesNameBothShapes(t *testing.T) {
	p := policyOf(t, "namespace-default-deny")
	m := p.Spec.Validations[0].Message
	for _, want := range []string{"podSelector {}", "kube-system", "tier DoesNotExist", "k8s-app NotIn [kube-proxy]"} {
		if !strings.Contains(m, want) {
			t.Errorf("message %q lacks %q", m, want)
		}
	}
}
