package admission

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

type testRule struct {
	APIGroups  []string `json:"apiGroups"`
	Operations []string `json:"operations"`
	Resources  []string `json:"resources"`
}

type testPolicy struct {
	Metadata struct {
		Name   string            `json:"name"`
		Labels map[string]string `json:"labels"`
	} `json:"metadata"`
	Spec struct {
		FailurePolicy    string `json:"failurePolicy"`
		MatchConstraints struct {
			ResourceRules []testRule `json:"resourceRules"`
		} `json:"matchConstraints"`
		MatchConditions []struct{ Name, Expression string }    `json:"matchConditions"`
		Variables       []struct{ Name, Expression string }    `json:"variables"`
		Validations     []struct{ Expression, Message string } `json:"validations"`
	} `json:"spec"`
}

func (p testPolicy) variable(t *testing.T, name string) string {
	t.Helper()
	for _, v := range p.Spec.Variables {
		if v.Name == name {
			return v.Expression
		}
	}
	t.Fatalf("policy %s has no variable %s", p.Metadata.Name, name)
	return ""
}

func (p testPolicy) allExpressions() []string {
	var out []string
	for _, v := range p.Spec.Variables {
		out = append(out, v.Expression)
	}
	for _, v := range p.Spec.Validations {
		out = append(out, v.Expression)
	}
	for _, v := range p.Spec.MatchConditions {
		out = append(out, v.Expression)
	}
	return out
}

// covers reports whether a resource rule of the policy matches the operation on group, resource and subresource.
func (p testPolicy) covers(op, group, resource string) bool {
	for _, r := range p.Spec.MatchConstraints.ResourceRules {
		if !slices.Contains(r.Operations, op) && !slices.Contains(r.Operations, "*") {
			continue
		}
		if !slices.Contains(r.APIGroups, group) && !slices.Contains(r.APIGroups, "*") {
			continue
		}
		base, sub, hasSub := strings.Cut(resource, "/")
		for _, x := range r.Resources {
			xb, xs, xHasSub := strings.Cut(x, "/")
			if (xb == "*" || xb == base) && ((!hasSub && !xHasSub) || (hasSub && xHasSub && (xs == "*" || xs == sub))) {
				return true
			}
		}
	}
	return false
}

var cellSubjects = "cell-identity-system/celld=celld argocd/argocd-agent=argocd-agent observability-system/otel-uplink=otel mesh-view-system/mesh-view=mesh-view"

func renderTest(t *testing.T, role string, warn bool) map[string]testPolicy {
	t.Helper()
	r, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	subjects, err := ParseSubjects(cellSubjects, "")
	if role != RoleCell {
		subjects, err = ParseSubjects("", "envd=envd-system/envd cell-controller=cell-controller-system/cell-controller")
	}
	if err != nil {
		t.Fatal(err)
	}
	docs, err := Render(r, Inputs{Role: role, Cluster: "c1", Subjects: subjects, WarnOnly: warn})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]testPolicy{}
	for _, d := range docs {
		raw, _ := json.Marshal(d)
		var p testPolicy
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		out[d["kind"].(string)+"/"+p.Metadata.Name] = p
	}
	return out
}

func policyOf(t *testing.T, name string) testPolicy {
	t.Helper()
	p, ok := renderTest(t, RoleCell, false)["ValidatingAdmissionPolicy/"+name]
	if !ok {
		t.Fatalf("no policy %s", name)
	}
	return p
}

func validationOf(t *testing.T, p testPolicy, prefix string) string {
	t.Helper()
	for _, v := range p.Spec.Validations {
		if strings.HasPrefix(v.Message, prefix) {
			return v.Expression
		}
	}
	t.Fatalf("no validation with message %q", prefix)
	return ""
}

func TestEveryRoleRendersIdentityPolicies(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		docs := renderTest(t, role, false)
		for _, n := range []string{"identity-pods", "identity-tokens", "identity-connect"} {
			p, ok := docs["ValidatingAdmissionPolicy/"+n]
			if !ok {
				t.Errorf("role %s: no policy %s", role, n)
				continue
			}
			if _, ok := docs["ValidatingAdmissionPolicyBinding/"+n]; !ok {
				t.Errorf("role %s: no binding %s", role, n)
			}
			if p.Spec.FailurePolicy != "Fail" {
				t.Errorf("role %s: %s failurePolicy = %q", role, n, p.Spec.FailurePolicy)
			}
			if p.Metadata.Labels[harnessLabelKey] != harnessLabelValue {
				t.Errorf("role %s: %s has no harness label", role, n)
			}
			for _, v := range p.Spec.Validations {
				if !strings.HasPrefix(v.Message, n+": ") {
					t.Errorf("role %s: message %q lacks prefix %s:", role, v.Message, n)
				}
			}
		}
	}
}

func TestBindingActionFollowsWarnOnly(t *testing.T) {
	r, _ := Load()
	for _, warn := range []bool{false, true} {
		subjects, _ := ParseSubjects(cellSubjects, "")
		docs, _ := Render(r, Inputs{Role: RoleCell, Cluster: "c1", Subjects: subjects, WarnOnly: warn})
		want := "Deny"
		if warn {
			want = "Warn"
		}
		bindings := 0
		for _, d := range docs {
			if d["kind"] != "ValidatingAdmissionPolicyBinding" {
				continue
			}
			bindings++
			actions := d["spec"].(map[string]any)["validationActions"].([]any)
			if len(actions) != 1 || actions[0] != want {
				t.Errorf("warn=%v: actions = %v", warn, actions)
			}
		}
		if bindings != 3 {
			t.Errorf("bindings = %d", bindings)
		}
	}
}

func TestExpressionsAreBalanced(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP, RoleOpen} {
		for name, p := range renderTest(t, role, false) {
			for _, e := range p.allExpressions() {
				var stack []rune
				inStr := false
				esc := false
				for _, c := range e {
					switch {
					case esc:
						esc = false
					case inStr && c == '\\':
						esc = true
					case c == '\'':
						inStr = !inStr
					case inStr:
					case c == '(' || c == '[' || c == '{':
						stack = append(stack, c)
					case c == ')' || c == ']' || c == '}':
						want := map[rune]rune{')': '(', ']': '[', '}': '{'}[c]
						if len(stack) == 0 || stack[len(stack)-1] != want {
							t.Errorf("%s %s: unbalanced %q in %s", role, name, string(c), e)
						} else {
							stack = stack[:len(stack)-1]
						}
					}
				}
				if inStr || len(stack) != 0 {
					t.Errorf("%s %s: open string or bracket in %s", role, name, e)
				}
			}
		}
	}
}

func TestIdentityPodsCoverEveryWorkloadKind(t *testing.T) {
	p := policyOf(t, "identity-pods")
	for _, rs := range []struct{ group, resource string }{
		{"", "pods"}, {"", "podtemplates"}, {"", "replicationcontrollers"},
		{"apps", "deployments"}, {"apps", "replicasets"}, {"apps", "statefulsets"}, {"apps", "daemonsets"},
		{"batch", "jobs"}, {"batch", "cronjobs"},
	} {
		if !p.covers("CREATE", rs.group, rs.resource) {
			t.Errorf("CREATE of %s/%s is not matched", rs.group, rs.resource)
		}
		if rs.resource != "pods" && !p.covers("UPDATE", rs.group, rs.resource) {
			t.Errorf("UPDATE of %s/%s is not matched", rs.group, rs.resource)
		}
	}
}

func TestIdentityPodsReadsBothAccountFields(t *testing.T) {
	accounts := policyOf(t, "identity-pods").variable(t, "accounts")
	for _, f := range []string{"variables.spec.serviceAccountName", "variables.spec.serviceAccount"} {
		if !strings.Contains(accounts, f) {
			t.Errorf("accounts does not read %s: %s", f, accounts)
		}
	}
}

func TestIdentityPodsTemplateWriters(t *testing.T) {
	p := policyOf(t, "identity-pods")
	ctl := p.variable(t, "templateControllers")
	for _, w := range []string{"'ReplicaSet': 'system:serviceaccount:kube-system:deployment-controller'", "'Job': 'system:serviceaccount:kube-system:cronjob-controller'"} {
		if !strings.Contains(ctl, w) {
			t.Errorf("templateControllers lacks %s: %s", w, ctl)
		}
	}
	e := validationOf(t, p, "identity-pods: only the harness or the workload controller")
	for _, term := range []string{"variables.harness", "variables.templateController"} {
		if !strings.Contains(e, term) {
			t.Errorf("template validation lacks %s", term)
		}
	}
	if !strings.Contains(p.variable(t, "harness"), "kubernetes-admin") {
		t.Error("harness variable does not name the harness")
	}
}

func TestIdentityPodsPodCreators(t *testing.T) {
	p := policyOf(t, "identity-pods")
	c := p.variable(t, "podCreator")
	for _, n := range []string{"replicaset-controller", "statefulset-controller", "job-controller", "daemon-set-controller", "replication-controller", "persistent-volume-binder"} {
		if !strings.Contains(c, "'system:serviceaccount:kube-system:"+n+"'") {
			t.Errorf("podCreator lacks %s", n)
		}
	}
	if !strings.Contains(c, "'system:nodes' in request.userInfo.groups") {
		t.Errorf("podCreator lacks mirror pods: %s", c)
	}
	if strings.Contains(c, "kubernetes-admin") || strings.Contains(c, "deployment-controller") || strings.Contains(c, "cronjob-controller") {
		t.Errorf("podCreator is too wide: %s", c)
	}
	if e := validationOf(t, p, "identity-pods: only a workload controller"); !strings.Contains(e, "variables.podCreator") || strings.Contains(e, "variables.harness") {
		t.Errorf("privileged pod validation = %s", e)
	}
	if e := validationOf(t, p, "identity-pods: only the harness or a workload controller"); !strings.Contains(e, "variables.harness") || !strings.Contains(e, "variables.podCreator") {
		t.Errorf("identity pod validation = %s", e)
	}
}

func TestIdentityPodsCelldRestartWriter(t *testing.T) {
	p := policyOf(t, "identity-pods")
	w := p.variable(t, "templateWriter")
	if !strings.Contains(w, "request.operation == 'UPDATE'") {
		t.Errorf("writer does not limit the operation: %s", w)
	}
	for _, ns := range []string{"argocd|Deployment|argocd-agent", "cell-identity-system|Deployment|celld", "mesh-view-system|Deployment|mesh-view", "observability-system|Deployment|otel-uplink"} {
		parts := strings.Split(ns, "|")
		entry := "'system:serviceaccount:cell-identity-system:celld|" + parts[0] + "|" + parts[1] + "|" + parts[2] + "'"
		if !strings.Contains(w, entry) {
			t.Errorf("writer lacks %s", entry)
		}
	}
	if n := strings.Count(w, "celld|"); n != 4 {
		t.Errorf("writer entries = %d, want 4: %s", n, w)
	}
	if strings.Contains(w, "StatefulSet") || strings.Contains(w, "ReplicaSet") {
		t.Errorf("writer names another kind: %s", w)
	}
	if e := validationOf(t, p, "identity-pods: only the harness or the workload controller"); !strings.Contains(e, "variables.templateWriter") {
		t.Errorf("template validation does not use the writer: %s", e)
	}
	cp := renderTest(t, RoleCP, false)["ValidatingAdmissionPolicy/identity-pods"]
	if strings.Contains(cp.variable(t, "templateWriter"), "celld") {
		t.Error("role cp lets celld write templates")
	}
}

func TestIdentityPodsMetadataOnlyUpdate(t *testing.T) {
	p := policyOf(t, "identity-pods")
	ch := p.variable(t, "changed")
	for _, path := range []string{"object.spec.template", "oldObject.spec.template", "object.spec.jobTemplate.spec.template", "oldObject.spec.jobTemplate.spec.template", "object.template", "oldObject.template"} {
		if !strings.Contains(ch, path) {
			t.Errorf("changed does not compare %s", path)
		}
	}
	if !strings.Contains(ch, "request.operation == 'CREATE' ||") {
		t.Errorf("changed does not pass a CREATE: %s", ch)
	}
	for _, bad := range []string{"object != oldObject", "object.metadata", "ownerReferences", "finalizers", "annotations"} {
		if strings.Contains(ch, bad) {
			t.Errorf("changed reads %s: %s", bad, ch)
		}
	}
	for _, v := range p.Spec.Validations[:1] {
		if !strings.Contains(v.Expression, "!variables.changed") {
			t.Errorf("validation ignores changed: %s", v.Expression)
		}
	}
}

func TestIdentityPodsPinnedWorkloads(t *testing.T) {
	p := policyOf(t, "identity-pods")
	pinned := p.variable(t, "pinned")
	for _, w := range []string{"'argocd/argocd-application-controller': ['StatefulSet/argocd-application-controller']", "'istio-system/istiod': ['Deployment/istiod']", "'istio-system/istio-cni': ['DaemonSet/istio-cni-node']"} {
		if !strings.Contains(pinned, w) {
			t.Errorf("pinned lacks %s", w)
		}
	}
	if strings.Contains(pinned, "istio-reader-service-account") {
		t.Error("an account with no workload is pinned")
	}
	pt := p.variable(t, "pinnedTemplate")
	if !strings.Contains(pt, "variables.templateController") || !strings.Contains(pt, "ownerReferences") {
		t.Errorf("pinnedTemplate does not follow the owner of a ReplicaSet or Job: %s", pt)
	}
	if e := validationOf(t, p, "identity-pods: a privileged account runs only"); !strings.Contains(e, "variables.pinnedTemplate") || strings.Contains(e, "variables.harness") {
		t.Errorf("privileged template validation = %s", e)
	}
}

func TestIdentityPodsNoWorkloadAccount(t *testing.T) {
	p := policyOf(t, "identity-pods")
	nw := p.variable(t, "noWorkload")
	if !strings.Contains(nw, "'istio-system/istio-reader-service-account'") {
		t.Errorf("noWorkload = %s", nw)
	}
	if strings.Contains(nw, "'istio-system/istiod'") {
		t.Errorf("noWorkload names a pinned account: %s", nw)
	}
	e := validationOf(t, p, "identity-pods: this privileged account has no workload")
	if e != "!variables.changed || !variables.noWorkload" {
		t.Errorf("validation = %s", e)
	}
}

func TestTokenRequestOwnPodShape(t *testing.T) {
	p := policyOf(t, "identity-tokens")
	own := p.variable(t, "ownPod")
	for _, term := range []string{
		"request.userInfo.username == 'system:serviceaccount:' + request.namespace + ':' + request.name",
		"object.spec.boundObjectRef.kind == 'Pod'",
		"'authentication.kubernetes.io/pod-name' in request.userInfo.extra",
		"'authentication.kubernetes.io/pod-uid' in request.userInfo.extra",
		"request.userInfo.extra['authentication.kubernetes.io/pod-name'] == [object.spec.boundObjectRef.name]",
		"request.userInfo.extra['authentication.kubernetes.io/pod-uid'] == [object.spec.boundObjectRef.uid]",
	} {
		if !strings.Contains(own, term) {
			t.Errorf("ownPod lacks %s", term)
		}
	}
}

func TestTokenRequestNodesAndHarness(t *testing.T) {
	p := policyOf(t, "identity-tokens")
	if !p.covers("CREATE", "", "serviceaccounts/token") {
		t.Error("TokenRequest is not matched")
	}
	e := validationOf(t, p, "identity-tokens: a token for this account")
	for _, term := range []string{"variables.harness", "variables.nodes", "variables.ownPod"} {
		if !strings.Contains(e, term) {
			t.Errorf("token validation lacks %s", term)
		}
	}
	if n := p.variable(t, "nodes"); n != "'system:nodes' in request.userInfo.groups" {
		t.Errorf("nodes = %s", n)
	}
	mc := p.Spec.MatchConditions[0].Expression
	for _, a := range []string{"'cell-identity-system/celld'", "'argocd/argocd-agent'", "'istio-system/istiod'", "'kube-system/kube-proxy'"} {
		if !strings.Contains(mc, a) {
			t.Errorf("guarded accounts lack %s", a)
		}
	}
}

func TestLegacyTokenSecretRule(t *testing.T) {
	p := policyOf(t, "identity-tokens")
	for _, op := range []string{"CREATE", "UPDATE"} {
		if !p.covers(op, "", "secrets") {
			t.Errorf("%s of a Secret is not matched", op)
		}
	}
	mc := p.Spec.MatchConditions[0].Expression
	for _, term := range []string{"object.type == 'kubernetes.io/service-account-token'", "'kubernetes.io/service-account.name' in object.metadata.annotations"} {
		if !strings.Contains(mc, term) {
			t.Errorf("match condition lacks %s", term)
		}
	}
	e := validationOf(t, p, "identity-tokens: only the harness creates")
	if !strings.Contains(e, "variables.harness") || !strings.Contains(e, "serviceaccount-token-controller") || strings.Contains(e, "variables.nodes") {
		t.Errorf("secret validation = %s", e)
	}
}

func TestConnectCoversSubresources(t *testing.T) {
	p := policyOf(t, "identity-connect")
	for _, res := range []struct{ group, resource string }{
		{"", "pods/exec"}, {"", "pods/attach"}, {"", "pods/portforward"}, {"", "pods/proxy"}, {"", "nodes/proxy"}, {"", "services/proxy"},
	} {
		if !p.covers("CONNECT", res.group, res.resource) {
			t.Errorf("CONNECT on %s is not matched", res.resource)
		}
	}
	if !p.covers("UPDATE", "", "pods/ephemeralcontainers") {
		t.Error("ephemeral containers are not matched")
	}
	if p.covers("UPDATE", "", "pods") || p.covers("CREATE", "", "pods/exec") {
		t.Error("policy matches more than the connect paths")
	}
	if e := p.variable(t, "nodeProxy"); e != "request.resource.resource == 'nodes'" {
		t.Errorf("nodeProxy = %s", e)
	}
	ho := p.variable(t, "harnessOnly")
	for _, ns := range []string{"'cell-identity-system'", "'cell-ops-system'", "'mesh-view-system'"} {
		if !strings.Contains(ho, ns) {
			t.Errorf("harnessOnly lacks %s", ns)
		}
	}
	if !strings.Contains(p.Spec.Validations[0].Expression, "variables.harness ||") {
		t.Error("harness is not the way out")
	}
}

func TestConnectPrefixesMatchWorkloads(t *testing.T) {
	r, _ := Load()
	p := policyOf(t, "identity-connect")
	g := p.variable(t, "guardedPod")
	role := r.Roles[RoleCell]
	names := map[string]bool{}
	for _, v := range role.Privileged {
		for _, w := range v.Workloads {
			names[v.Namespace+"/"+w.Name+"-"] = true
		}
	}
	subjects, _ := ParseSubjects(cellSubjects, "")
	for _, s := range subjects {
		names[s.Namespace+"/"+s.Account+"-"] = true
	}
	for _, c := range role.ConnectPrefixes {
		if !names[c.Namespace+"/"+c.Prefix] {
			t.Errorf("prefix %s/%s is no workload name", c.Namespace, c.Prefix)
		}
	}
	for n := range names {
		if !strings.Contains(g, "'"+n+"'") {
			t.Errorf("guardedPod lacks %s", n)
		}
	}
	if !strings.Contains(g, "startsWith(p)") || !strings.Contains(g, "request.resource.resource == 'pods'") {
		t.Errorf("guardedPod = %s", g)
	}
}

func TestTokenPathsCovered(t *testing.T) {
	tokens := policyOf(t, "identity-tokens")
	connect := policyOf(t, "identity-connect")
	paths := []struct {
		p                   testPolicy
		op, group, resource string
	}{
		{tokens, "CREATE", "", "serviceaccounts/token"},
		{tokens, "CREATE", "", "secrets"},
		{tokens, "UPDATE", "", "secrets"},
		{connect, "CONNECT", "", "pods/exec"},
		{connect, "CONNECT", "", "pods/attach"},
		{connect, "CONNECT", "", "pods/portforward"},
		{connect, "CONNECT", "", "pods/proxy"},
		{connect, "CONNECT", "", "nodes/proxy"},
		{connect, "UPDATE", "", "pods/ephemeralcontainers"},
	}
	for _, x := range paths {
		if !x.p.covers(x.op, x.group, x.resource) {
			t.Errorf("%s: %s %s is not matched", x.p.Metadata.Name, x.op, x.resource)
		}
	}
}
