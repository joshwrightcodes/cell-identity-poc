package admission

import (
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

var singleQuoted = regexp.MustCompile(`'([^']*)'`)

func singleQuotedIn(expr string) []string {
	var out []string
	if _, list, ok := strings.Cut(expr, " in ["); ok {
		expr = "[" + list
	}
	for _, m := range singleQuoted.FindAllStringSubmatch(expr, -1) {
		out = append(out, m[1])
	}
	return out
}

func TestClusterObjectsRendersForCellAndCP(t *testing.T) {
	for _, role := range []string{RoleCell, RoleCP} {
		docs := renderTest(t, role, false)
		p, ok := docs["ValidatingAdmissionPolicy/platform-cluster-objects"]
		if !ok {
			t.Errorf("role %s: no policy", role)
			continue
		}
		if p.Metadata.Labels[harnessLabelKey] != harnessLabelValue {
			t.Errorf("role %s: policy labels = %v", role, p.Metadata.Labels)
		}
		if p.Spec.FailurePolicy != "Fail" {
			t.Errorf("role %s: failurePolicy = %s", role, p.Spec.FailurePolicy)
		}
		b, ok := docs["ValidatingAdmissionPolicyBinding/platform-cluster-objects"]
		if !ok || b.Metadata.Labels[harnessLabelKey] != harnessLabelValue {
			t.Errorf("role %s: binding %v", role, ok)
		}
		for _, v := range p.Spec.Validations {
			if !strings.HasPrefix(v.Message, "platform-cluster-objects: ") {
				t.Errorf("role %s: message %q lacks the prefix", role, v.Message)
			}
		}
	}
}

func TestClusterObjectsRoleOpenRendersOnlyTheWebhookRule(t *testing.T) {
	docs := renderTest(t, RoleOpen, false)
	p, ok := docs["ValidatingAdmissionPolicy/platform-cluster-objects"]
	if !ok {
		t.Fatal("role open renders no platform-cluster-objects")
	}
	if _, ok := docs["ValidatingAdmissionPolicyBinding/platform-cluster-objects"]; !ok {
		t.Error("role open renders no binding platform-cluster-objects")
	}
	if len(p.Spec.Validations) != 1 {
		t.Errorf("role open validations = %d, want 1", len(p.Spec.Validations))
	}
	if p.covers("UPDATE", "rbac.authorization.k8s.io", "clusterroles") || p.covers("UPDATE", "apiextensions.k8s.io", "customresourcedefinitions") {
		t.Error("role open matches a ClusterRole or a CustomResourceDefinition")
	}
	if len(docs) != 14 {
		t.Errorf("role open renders %d objects, want 14", len(docs))
	}
}

func TestClusterObjectsBindingFollowsWarnOnly(t *testing.T) {
	r, _ := Load()
	subjects, _ := ParseSubjects(cellSubjects, "")
	for _, warn := range []bool{false, true} {
		docs, _ := Render(r, Inputs{Role: RoleCell, Cluster: "c1", Subjects: subjects, WarnOnly: warn})
		want := "Deny"
		if warn {
			want = "Warn"
		}
		found := false
		for _, d := range docs {
			if d["kind"] == "ValidatingAdmissionPolicyBinding" && d["metadata"].(map[string]any)["name"] == "platform-cluster-objects" {
				found = true
				if actions := d["spec"].(map[string]any)["validationActions"].([]any); len(actions) != 1 || actions[0] != want {
					t.Errorf("warn=%v: actions = %v", warn, actions)
				}
			}
		}
		if !found {
			t.Errorf("warn=%v: no binding", warn)
		}
	}
}

func TestClusterObjectsMatchConstraints(t *testing.T) {
	p := policyOf(t, "platform-cluster-objects")
	for _, c := range []struct{ group, resource string }{
		{"rbac.authorization.k8s.io", "clusterroles"}, {"rbac.authorization.k8s.io", "clusterrolebindings"},
		{"admissionregistration.k8s.io", "validatingwebhookconfigurations"}, {"admissionregistration.k8s.io", "mutatingwebhookconfigurations"},
		{"apiextensions.k8s.io", "customresourcedefinitions"},
	} {
		for _, op := range []string{"CREATE", "UPDATE", "DELETE"} {
			if !p.covers(op, c.group, c.resource) {
				t.Errorf("no rule covers %s of %s", op, c.resource)
			}
		}
	}
	for _, c := range []struct{ group, resource string }{
		{"rbac.authorization.k8s.io", "roles"}, {"rbac.authorization.k8s.io", "rolebindings"},
		{"admissionregistration.k8s.io", "validatingadmissionpolicies"}, {"", "secrets"},
	} {
		if p.covers("UPDATE", c.group, c.resource) {
			t.Errorf("the policy matches %s", c.resource)
		}
	}
	if p.covers("CONNECT", "rbac.authorization.k8s.io", "clusterroles") {
		t.Error("the policy matches CONNECT")
	}
}

// The lists of the policy are the entries of allow.json for the classes of the role, nothing more.
func TestClusterObjectsPinsFollowAllowJSON(t *testing.T) {
	pol := bundle.DefaultPolicy()
	for role, class := range map[string]string{RoleCell: "platform", RoleCP: "cp-platform"} {
		t.Run(role, func(t *testing.T) {
			p := renderTest(t, role, false)["ValidatingAdmissionPolicy/platform-cluster-objects"]
			var listed, refs []string
			subjects := map[string][]string{}
			webhooks := map[string][]string{}
			for _, o := range pol.Classes[class].ClusterObjects {
				switch o.Kind {
				case "ClusterRole", "ClusterRoleBinding", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration":
					listed = append(listed, o.Kind+"/"+o.Name)
				}
				if o.RoleRef != nil {
					refs = append(refs, o.Name+"|"+o.RoleRef.Kind+"/"+o.RoleRef.Name)
					for _, s := range o.Subjects {
						subjects[o.Name] = append(subjects[o.Name], s.Kind+"/"+s.Namespace+"/"+s.Name)
					}
				}
				for _, s := range o.Services {
					webhooks[o.Kind+"/"+o.Name] = append(webhooks[o.Kind+"/"+o.Name], s.Namespace+"/"+s.Name)
				}
			}
			slices.Sort(listed)
			slices.Sort(refs)
			if got := singleQuotedIn(p.variable(t, "listed")); !slices.Equal(got, listed) {
				t.Errorf("listed = %v\nwant %v", got, listed)
			}
			if got := singleQuotedIn(p.variable(t, "roleRefs")); !slices.Equal(got, refs) {
				t.Errorf("roleRefs = %v\nwant %v", got, refs)
			}
			wantSubjects := celMap(subjects)
			if got := p.variable(t, "subjects"); got != wantSubjects {
				t.Errorf("subjects = %s\nwant %s", got, wantSubjects)
			}
			wantWebhooks := celMap(webhooks)
			if got := p.variable(t, "webhooks"); got != wantWebhooks {
				t.Errorf("webhooks = %s\nwant %s", got, wantWebhooks)
			}
			if got := p.variable(t, "refusedVerbs"); got != celList(pol.Classes[class].ClusterRoleVerbsRefused) {
				t.Errorf("refusedVerbs = %s", got)
			}
			if len(refs) < 9 || len(webhooks) != 3 {
				t.Errorf("allow.json holds %d bindings and %d webhook configurations, fewer than the test expects", len(refs), len(webhooks))
			}
		})
	}
}

// Every pinned binding has a pinned role reference and at least one pinned subject, and the policy
// holds no VAP entry: a ValidatingAdmissionPolicy is not a matched kind.
func TestClusterObjectsHoldNoPolicyKinds(t *testing.T) {
	p := policyOf(t, "platform-cluster-objects")
	if strings.Contains(p.variable(t, "listed"), "ValidatingAdmissionPolicy") {
		t.Error("listed names an admission policy")
	}
	subjects := p.variable(t, "subjects")
	for _, ref := range singleQuotedIn(p.variable(t, "roleRefs")) {
		name, _, _ := strings.Cut(ref, "|")
		if !strings.Contains(subjects, "'"+name+"': ['") {
			t.Errorf("binding %s has no pinned subject", name)
		}
	}
}
