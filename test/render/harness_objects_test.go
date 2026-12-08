package render

import (
	"fmt"
	"slices"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/admission"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

// bundleClusterKinds are the kinds that the engine pins by name in a platform bundle.
var bundleClusterKinds = []string{"ClusterRole", "ClusterRoleBinding", "ValidatingWebhookConfiguration", "MutatingWebhookConfiguration",
	"ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding"}

// TestHarnessClusterObjectsComplete checks that every cluster object that a harness or link component of a
// cell or cp cluster renders, and every admission object of bundlectl admission, is in harnessClusterObjects
// of its role, and that each entry of the list is rendered by some cluster of the role.
func TestHarnessClusterObjectsComplete(t *testing.T) {
	t.Parallel()
	p := bundle.DefaultPolicy()
	rules, err := admission.Load()
	if err != nil {
		t.Fatal(err)
	}
	subjects, err := admission.ParseSubjects("cell-identity-system/celld=celld argocd/argocd-agent=argocd-agent", "envd=envd-system/envd")
	if err != nil {
		t.Fatal(err)
	}
	rendered := map[string]map[bundle.ObjectRef]string{"cell": {}, "cp": {}}
	for _, cr := range renderAll(t) {
		role := roleOf[cr.name]
		if role == "open" {
			continue
		}
		for _, c := range cr.components {
			if c.kind == "bundle" {
				continue
			}
			for _, o := range c.objs {
				kind := fmt.Sprint(o["kind"])
				if slices.Contains(bundleClusterKinds, kind) {
					rendered[role][bundle.ObjectRef{Kind: kind, Name: fmt.Sprint(lookupOr(o, "metadata", "name"))}] = cr.name + "/" + c.name
				}
			}
		}
		docs, err := admission.Render(rules, admission.Inputs{Role: role, Cluster: cr.name, Subjects: subjects})
		if err != nil {
			t.Fatal(err)
		}
		if len(docs) != 12 {
			t.Errorf("bundlectl admission --role %s renders %d objects, want 6 policies and 6 bindings", role, len(docs))
		}
		for _, d := range docs {
			rendered[role][bundle.ObjectRef{Kind: fmt.Sprint(d["kind"]), Name: fmt.Sprint(lookupOr(d, "metadata", "name"))}] = "admission"
		}
	}
	for role, objs := range rendered {
		listed := map[bundle.ObjectRef]bool{}
		for _, h := range p.Roles[role].HarnessClusterObjects {
			listed[h] = true
		}
		if len(objs) < 16 {
			t.Fatalf("role %s: found %d harness cluster objects", role, len(objs))
		}
		for ref, from := range objs {
			if !listed[ref] {
				t.Errorf("role %s: %s %s from %s is not in harnessClusterObjects", role, ref.Kind, ref.Name, from)
			}
		}
		for ref := range listed {
			if _, ok := objs[ref]; !ok {
				t.Errorf("role %s: harnessClusterObjects lists %s %s, which no render of the role holds", role, ref.Kind, ref.Name)
			}
		}
	}
}
