package render

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

// trustBundleRows are the four trust bundles of a cell: the namespace, the ConfigMap that celld writes, the Deployment that reads
// it and the component whose render holds both.
var trustBundleRows = []struct{ namespace, configMap, owner, component string }{
	{"cell-identity-system", "spire-trust-bundle", "celld", "cell-identity"},
	{"argocd", "spire-trust-bundle-argocd-agent", "argocd-agent", "argocd-agent"},
	{"mesh-view-system", "spire-trust-bundle-mesh-view", "mesh-view", "mesh-view"},
	{"observability-system", "spire-trust-bundle-otel-uplink", "otel-uplink", "otel-uplink"},
}

// TestCelldTrustBundleRole: each component of a cell renders Role celld-trust-bundle for its own namespace. The Role has get and update
// on the one bundle ConfigMap and patch on the one owner Deployment, always through resourceNames, and nothing else. The binding
// names ServiceAccount cell-identity-system/celld only. The bundle and the owner are objects of the same render.
func TestCelldTrustBundleRole(t *testing.T) {
	t.Parallel()
	for _, row := range trustBundleRows {
		t.Run(row.namespace, func(t *testing.T) {
			objs := clusterComponent(t, "dev-cell-1", row.component)
			role := objs["Role "+row.namespace+"/celld-trust-bundle"]
			if role == nil {
				t.Fatalf("no Role celld-trust-bundle in %v", keysOfObjects(objs))
			}
			rules := get[[]any](t, role, "rules")
			if len(rules) != 2 {
				t.Fatalf("the Role has %d rules, want 2: %v", len(rules), rules)
			}
			for _, r := range rules {
				if names, _ := lookupOr(r, "resourceNames").([]any); len(names) != 1 {
					t.Errorf("rule %v has no single resourceNames entry", r)
				}
			}
			if g, _ := lookupOr(rules[0], "apiGroups").([]any); !slices.Equal(g, []any{""}) {
				t.Errorf("rule 1 has the API groups %#v, want the core group", g)
			}
			if got := fmt.Sprint(lookupOr(rules[0], "resources"), lookupOr(rules[0], "resourceNames"), lookupOr(rules[0], "verbs")); got != fmt.Sprintf("[configmaps] [%s] [get update]", row.configMap) {
				t.Errorf("rule 1 is %v, want get and update on configmaps %s", rules[0], row.configMap)
			}
			if got := fmt.Sprint(lookupOr(rules[1], "apiGroups"), lookupOr(rules[1], "resources"), lookupOr(rules[1], "resourceNames"), lookupOr(rules[1], "verbs")); got != fmt.Sprintf("[apps] [deployments] [%s] [patch]", row.owner) {
				t.Errorf("rule 2 is %v, want patch on deployments %s", rules[1], row.owner)
			}
			binding := objs["RoleBinding "+row.namespace+"/celld-trust-bundle"]
			if binding == nil {
				t.Fatalf("no RoleBinding celld-trust-bundle in %v", keysOfObjects(objs))
			}
			if got := get[string](t, binding, "roleRef", "kind") + "/" + get[string](t, binding, "roleRef", "name"); got != "Role/celld-trust-bundle" {
				t.Errorf("the binding names %s", got)
			}
			if got := fmt.Sprint(get[[]any](t, binding, "subjects")); got != "[map[kind:ServiceAccount name:celld namespace:cell-identity-system]]" {
				t.Errorf("the binding subjects are %s, want the ServiceAccount cell-identity-system/celld only", got)
			}
			if objs["ConfigMap "+row.namespace+"/"+row.configMap] == nil || objs["Deployment "+row.namespace+"/"+row.owner] == nil {
				t.Errorf("the render holds no ConfigMap %s or no Deployment %s that the Role names: %v", row.configMap, row.owner, keysOfObjects(objs))
			}
			for key, o := range objs {
				if strings.HasPrefix(key, "Role ") || strings.HasPrefix(key, "ClusterRole ") {
					if o["kind"] == "Role" && lookupOr(o, "metadata", "name") == "celld-trust-bundle" && lookupOr(o, "metadata", "namespace") != row.namespace {
						t.Errorf("%s is outside the namespace of the component", key)
					}
				}
			}
		})
	}
}

// TestCelldTrustBundleRoleOnlyInCells: no render of dev-cp or management holds Role celld-trust-bundle, and the cells hold it four times.
func TestCelldTrustBundleRoleOnlyInCells(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		var found []string
		for _, c := range cr.components {
			for _, o := range c.objs {
				if lookupOr(o, "metadata", "name") == "celld-trust-bundle" {
					found = append(found, objName(o))
				}
			}
		}
		slices.Sort(found)
		switch cr.name {
		case "dev-cp", "management":
			if len(found) != 0 {
				t.Errorf("%s holds %v, want no celld-trust-bundle", cr.name, found)
			}
		default:
			if len(found) != 8 {
				t.Errorf("%s holds %v, want a Role and a RoleBinding in each of four namespaces", cr.name, found)
			}
		}
	}
}

// TestCelldOwnerRestartOnlyPolicy: the cell render holds a ValidatingAdmissionPolicy and binding that let celld change a trust bundle
// owner only by the restart annotation of the pod template. The repo has no CEL evaluator, so the test asserts the expression text,
// the match and the failure mode, and the gate of M11 exercises the policy on a live cell. dev-cp and management render neither object.
func TestCelldOwnerRestartOnlyPolicy(t *testing.T) {
	t.Parallel()
	objs := clusterComponent(t, "dev-cell-1", "cell-identity")
	policy := objs["ValidatingAdmissionPolicy celld-owner-restart-only"]
	binding := objs["ValidatingAdmissionPolicyBinding celld-owner-restart-only"]
	if policy == nil || binding == nil {
		t.Fatalf("the cell render holds no policy or binding celld-owner-restart-only: %v", keysOfObjects(objs))
	}
	if lookupOr(policy, "spec", "failurePolicy") != "Fail" || fmt.Sprint(lookupOr(binding, "spec", "validationActions")) != "[Deny]" ||
		lookupOr(binding, "spec", "policyName") != "celld-owner-restart-only" {
		t.Errorf("failurePolicy %v, actions %v, policy %v; want Fail, [Deny] and the policy name", lookupOr(policy, "spec", "failurePolicy"),
			lookupOr(binding, "spec", "validationActions"), lookupOr(binding, "spec", "policyName"))
	}
	rules := get[[]any](t, policy, "spec", "matchConstraints", "resourceRules")
	if len(rules) != 1 || fmt.Sprint(lookupOr(rules[0], "apiGroups"), lookupOr(rules[0], "operations"), lookupOr(rules[0], "resources")) != "[apps] [UPDATE] [deployments]" {
		t.Errorf("resource rules are %v, want UPDATE of apps deployments only", rules)
	}
	cond := get[[]any](t, policy, "spec", "matchConditions")
	if len(cond) != 1 || lookupOr(cond[0], "expression") != `request.userInfo.username == "system:serviceaccount:cell-identity-system:celld"` {
		t.Errorf("match conditions are %v, want the celld ServiceAccount only", cond)
	}
	sel := get[[]any](t, binding, "spec", "matchResources", "namespaceSelector", "matchExpressions")
	if len(sel) != 1 || lookupOr(sel[0], "key") != "kubernetes.io/metadata.name" || lookupOr(sel[0], "operator") != "In" ||
		!slices.Equal(strList(t, lookupOr(sel[0], "values")), []string{"cell-identity-system", "argocd", "mesh-view-system", "observability-system"}) {
		t.Errorf("namespace selector is %v, want the four namespaces of the trust bundle owners", sel)
	}
	var exprs []string
	for _, v := range get[[]any](t, policy, "spec", "validations") {
		exprs = append(exprs, get[string](t, v, "expression"))
	}
	all := strings.Join(exprs, "\n")
	for _, f := range []string{"replicas", "minReadySeconds", "revisionHistoryLimit", "progressDeadlineSeconds", "paused", "selector", "strategy"} {
		if !strings.Contains(all, "object.spec."+f+" == oldObject.spec."+f) {
			t.Errorf("no validation compares spec.%s", f)
		}
	}
	for _, want := range []string{"object.spec.template.spec == oldObject.spec.template.spec", "variables.newTemplateLabels == variables.oldTemplateLabels",
		"variables.newLabels == variables.oldLabels && variables.newAnnotations == variables.oldAnnotations",
		"k != 'cell.poc.internal/trust-bundle-sha256'"} {
		if !strings.Contains(all, want) {
			t.Errorf("no validation holds %q", want)
		}
	}
	if n := strings.Count(all, "cell.poc.internal/"); n != 2 {
		t.Errorf("the validations name a cell.poc.internal key %d times, want the restart annotation twice (new and old)", n)
	}

	for _, cr := range renderAll(t) {
		if cr.name != "dev-cp" && cr.name != "management" {
			continue
		}
		for _, c := range cr.components {
			for _, o := range c.objs {
				if lookupOr(o, "metadata", "name") == "celld-owner-restart-only" {
					t.Errorf("%s renders %s", cr.name, objName(o))
				}
			}
		}
	}
}
