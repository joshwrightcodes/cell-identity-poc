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
			if got := fmt.Sprint(lookupOr(rules[0], "apiGroups"), lookupOr(rules[0], "resources"), lookupOr(rules[0], "resourceNames"), lookupOr(rules[0], "verbs")); got != fmt.Sprintf("[] [configmaps] [%s] [get update]", row.configMap) {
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
