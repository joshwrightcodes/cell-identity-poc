package render

import (
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// TestArgocdGuardsRender checks, in every cluster, the objects that keep argocd closed: the
// admission policy and binding that allow three Secrets, the policy and binding that require the
// project cell or cell-app, the locked AppProject default, and the absence of the settings and the namespace
// that older cells used for child Applications.
func TestArgocdGuardsRender(t *testing.T) {
	t.Parallel()
	rootFile, err := os.ReadFile("../../bootstrap/root.yaml")
	if err != nil {
		t.Fatal(err)
	}
	rootApp, err := parseDocs(string(rootFile))
	if err != nil || len(rootApp) != 1 {
		t.Fatalf("read bootstrap/root.yaml: %d objects, %v", len(rootApp), err)
	}
	if got, _ := lookup(rootApp[0], "metadata", "labels", "argocd-agent.argoproj-labs.io/ignore-sync"); got != "true" {
		t.Errorf("the root Application ignore-sync label = %v, want \"true\"", got)
	}

	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			byComponent := map[string]map[string]object{}
			for _, c := range cr.components {
				objs := map[string]object{}
				for _, o := range c.objs {
					objs[objName(o)] = o
				}
				byComponent[c.name] = objs
			}

			argo := byComponent["argocd"]
			if v, ok := lookup(argo["ConfigMap argocd/argocd-cmd-params-cm"], "data", "application.namespaces"); ok {
				t.Errorf("application.namespaces = %v, want it unset", v)
			}
			if v, ok := lookup(argo["AppProject argocd/cell"], "spec", "sourceNamespaces"); ok {
				t.Errorf("AppProject cell sourceNamespaces = %v, want it unset", v)
			}
			// Case cell-app: the project of the app class carries no sourceNamespaces either, and the guard names it.
			if app := argo["AppProject argocd/cell-app"]; app != nil {
				if v, ok := lookup(app, "spec", "sourceNamespaces"); ok {
					t.Errorf("AppProject cell-app sourceNamespaces = %v, want it unset", v)
				}
			} else if roleOf[cr.name] == "cell" {
				t.Error("a cell renders no AppProject cell-app")
			}
			if msg, _ := lookup(get[[]any](t, argo["ValidatingAdmissionPolicy argocd-cell-project"], "spec", "validations")[0], "message"); !strings.Contains(fmt.Sprint(msg), "cell-app") {
				t.Errorf("the project guard message is %v, want it to name cell-app", msg)
			}
			ctrl := argo["StatefulSet argocd/argocd-application-controller"]
			if v, ok := lookup(ctrl, "spec", "template", "metadata", "annotations", "poc.internal/cmd-params-sha256"); ok {
				t.Errorf("the controller carries poc.internal/cmd-params-sha256 = %v", v)
			}

			policy := argo["ValidatingAdmissionPolicy argocd-secrets-allowed"]
			if policy == nil {
				t.Fatal("the argocd component renders no ValidatingAdmissionPolicy argocd-secrets-allowed")
			}
			rule := get[[]any](t, policy, "spec", "matchConstraints", "resourceRules")[0]
			if got := fmt.Sprint(get[[]any](t, rule, "resources")); got != "[secrets]" {
				t.Errorf("the policy matches resources %s, want [secrets]", got)
			}
			if got := fmt.Sprint(get[[]any](t, rule, "operations")); got != "[CREATE UPDATE]" {
				t.Errorf("the policy matches operations %s, want [CREATE UPDATE]", got)
			}
			if got := fmt.Sprint(get[[]any](t, rule, "apiGroups")); got != "[]" {
				t.Errorf("the policy matches apiGroups %s, want the core group [\"\"]", got)
			}
			if got := get[string](t, policy, "spec", "failurePolicy"); got != "Fail" {
				t.Errorf("the policy failurePolicy is %s, want Fail", got)
			}
			validations := get[[]any](t, policy, "spec", "validations")
			if len(validations) != 1 {
				t.Fatalf("the policy has %d validations, want 1", len(validations))
			}
			if got, want := get[string](t, validations[0], "expression"), "object.metadata.name in ['argocd-redis', 'argocd-secret', 'bundle-store']"; got != want {
				t.Errorf("the policy expression is %q, want %q", got, want)
			}
			binding := argo["ValidatingAdmissionPolicyBinding argocd-secrets-allowed"]
			if binding == nil {
				t.Fatal("the argocd component renders no binding argocd-secrets-allowed")
			}
			if got := fmt.Sprint(get[[]any](t, binding, "spec", "validationActions")); got != "[Deny]" {
				t.Errorf("the binding actions are %s, want [Deny]", got)
			}
			if got := get[string](t, binding, "spec", "policyName"); got != "argocd-secrets-allowed" {
				t.Errorf("the binding names the policy %q, want argocd-secrets-allowed", got)
			}
			if got := get[string](t, binding, "spec", "matchResources", "namespaceSelector", "matchLabels", "kubernetes.io/metadata.name"); got != "argocd" {
				t.Errorf("the binding selects the namespace %q, want argocd", got)
			}

			project := argo["ValidatingAdmissionPolicy argocd-cell-project"]
			if project == nil {
				t.Fatal("the argocd component renders no ValidatingAdmissionPolicy argocd-cell-project")
			}
			prule := get[[]any](t, project, "spec", "matchConstraints", "resourceRules")[0]
			if got := fmt.Sprint(get[[]any](t, prule, "resources"), get[[]any](t, prule, "apiGroups"), get[[]any](t, prule, "operations")); got != "[applications] [argoproj.io] [CREATE UPDATE]" {
				t.Errorf("the project policy matches %s, want applications of argoproj.io on CREATE and UPDATE", got)
			}
			var exprs []string
			for _, v := range get[[]any](t, project, "spec", "validations") {
				exprs = append(exprs, get[string](t, v, "expression"))
			}
			if want := []string{"object.spec.project in ['cell', 'cell-app']"}; !slices.Equal(exprs, want) || get[string](t, project, "spec", "failurePolicy") != "Fail" {
				t.Errorf("the project policy has %q with failurePolicy %v, want %q and Fail", exprs, lookupOr(project, "spec", "failurePolicy"), want)
			}
			pb := argo["ValidatingAdmissionPolicyBinding argocd-cell-project"]
			if pb == nil || fmt.Sprint(lookupOr(pb, "spec", "validationActions")) != "[Deny]" ||
				fmt.Sprint(lookupOr(pb, "spec", "matchResources", "namespaceSelector")) != "map[matchLabels:map[kubernetes.io/metadata.name:argocd]]" {
				t.Errorf("the project binding is %v, want Deny for argocd", pb)
			}

			def := argo["AppProject argocd/default"]
			if def == nil {
				t.Fatal("the argocd component renders no AppProject default")
			}
			if got, _ := lookup(def, "metadata", "labels", "argocd-agent.argoproj-labs.io/ignore-sync"); got != "true" {
				t.Errorf("AppProject default ignore-sync label = %v, want \"true\"", got)
			}
			for _, field := range []string{"sourceRepos", "destinations", "clusterResourceWhitelist", "namespaceResourceWhitelist"} {
				if v, ok := lookup(def, "spec", field); !ok || len(v.([]any)) != 0 {
					t.Errorf("AppProject default %s = %v, want an empty list", field, v)
				}
			}
			if got, _ := lookup(argo["ConfigMap argocd/argocd-cm"], "data", "admin.enabled"); got != "false" {
				t.Errorf("argocd-cm admin.enabled = %v, want \"false\"", got)
			}
		})
	}
}

// controllerRoleOf returns the ClusterRole argocd-application-controller of the argocd component of a
// cluster, and fails unless the component holds exactly one.
func controllerRoleOf(t *testing.T, cr *clusterRender) object {
	t.Helper()
	var found []object
	for _, c := range cr.components {
		if c.name != "argocd" {
			continue
		}
		for _, o := range c.objs {
			if o["kind"] == "ClusterRole" && lookupOr(o, "metadata", "name") == "argocd-application-controller" {
				found = append(found, o)
			}
		}
	}
	if len(found) != 1 {
		t.Fatalf("%s: the argocd component holds %d ClusterRoles argocd-application-controller, want 1", cr.name, len(found))
	}
	return found[0]
}

// TestArgocdRenderReplacesControllerRole checks that the argocd render holds the role that
// bundlectl controller-role prints for the role of the cluster, and not the upstream role.
func TestArgocdRenderReplacesControllerRole(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		role := roleOf[cr.name]
		t.Run(cr.name, func(t *testing.T) {
			cmd := exec.Command("go", "run", "./cmd/bundlectl", "controller-role", "--role", role)
			cmd.Dir = "../.."
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("bundlectl controller-role --role %s: %v", role, err)
			}
			wantObjs, err := parseDocs(string(out))
			if err != nil || len(wantObjs) != 1 {
				t.Fatalf("bundlectl controller-role prints %d objects, %v", len(wantObjs), err)
			}
			got := controllerRoleOf(t, cr)
			if jsonOf(t, got) != jsonOf(t, wantObjs[0]) {
				t.Errorf("the argocd render holds %s\nwant %s", jsonOf(t, got), jsonOf(t, wantObjs[0]))
			}
			for _, rule := range anyList(got["rules"]) {
				for _, v := range anyList(lookupOr(rule, "verbs")) {
					if v == "*" && role != "open" && fmt.Sprint(lookupOr(rule, "resources")) != "[ingresses/status]" {
						t.Errorf("the role holds the verb * in %v", rule)
					}
				}
			}
		})
	}
}

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

func stringList(v any) []string {
	var out []string
	for _, e := range anyList(v) {
		out = append(out, fmt.Sprint(e))
	}
	return out
}

// held is one rule of the controller role in the form of the coverage check.
type held struct {
	groups, resources, names, urls, verbs []string
}

func heldRules(role object) []held {
	var out []held
	for _, r := range anyList(role["rules"]) {
		out = append(out, held{stringList(lookupOr(r, "apiGroups")), stringList(lookupOr(r, "resources")), stringList(lookupOr(r, "resourceNames")),
			stringList(lookupOr(r, "nonResourceURLs")), stringList(lookupOr(r, "verbs"))})
	}
	return out
}

// hasVerb follows the API server: the verb * of a held rule covers every verb, and a required * needs a held *.
func hasVerb(have []string, want string) bool {
	return slices.Contains(have, "*") || slices.Contains(have, want)
}

// covers reports whether one rule of the controller role grants the verb on the group, resource and name.
func (h held) covers(group, resource, name, verb string) bool {
	if !hasVerb(h.verbs, verb) || len(h.urls) > 0 {
		return false
	}
	if !slices.Contains(h.groups, "*") && !slices.Contains(h.groups, group) {
		return false
	}
	base, _, _ := strings.Cut(resource, "/")
	if !slices.Contains(h.resources, "*") && !slices.Contains(h.resources, resource) && !slices.Contains(h.resources, base+"/*") {
		return false
	}
	return len(h.names) == 0 || (name != "" && slices.Contains(h.names, name))
}

func (h held) coversURL(url, verb string) bool {
	if !hasVerb(h.verbs, verb) {
		return false
	}
	for _, u := range h.urls {
		if u == "*" || u == url || strings.HasSuffix(u, "*") && strings.HasPrefix(url, strings.TrimSuffix(u, "*")) {
			return true
		}
	}
	return false
}

// missing lists what rule grants and the controller role does not hold.
func missing(have []held, rule any) []string {
	var out []string
	check := func(desc string, ok func(h held) bool) {
		for _, h := range have {
			if ok(h) {
				return
			}
		}
		out = append(out, desc)
	}
	verbs := stringList(lookupOr(rule, "verbs"))
	for _, url := range stringList(lookupOr(rule, "nonResourceURLs")) {
		for _, v := range verbs {
			check("url "+url+" "+v, func(h held) bool { return h.coversURL(url, v) })
		}
	}
	names := stringList(lookupOr(rule, "resourceNames"))
	if len(names) == 0 {
		names = []string{""}
	}
	for _, g := range stringList(lookupOr(rule, "apiGroups")) {
		for _, r := range stringList(lookupOr(rule, "resources")) {
			for _, n := range names {
				for _, v := range verbs {
					check(fmt.Sprintf("%q %s %q %s", g, r, n, v), func(h held) bool {
						if n == "" {
							return h.covers(g, r, "", v) && len(h.names) == 0
						}
						return h.covers(g, r, n, v)
					})
				}
			}
		}
	}
	return out
}

// builtinClusterRoles holds the rules of the ClusterRoles that a rendered binding references and no bundle
// renders. The rules are those of Kubernetes v1.37.0 (kubectl get clusterrole, read from the kind clusters).
// A reference to another name fails the tests, so that a new built-in role gets its rules pinned here.
var builtinClusterRoles = map[string][]any{
	"system:auth-delegator": {
		map[string]any{"apiGroups": []any{"authentication.k8s.io"}, "resources": []any{"tokenreviews"}, "verbs": []any{"create"}},
		map[string]any{"apiGroups": []any{"authorization.k8s.io"}, "resources": []any{"subjectaccessreviews"}, "verbs": []any{"create"}},
	},
}

// coreResourceOfKind maps the kinds of the core group that the bundles render to their resource.
var coreResourceOfKind = map[string]string{"ConfigMap": "configmaps", "Namespace": "namespaces", "Secret": "secrets",
	"ServiceAccount": "serviceaccounts", "Service": "services"}

type bundleRule struct {
	from string
	rule any
}

// bundleRules returns every rule of every Role and ClusterRole of the bundles of a cluster, apart from the
// controller role, and the rules of the built-in ClusterRoles that a binding of the bundles references.
func bundleRules(t *testing.T, cr *clusterRender) []bundleRule {
	t.Helper()
	var out []bundleRule
	rendered := map[string]bool{}
	referenced := map[string]bool{}
	for _, c := range cr.components {
		if c.kind != "bundle" {
			continue
		}
		for _, o := range c.objs {
			name := fmt.Sprint(lookupOr(o, "metadata", "name"))
			switch o["kind"] {
			case "ClusterRole", "Role":
				if o["kind"] == "ClusterRole" {
					rendered[name] = true
				}
				if o["kind"] == "ClusterRole" && name == "argocd-application-controller" {
					continue
				}
				for _, rule := range anyList(o["rules"]) {
					out = append(out, bundleRule{fmt.Sprintf("%s %s of %s", o["kind"], name, c.name), rule})
				}
			case "ClusterRoleBinding", "RoleBinding":
				if lookupOr(o, "roleRef", "kind") == "ClusterRole" {
					referenced[fmt.Sprint(lookupOr(o, "roleRef", "name"))] = true
				}
			}
		}
	}
	for name := range referenced {
		if rendered[name] {
			continue
		}
		rules, ok := builtinClusterRoles[name]
		if !ok {
			t.Errorf("%s: a binding references the ClusterRole %s, which no bundle renders and builtinClusterRoles does not hold", cr.name, name)
			continue
		}
		for _, rule := range rules {
			out = append(out, bundleRule{"built-in ClusterRole " + name, rule})
		}
	}
	return out
}

// TestControllerRoleCoversPlatformRoles checks that every rule of every ClusterRole and Role in the bundles
// of every cluster, and of every built-in ClusterRole that a binding references, is a subset of the controller
// role. The API server refuses to create a role that grants more than its writer holds, and the role of the
// controller has no escalate verb.
func TestControllerRoleCoversPlatformRoles(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			have := heldRules(controllerRoleOf(t, cr))
			rules := bundleRules(t, cr)
			for i, br := range rules {
				if m := missing(have, br.rule); len(m) > 0 {
					t.Errorf("%s rule %d: the controller role does not hold %v", br.from, i, m)
				}
			}
			if len(rules) < 50 {
				t.Errorf("checked %d rules, want at least 50", len(rules))
			}
		})
	}
}

// TestControllerRoleReachesNoLeftOutSubresource checks that no rule of the controller role of any cluster,
// the rules with the group * and the resource * included, grants a verb on a subresource that lets the
// controller reach into a pod, a node or a token.
func TestControllerRoleReachesNoLeftOutSubresource(t *testing.T) {
	t.Parallel()
	left := []string{"nodes/proxy", "pods/exec", "pods/attach", "pods/portforward", "pods/proxy", "services/proxy", "serviceaccounts/token"}
	verbs := []string{"get", "list", "watch", "create", "update", "patch", "delete", "deletecollection", "*"}
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			have := heldRules(controllerRoleOf(t, cr))
			for _, res := range left {
				for _, v := range verbs {
					for i, h := range have {
						if h.covers("", res, "", v) {
							t.Errorf("rule %d of the controller role grants %s on %s", i, v, res)
						}
					}
				}
			}
		})
	}
}

// TestControllerRoleHoldsNoUnusedWriteGroup checks that each group of the write rule is the group of a
// rendered object or of a rule that grants a write verb, and that every rendered object has a group the role
// writes. For the core group it checks the listed resources the same way, in both directions.
func TestControllerRoleHoldsNoUnusedWriteGroup(t *testing.T) {
	t.Parallel()
	writes := []string{"create", "update", "patch", "delete", "deletecollection", "*"}
	for _, cr := range renderAll(t) {
		open := roleOf[cr.name] == "open"
		t.Run(cr.name, func(t *testing.T) {
			role := controllerRoleOf(t, cr)
			used := map[string]bool{}
			usedCore := map[string]bool{}
			for _, c := range cr.components {
				if c.kind != "bundle" {
					continue
				}
				for _, o := range c.objs {
					g := groupOf(o)
					used[g] = true
					if g == "" {
						res, ok := coreResourceOfKind[fmt.Sprint(o["kind"])]
						if !ok {
							t.Errorf("the bundles render the core kind %v, which coreResourceOfKind does not know", o["kind"])
						}
						usedCore[res] = true
					}
				}
			}
			for _, br := range bundleRules(t, cr) {
				if !slices.ContainsFunc(stringList(lookupOr(br.rule, "verbs")), func(v string) bool { return slices.Contains(writes, v) }) {
					continue
				}
				for _, g := range stringList(lookupOr(br.rule, "apiGroups")) {
					used[g] = true
					if g == "" {
						for _, r := range stringList(lookupOr(br.rule, "resources")) {
							usedCore[r] = true
						}
					}
				}
			}
			for _, h := range heldRules(role) {
				if !slices.Contains(h.verbs, "create") || len(h.groups) == 1 && h.groups[0] == "admissionregistration.k8s.io" {
					continue
				}
				if len(h.groups) == 1 && h.groups[0] == "" {
					for _, r := range h.resources {
						if !open && !usedCore[r] {
							t.Errorf("the controller role writes the core resource %q, which no object or rule of the bundles uses", r)
						}
					}
					for r := range usedCore {
						if !slices.Contains(h.resources, r) {
							t.Errorf("the bundles use the core resource %q, which the controller role does not write", r)
						}
					}
					continue
				}
				if len(h.resources) != 1 || h.resources[0] != "*" {
					continue
				}
				for _, g := range h.groups {
					if !open && !used[g] {
						t.Errorf("the controller role writes group %q, which no object or rule of the bundles uses", g)
					}
				}
				for g := range used {
					if g != "" && !slices.Contains(h.groups, g) && g != "admissionregistration.k8s.io" {
						t.Errorf("the bundles use group %q, which the controller role does not write", g)
					}
				}
			}
		})
	}
}

// readGroupsOf returns the groups that the controller role reads with the resource *, and whether the core
// group is read through a resource list.
func readGroupsOf(role object) (groups []string, core bool) {
	for _, h := range heldRules(role) {
		if !slices.Contains(h.verbs, "get") || len(h.urls) > 0 {
			continue
		}
		if slices.Contains(h.groups, "") && len(h.resources) > 0 {
			core = true
		}
		if slices.Contains(h.resources, "*") {
			groups = append(groups, h.groups...)
		}
	}
	return groups, core
}

// TestControllerRoleReadsEveryRenderedGroup checks that every spec.group of every CRD and every API group of
// every object, in the bundle, harness and link renders of each cluster, is read by the controller role. A
// group that the role does not read can stop the cluster cache of Argo CD.
func TestControllerRoleReadsEveryRenderedGroup(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			groups, core := readGroupsOf(controllerRoleOf(t, cr))
			if !core || len(groups) < 20 {
				t.Fatalf("the role reads %d groups, core %v", len(groups), core)
			}
			seen := 0
			for _, c := range cr.components {
				for _, o := range c.objs {
					seen++
					want := []string{groupOf(o)}
					if o["kind"] == "CustomResourceDefinition" {
						want = append(want, fmt.Sprint(lookupOr(o, "spec", "group")))
					}
					for _, g := range want {
						if g != "" && !slices.Contains(groups, g) {
							t.Errorf("%s of %s: %v %v has the group %q, which the controller role does not read", c.name, cr.name, o["kind"], lookupOr(o, "metadata", "name"), g)
						}
					}
				}
			}
			if seen < 200 {
				t.Errorf("checked %d objects, want at least 200", seen)
			}
		})
	}
}

// TestArgocdCMRespectsRBAC pins resource.respectRBAC: normal in argocd-cm of every cluster, so that a group
// that the controller cannot list is skipped and does not stop the cluster cache.
func TestArgocdCMRespectsRBAC(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			for _, c := range cr.components {
				if c.name != "argocd" {
					continue
				}
				for _, o := range c.objs {
					if o["kind"] == "ConfigMap" && lookupOr(o, "metadata", "name") == "argocd-cm" {
						if got := lookupOr(o, "data", "resource.respectRBAC"); got != "normal" {
							t.Errorf("argocd-cm resource.respectRBAC = %v, want normal", got)
						}
						return
					}
				}
			}
			t.Error("the argocd component renders no argocd-cm")
		})
	}
}
