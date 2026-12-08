package render

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundleapply"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

const harnessLabel = "cell.poc.internal/harness"

// conftestData writes the data directory that conftest loads: allow.json as data.allow, the context of the
// role and the component as data.context, the live harness NetworkPolicies as data.harness, when scope is
// not nil, the scope of custom kinds as data.scope and, when accounts is not nil, the ServiceAccounts of the
// component as data.serviceAccounts. conftest loads a file under the path of its directory. It reads no
// data.scope and no data.serviceAccounts unless the test gives them.
func conftestData(t *testing.T, role, component string, nps []map[string]string, scope map[string][]string, accounts []map[string]string) string {
	t.Helper()
	return conftestDataSet(t, role, component, nps, scope, accounts, nil)
}

// conftestDataSet is conftestData with the namespaces that hold a default-deny policy in some component of the
// set, as data.set.defaultDeny. It writes no data.set when denies is nil.
func conftestDataSet(t *testing.T, role, component string, nps []map[string]string, scope map[string][]string, accounts []map[string]string, denies []string) string {
	t.Helper()
	dir := t.TempDir()
	allow, err := os.ReadFile("../../internal/bundle/allow.json")
	if err != nil {
		t.Fatal(err)
	}
	write := func(name string, v any) {
		b, ok := v.([]byte)
		if !ok {
			var err error
			if b, err = json.Marshal(v); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(dir, name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name, "data.json"), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("allow", allow)
	write("context", map[string]string{"role": role, "component": component})
	if nps == nil {
		nps = []map[string]string{}
	}
	write("harness", map[string]any{"networkPolicies": nps})
	if scope != nil {
		write("scope", scope)
	}
	if accounts != nil {
		write("serviceAccounts", accounts)
	}
	if denies != nil {
		write("set", map[string]any{"defaultDeny": denies})
	}
	return dir
}

// conftestDeny runs conftest with bundle.rego over files and returns the deny messages of each file, as a
// sorted list of "reason:detail". Every file appears in the result, with an empty list when nothing is denied.
func conftestDeny(t *testing.T, data string, files ...string) map[string][]string {
	t.Helper()
	testtool.Need(t, "conftest")
	args := append([]string{"test", "--policy", "../../internal/bundleapply/policy", "--namespace", "bundle.allow",
		"--data", data, "--output", "json", "--no-color"}, files...)
	cmd := exec.Command("conftest", args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	// Exit status 1 means that a file has a failure, which the output lists. Any other failure is an error.
	if err := cmd.Run(); err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			t.Fatalf("conftest: %v\n%s", err, stderr.String())
		}
	}
	var res []struct {
		Filename string
		Failures []struct{ Msg string }
	}
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("conftest output is not JSON: %v\n%s\n%s", err, stdout.String(), stderr.String())
	}
	out := map[string][]string{}
	for _, f := range files {
		out[f] = []string{}
	}
	for _, r := range res {
		for _, f := range r.Failures {
			out[r.Filename] = append(out[r.Filename], f.Msg)
		}
	}
	for k := range out {
		slices.Sort(out[k])
	}
	return out
}

// harnessPolicies lists the NetworkPolicies with a harness label in the harness and link components of a
// cluster, as the engine reads them from the live cluster.
func harnessPolicies(cr *clusterRender) []map[string]string {
	var out []map[string]string
	for _, c := range cr.components {
		if c.kind == "bundle" {
			continue
		}
		for _, o := range c.objs {
			if o["kind"] != "NetworkPolicy" {
				continue
			}
			if _, ok := lookup(o, "metadata", "labels", harnessLabel); !ok {
				continue
			}
			out = append(out, map[string]string{"namespace": fmt.Sprint(lookupOr(o, "metadata", "namespace")), "name": fmt.Sprint(lookupOr(o, "metadata", "name"))})
		}
	}
	return out
}

func harnessRefs(nps []map[string]string) bundleapply.HarnessRefs {
	var h bundleapply.HarnessRefs
	for _, n := range nps {
		h.NetworkPolicies = append(h.NetworkPolicies, bundleapply.ObjectRef{Namespace: n["namespace"], Name: n["name"]})
	}
	return h
}

// scopeOf lists the custom kinds that the CRDs among objs define, as the engine reads them (group/Kind).
func scopeOf(objs []map[string]any) map[string][]string {
	scope := map[string][]string{"cluster": {}, "namespaced": {}}
	for _, o := range objs {
		if o["kind"] != "CustomResourceDefinition" {
			continue
		}
		spec, _ := o["spec"].(map[string]any)
		names, _ := spec["names"].(map[string]any)
		key := fmt.Sprintf("%v/%v", spec["group"], names["kind"])
		switch spec["scope"] {
		case "Cluster":
			scope["cluster"] = append(scope["cluster"], key)
		case "Namespaced":
			scope["namespaced"] = append(scope["namespaced"], key)
		}
	}
	return scope
}

// accountsOf lists the ServiceAccounts among objs, as the engine reads them for the component (namespace and
// name of each core ServiceAccount).
func accountsOf(objs []map[string]any) []map[string]string {
	out := []map[string]string{}
	for _, o := range objs {
		if o["kind"] != "ServiceAccount" || o["apiVersion"] != "v1" {
			continue
		}
		out = append(out, map[string]string{"namespace": fmt.Sprint(lookupOr(o, "metadata", "namespace")), "name": fmt.Sprint(lookupOr(o, "metadata", "name"))})
	}
	return out
}

// pendingRefusals lists the objects of a real bundle that the engine refuses until the component is
// narrowed. The test checks each refusal, then checks the rest of the bundle without the object.
var pendingRefusals = map[string]struct{ kind, name, refusal string }{
	"argocd": {"ClusterRole", "argocd-application-controller", "component_not_allowed:cluster_role_verb"},
}

// withoutObject returns objs without the object of kind and name.
func withoutObject(objs []map[string]any, kind, name string) []map[string]any {
	var out []map[string]any
	for _, o := range objs {
		if o["kind"] == kind && lookupOr(o, "metadata", "name") == name {
			continue
		}
		out = append(out, o)
	}
	return out
}

// TestRealBundlesPassPolicy runs conftest with bundle.rego over the canonical form of every rendered bundle of
// the roles cell and cp, with allow.json, the role and the component, and the harness NetworkPolicies of the
// cluster, and expects no denial. Each render must first have a canonical form, as the applier requires. The
// scope of custom kinds comes from the CRDs of the same bundle, as the engine learns it. The namespaces that
// hold a default-deny policy come from every bundle of the cluster, as the applier reads them from the set. The
// test runs the engine over the same objects too.
func TestRealBundlesPassPolicy(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		role := roleOf[cr.name]
		if role == "open" {
			continue
		}
		t.Run(cr.name, func(t *testing.T) {
			nps := harnessPolicies(cr)
			checker, err := bundleapply.NewChecker(role, bundle.DefaultPolicy(), harnessRefs(nps))
			if err != nil {
				t.Fatal(err)
			}
			var all []bundleapply.Object
			for _, c := range cr.components {
				if c.kind != "bundle" {
					continue
				}
				objs, err := bundle.DecodeManifests([]byte(c.raw), bundle.MaxObjects)
				if err != nil {
					t.Fatalf("the render of %s has no canonical form: %v", c.name, err)
				}
				for _, o := range objs {
					obj, ok := decodeObject(o)
					if !ok {
						t.Fatalf("the render of %s holds an object that the engine cannot decode", c.name)
					}
					all = append(all, obj)
				}
			}
			denies := bundleapply.DefaultDenyNamespaces(all)
			if denies == nil {
				denies = []string{}
			}
			checker.AddDefaultDenies(denies)
			checked := 0
			for _, c := range cr.components {
				if c.kind != "bundle" {
					continue
				}
				checked++
				t.Run(c.name, func(t *testing.T) {
					objs, err := bundle.DecodeManifests([]byte(c.raw), bundle.MaxObjects)
					if err != nil {
						t.Fatalf("the render of %s has no canonical form: %v", c.name, err)
					}
					if p, ok := pendingRefusals[c.name]; ok {
						full, err := bundle.Canonical(objs)
						if err != nil {
							t.Fatal(err)
						}
						decoded, err := bundleapply.DecodeCanonical(full, bundle.MaxObjects)
						if err != nil {
							t.Fatal(err)
						}
						var r *bundleapply.Refusal
						if err := checker.Check(context.Background(), c.name, decoded); !errors.As(err, &r) || r.Reason+":"+r.Detail != p.refusal {
							t.Fatalf("the engine gives %v for %s of %s, want %s", err, c.name, cr.name, p.refusal)
						}
						objs = withoutObject(objs, p.kind, p.name)
					}
					canon, err := bundle.Canonical(objs)
					if err != nil {
						t.Fatal(err)
					}
					file := filepath.Join(t.TempDir(), bundle.ManifestsFile)
					if err := os.WriteFile(file, canon, 0o644); err != nil {
						t.Fatal(err)
					}
					data := conftestDataSet(t, role, c.name, nps, scopeOf(objs), accountsOf(objs), denies)
					if denied := conftestDeny(t, data, file)[file]; len(denied) > 0 {
						t.Errorf("conftest refuses %s of %s (%s): %v", c.name, cr.name, role, denied)
					}
					decoded, err := bundleapply.DecodeCanonical(canon, bundle.MaxObjects)
					if err != nil {
						t.Fatalf("the engine refuses the canonical bytes of %s: %v", c.name, err)
					}
					if err := checker.Check(context.Background(), c.name, decoded); err != nil {
						t.Errorf("the engine refuses %s of %s: %v", c.name, cr.name, err)
					}
				})
			}
			if checked == 0 {
				t.Fatal("the cluster has no bundle")
			}
		})
	}
}

// decodeObject turns one rendered object into the engine form.
func decodeObject(o map[string]any) (bundleapply.Object, bool) {
	canon, err := bundle.Canonical([]map[string]any{o})
	if err != nil {
		return bundleapply.Object{}, false
	}
	objs, err := bundleapply.DecodeCanonical(canon, bundle.MaxObjects)
	if err != nil || len(objs) != 1 {
		return bundleapply.Object{}, false
	}
	return objs[0], true
}

// engineVerdict returns "" when the engine accepts the objects, and "reason:detail" of its refusal. The bool
// is true when the refusal comes from the decoder, which the policy does not hold.
func engineVerdict(t *testing.T, checker *bundleapply.Checker, component string, data []byte) (string, bool) {
	t.Helper()
	objs, err := bundleapply.Decode(data, bundle.MaxObjects)
	if err == nil {
		err = checker.Check(context.Background(), component, objs)
	} else {
		var r *bundleapply.Refusal
		if !errors.As(err, &r) {
			t.Fatalf("decode: %v", err)
		}
		return r.Reason + ":" + r.Detail, true
	}
	if err == nil {
		return "", false
	}
	var r *bundleapply.Refusal
	if !errors.As(err, &r) {
		t.Fatalf("check: %v", err)
	}
	return r.Reason + ":" + r.Detail, false
}

// TestConftestMatchesEngine compares, for each fixture of the policy tests of the engine and for several
// roles and components, the deny set of conftest with the refusal of bundleapply.Checker. An object that the
// engine accepts has an empty deny set, and an object that it refuses has a deny set that holds its refusal
// (the engine reports the most specific denial of its set).
//
// Three differences are part of the contract, and the test states each one.
//   - conftest has no data.scope, so it treats a custom kind as unknown scope unless the test passes the scope
//     of the CRDs that the engine learns from the bundle.
//   - conftest has no data.serviceAccounts, so it refuses an app pod that names any ServiceAccount other than
//     default unless the test passes the ServiceAccounts of the component, which the engine reads from its objects.
//   - The decoder refuses a document with items (items_list), a List (list) and other layouts before it runs
//     the policy, so the policy alone accepts them. The applier and bundlectl decode first, so no render
//     reaches conftest in that form.
func TestConftestMatchesEngine(t *testing.T) {
	t.Parallel()
	testtool.Need(t, "conftest")
	fixtures, err := filepath.Glob("../../internal/bundleapply/testdata/*/*.yaml")
	if err != nil || len(fixtures) < 50 {
		t.Fatalf("fixtures: %d, %v", len(fixtures), err)
	}
	refs := map[string][]map[string]string{
		"cell": {{"namespace": "cell-system", "name": "plane-celld-store"}, {"namespace": "argocd", "name": "argocd-agent"}},
		"cp":   {{"namespace": "relay-system", "name": "plane-cells"}, {"namespace": "spire-system", "name": "plane-cells"}},
		"open": nil,
	}
	pairs := []struct{ role, component string }{
		{"cell", "namespaces"}, {"cell", "apps-sample"}, {"cell", "argocd"}, {"cell", "network-policy"}, {"cell", "nope"},
		{"cp", "spire-server"}, {"cp", "namespaces"}, {"cp", "external-secrets"}, {"open", "namespaces"},
	}
	for _, p := range pairs {
		t.Run(p.role+"/"+p.component, func(t *testing.T) {
			checker, err := bundleapply.NewChecker(p.role, bundle.DefaultPolicy(), harnessRefs(refs[p.role]))
			if err != nil {
				t.Fatal(err)
			}
			denied := conftestDeny(t, conftestData(t, p.role, p.component, refs[p.role], nil, nil), fixtures...)
			compared := 0
			for _, f := range fixtures {
				data, err := os.ReadFile(f)
				if err != nil {
					t.Fatal(err)
				}
				verdict, fromDecoder := engineVerdict(t, checker, p.component, data)
				set := denied[f]
				name := filepath.Base(filepath.Dir(f)) + "/" + strings.TrimSuffix(filepath.Base(f), ".yaml")
				switch {
				case fromDecoder:
					t.Errorf("%s: the decoder refuses a fixture: %s", name, verdict)
				case verdict == "" && len(set) != 0:
					t.Errorf("%s: the engine accepts, conftest denies %v", name, set)
				case verdict != "" && !slices.Contains(set, verdict):
					t.Errorf("%s: the engine refuses %s, conftest denies %v", name, verdict, set)
				case verdict != "" && len(set) == 1 && set[0] != verdict:
					t.Errorf("%s: the engine refuses %s, conftest denies only %v", name, verdict, set)
				}
				compared++
			}
			if compared != len(fixtures) {
				t.Fatalf("compared %d of %d fixtures", compared, len(fixtures))
			}
		})
	}

	// The decoder differences. conftest accepts each document, and the engine refuses it before the policy.
	t.Run("items_list", func(t *testing.T) {
		checker, err := bundleapply.NewChecker("cell", bundle.DefaultPolicy(), bundleapply.HarnessRefs{})
		if err != nil {
			t.Fatal(err)
		}
		// conftest is what the policy alone says. The ConfigMap with items passes it, which is the dangerous case:
		// Argo CD would apply the inner ClusterRoleBinding. The two list kinds are unknown kinds to the policy.
		cases := map[string]struct {
			doc, detail string
			conftest    []string
		}{
			"configmap_with_items": {"apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: apps-sample}\n" +
				"items:\n- apiVersion: rbac.authorization.k8s.io/v1\n  kind: ClusterRoleBinding\n  metadata: {name: x}\n", "items_list", []string{}},
			"configmaplist": {"apiVersion: v1\nkind: ConfigMapList\nmetadata: {name: a, namespace: apps-sample}\nitems: []\n", "items_list",
				[]string{"component_not_allowed:kind_unknown_scope"}},
			"list": {"apiVersion: v1\nkind: List\nitems: []\n", "list", []string{"component_not_allowed:kind_unknown_scope"}},
		}
		dir := t.TempDir()
		var files []string
		for name, c := range cases {
			f := filepath.Join(dir, name+".yaml")
			if err := os.WriteFile(f, []byte(c.doc), 0o644); err != nil {
				t.Fatal(err)
			}
			files = append(files, f)
		}
		set := conftestDeny(t, conftestData(t, "cell", "apps-sample", nil, nil, nil), files...)
		for name, c := range cases {
			f := filepath.Join(dir, name+".yaml")
			verdict, fromDecoder := engineVerdict(t, checker, "apps-sample", []byte(c.doc))
			if verdict != "component_not_allowed:"+c.detail || !fromDecoder {
				t.Errorf("%s: the engine gives %q (decoder %v), want component_not_allowed:%s from the decoder", name, verdict, fromDecoder, c.detail)
			}
			if !slices.Equal(set[f], c.conftest) {
				t.Errorf("%s: conftest denies %v, want %v (the policy holds no rule for %s)", name, set[f], c.conftest, c.detail)
			}
		}
		// A render goes through the decoder before conftest, so these forms never reach it.
		for name, c := range cases {
			if _, err := bundle.DecodeManifests([]byte(c.doc), 10); err == nil {
				t.Errorf("%s: bundle.DecodeManifests accepts it, so bundlectl would pack it", name)
			}
		}
	})

	t.Run("custom_kind_scope", func(t *testing.T) {
		crd := "apiVersion: apiextensions.k8s.io/v1\nkind: CustomResourceDefinition\nmetadata: {name: widgets.example.invalid}\n" +
			"spec: {group: example.invalid, scope: Namespaced, names: {kind: Widget, plural: widgets}}\n"
		cr := "apiVersion: example.invalid/v1\nkind: Widget\nmetadata: {name: w, namespace: apps-demo}\n"
		file := filepath.Join(t.TempDir(), "set.yaml")
		if err := os.WriteFile(file, []byte(crd+"---\n"+cr), 0o644); err != nil {
			t.Fatal(err)
		}
		checker, err := bundleapply.NewChecker("cell", bundle.DefaultPolicy(), bundleapply.HarnessRefs{})
		if err != nil {
			t.Fatal(err)
		}
		if verdict, _ := engineVerdict(t, checker, "namespaces", []byte(crd+"---\n"+cr)); verdict != "" {
			t.Errorf("the engine refuses a CRD with its custom resource: %s", verdict)
		}
		without := conftestDeny(t, conftestData(t, "cell", "namespaces", nil, nil, nil), file)[file]
		if !slices.Equal(without, []string{"component_not_allowed:kind_unknown_scope"}) {
			t.Errorf("conftest with no scope denies %v, want only kind_unknown_scope for the custom resource", without)
		}
		with := conftestDeny(t, conftestData(t, "cell", "namespaces", nil, map[string][]string{"cluster": {}, "namespaced": {"example.invalid/Widget"}}, nil), file)[file]
		if len(with) != 0 {
			t.Errorf("conftest with the scope of the CRD denies %v, want none", with)
		}
	})

	// The engine reads the ServiceAccounts of the checked component from its objects. conftest reads them from
	// data.serviceAccounts, and without that list it refuses every account other than default.
	t.Run("own_service_account", func(t *testing.T) {
		sa := "apiVersion: v1\nkind: ServiceAccount\nmetadata: {name: client, namespace: apps-sample}\n"
		dep := "apiVersion: apps/v1\nkind: Deployment\nmetadata: {name: w, namespace: apps-sample}\n" +
			"spec:\n  selector: {matchLabels: {app: w}}\n  template:\n    metadata: {labels: {app: w}}\n" +
			"    spec: {serviceAccountName: client, containers: [{name: w, image: registry.invalid/w}]}\n"
		file := filepath.Join(t.TempDir(), "set.yaml")
		if err := os.WriteFile(file, []byte(sa+"---\n"+dep), 0o644); err != nil {
			t.Fatal(err)
		}
		checker, err := bundleapply.NewChecker("cell", bundle.DefaultPolicy(), bundleapply.HarnessRefs{})
		if err != nil {
			t.Fatal(err)
		}
		if verdict, _ := engineVerdict(t, checker, "apps-sample", []byte(sa+"---\n"+dep)); verdict != "" {
			t.Errorf("the engine refuses a Deployment with the ServiceAccount of its component: %s", verdict)
		}
		if verdict, _ := engineVerdict(t, checker, "apps-sample", []byte(dep)); verdict != "component_not_allowed:foreign_service_account" {
			t.Errorf("the engine gives %q for a Deployment alone, want component_not_allowed:foreign_service_account", verdict)
		}
		want := []string{"component_not_allowed:foreign_service_account"}
		cases := map[string]struct {
			accounts []map[string]string
			want     []string
		}{
			"no list":         {nil, want},
			"empty list":      {[]map[string]string{}, want},
			"other namespace": {[]map[string]string{{"namespace": "argocd", "name": "client"}}, want},
			"own account":     {[]map[string]string{{"namespace": "apps-sample", "name": "client"}}, []string{}},
		}
		for name, c := range cases {
			if got := conftestDeny(t, conftestData(t, "cell", "apps-sample", nil, nil, c.accounts), file)[file]; !slices.Equal(got, c.want) {
				t.Errorf("%s: conftest denies %v, want %v", name, got, c.want)
			}
		}
	})
}

// TestNoObjectInTwoBundles checks that no two bundles of one cluster render the same object. Every component
// Application syncs with FailOnSharedResource=true, so Argo CD would refuse the sync of the second one.
func TestNoObjectInTwoBundles(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		t.Run(cr.name, func(t *testing.T) {
			owner := map[string]string{}
			for _, c := range cr.components {
				if c.kind != "bundle" {
					continue
				}
				for _, o := range c.objs {
					group := ""
					if g, _, ok := strings.Cut(fmt.Sprint(o["apiVersion"]), "/"); ok {
						group = g
					}
					key := fmt.Sprintf("%s/%v %v/%v", group, o["kind"], lookupOr(o, "metadata", "namespace"), lookupOr(o, "metadata", "name"))
					if prev, ok := owner[key]; ok && prev != c.name {
						t.Errorf("%s is in the bundles %s and %s", key, prev, c.name)
					}
					owner[key] = c.name
				}
			}
			if len(owner) == 0 {
				t.Fatal("the cluster renders no bundle object")
			}
		})
	}
}

// TestNoClusterNetworkPolicyKinds checks that no rendered object is an AdminNetworkPolicy, a
// BaselineAdminNetworkPolicy or a ClusterNetworkPolicy, and that no class of allow.json lists them.
func TestNoClusterNetworkPolicyKinds(t *testing.T) {
	t.Parallel()
	banned := []string{"AdminNetworkPolicy", "BaselineAdminNetworkPolicy", "ClusterNetworkPolicy"}
	for _, cr := range renderAll(t) {
		for _, c := range cr.components {
			for _, o := range c.objs {
				if k, _ := o["kind"].(string); slices.Contains(banned, k) {
					t.Errorf("%s/%s renders %s", cr.name, c.name, objName(o))
				}
			}
		}
	}
	for name, class := range bundle.DefaultPolicy().Classes {
		for _, k := range append(slices.Clone(class.ClusterKinds), class.NamespacedKinds...) {
			for _, b := range banned {
				if k == b || strings.HasSuffix(k, "/"+b) {
					t.Errorf("class %s allows %s", name, k)
				}
			}
		}
	}
}

// TestWidenedDefaultProjectRefused takes the rendered argocd bundle of each cluster with role cell or cp, widens the
// locked AppProject default (one more source), and expects both conftest and the engine to refuse that bundle with
// component_not_allowed:appproject_spec. The unchanged bundle passes (TestRealBundlesPassPolicy).
func TestWidenedDefaultProjectRefused(t *testing.T) {
	t.Parallel()
	for _, cr := range renderAll(t) {
		role := roleOf[cr.name]
		if role == "open" {
			continue
		}
		t.Run(cr.name, func(t *testing.T) {
			var raw string
			for _, c := range cr.components {
				if c.name == "argocd" {
					raw = c.raw
				}
			}
			objs, err := bundle.DecodeManifests([]byte(raw), bundle.MaxObjects)
			if err != nil {
				t.Fatal(err)
			}
			widened := 0
			for _, o := range objs {
				if o["kind"] == "AppProject" && lookupOr(o, "metadata", "name") == "default" {
					o["spec"].(map[string]any)["sourceRepos"] = []any{"*"}
					widened++
				}
			}
			if widened != 1 {
				t.Fatalf("the argocd bundle holds %d AppProject default objects, want 1", widened)
			}
			pending := pendingRefusals["argocd"]
			objs = withoutObject(objs, pending.kind, pending.name)
			canon, err := bundle.Canonical(objs)
			if err != nil {
				t.Fatal(err)
			}
			file := filepath.Join(t.TempDir(), bundle.ManifestsFile)
			if err := os.WriteFile(file, canon, 0o644); err != nil {
				t.Fatal(err)
			}
			want := "component_not_allowed:appproject_spec"
			if denied := conftestDeny(t, conftestData(t, role, "argocd", harnessPolicies(cr), scopeOf(objs), accountsOf(objs)), file)[file]; !slices.Equal(denied, []string{want}) {
				t.Errorf("conftest denies %v, want only %s", denied, want)
			}
			checker, err := bundleapply.NewChecker(role, bundle.DefaultPolicy(), harnessRefs(harnessPolicies(cr)))
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := bundleapply.DecodeCanonical(canon, bundle.MaxObjects)
			if err != nil {
				t.Fatal(err)
			}
			var refusal *bundleapply.Refusal
			if err := checker.Check(context.Background(), "argocd", decoded); !errors.As(err, &refusal) || refusal.Reason+":"+refusal.Detail != want {
				t.Errorf("the engine gives %v, want %s", err, want)
			}
		})
	}
}
