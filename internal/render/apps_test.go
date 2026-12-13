package render_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundleapply"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/pklrender"
)

// The fixture apps of testdata/apps:
//   - shop: a tenant of our own code on every cell. web takes calls from edge-proxy, api from web.
//   - edge-proxy: a platform app of third-party objects (upstream.yaml) in dev-cell-1 and dev-cp, with egress.
const appsFixture = "testdata/apps"

// appsBackend is a Pkl backend over a copy of config/pkl with the apps of dir, plus extra (by name, the text of
// app.pkl). Pkl globs apps/ at a constant path and resolves symbolic links, so the test needs a tree of its own.
func appsBackend(t *testing.T, dir string, extra map[string]string) *pklrender.Backend {
	t.Helper()
	p, err := pklrender.Find()
	if err != nil || os.Getenv("SPIKE_PKL") != "1" {
		t.Skip("needs pkl and SPIKE_PKL=1")
	}
	tree := t.TempDir()
	if err := os.CopyFS(filepath.Join(tree, "config", "pkl"), os.DirFS(root+"/config/pkl")); err != nil {
		t.Fatal(err)
	}
	if dir != "" {
		if err := os.CopyFS(filepath.Join(tree, "apps"), os.DirFS(dir)); err != nil {
			t.Fatal(err)
		}
	}
	for n, body := range extra {
		d := filepath.Join(tree, "apps", n)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		text := "amends \"../../config/pkl/app/App.pkl\"\n" + body + "\n"
		if err := os.WriteFile(filepath.Join(d, "app.pkl"), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	b := &pklrender.Backend{Dir: tree, Pkl: p}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func mustRender(t *testing.T, b render.Backend, cluster string) render.Output {
	t.Helper()
	out, err := b.Render(context.Background(), cluster, fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func decodeBundle(t *testing.T, objs []map[string]any) []bundleapply.Object {
	t.Helper()
	data, err := render.YAML(objs)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := bundleapply.Decode(data, 1000)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

// TestAppsPlacement: each app joins the set of the clusters that its placement names, after the sets, and no other.
func TestAppsPlacement(t *testing.T) {
	b := appsBackend(t, appsFixture, nil)
	for cluster, want := range map[string][]string{
		"dev-cell-1": {"edge-proxy", "shop"},
		"dev-cell-2": {"shop"},
		"dev-cp":     {"edge-proxy"},
		"management": nil,
		"rogue":      nil,
	} {
		t.Run(cluster, func(t *testing.T) {
			var set, apps []string
			for _, c := range mustRender(t, b, cluster).Set {
				set = append(set, c.Name)
				if c.Name != "shop" && c.Name != "edge-proxy" {
					continue
				}
				apps = append(apps, c.Name)
				if c.Wave != 10 || c.Namespace != c.Name {
					t.Errorf("%s: wave %d namespace %s, want the defaults 10 and %s", c.Name, c.Wave, c.Namespace, c.Name)
				}
			}
			if !slices.Equal(apps, want) {
				t.Fatalf("apps of %s = %v, want %v", cluster, apps, want)
			}
			if !slices.Equal(set[len(set)-len(want):], want) && len(want) > 0 {
				t.Errorf("the apps of %s do not come after the sets: %v", cluster, set)
			}
		})
	}
}

// TestAppBundlesPassTheEngine: the bundles that the apps give or change pass the checks of the bundle engine, with the
// allow-list that config/pkl/policy derives from them, and the set composes into a root.
func TestAppBundlesPassTheEngine(t *testing.T) {
	b := appsBackend(t, appsFixture, nil)
	allow, err := b.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	policy, err := bundle.ParsePolicy(allow)
	if err != nil {
		t.Fatal(err)
	}
	for cluster, tc := range map[string]struct {
		role string
		apps []string
	}{
		"dev-cell-1": {"cell", []string{"shop", "edge-proxy"}},
		"dev-cell-2": {"cell", []string{"shop"}},
		"dev-cp":     {"cp", []string{"edge-proxy"}},
	} {
		t.Run(cluster, func(t *testing.T) {
			out := mustRender(t, b, cluster)
			check := func(p bundle.Policy, name string) error {
				checker, err := bundleapply.NewChecker(tc.role, p, bundleapply.HarnessRefs{})
				if err != nil {
					t.Fatal(err)
				}
				// The kinds of the Istio CRDs, which istio-base holds.
				checker.AddScopes(nil, []string{"security.istio.io/AuthorizationPolicy", "security.istio.io/PeerAuthentication", "telemetry.istio.io/Telemetry"})
				// As the applier does, over the set. observability-system, which config/pkl does not port, holds its own.
				checker.AddDefaultDenies(append(bundleapply.DefaultDenyNamespaces(decodeBundle(t, out.Bundles["network-policy"])), "observability-system"))
				return checker.Check(context.Background(), name, decodeBundle(t, out.Bundles[name]))
			}
			for _, name := range append([]string{"namespaces", "network-policy", "mesh-policy", "apps-demo"}, tc.apps...) {
				if _, ok := out.Bundles[name]; !ok {
					t.Fatalf("%s renders no %s", cluster, name)
				}
				if err := check(policy, name); err != nil {
					t.Errorf("the engine refuses %s in %s: %v", name, cluster, err)
				}
			}
			for _, name := range tc.apps {
				if err := check(bundle.DefaultPolicy(), name); err == nil {
					t.Errorf("the allow-list without apps takes the bundle of %s", name)
				}
			}
			set := bundle.Set{Components: slices.Clone(out.Set)}
			slices.SortFunc(set.Components, func(a, b bundle.Component) int { return strings.Compare(a.Name, b.Name) })
			for i := range set.Components {
				set.Components[i].Digest = "sha256:" + strings.Repeat("ab", 32)
			}
			if _, err := bundle.ComposeRoot(tc.role, set, policy); err != nil {
				t.Errorf("ComposeRoot refuses the set of %s: %v", cluster, err)
			}
		})
	}
	if c, ok := policy.ClassOf("cell", "shop"); !ok || c.Project != "cell-app" {
		t.Errorf("shop has class %+v in role cell, want the app class", c)
	}
	if c, ok := policy.ClassOf("cp", "edge-proxy"); !ok || c.Project != "cell" {
		t.Errorf("edge-proxy has class %+v in role cp, want cp-platform", c)
	}
	if _, ok := policy.ClassOf("cp", "shop"); ok {
		t.Error("role cp lists shop, which no cluster of the role runs")
	}
}

// TestAppPolicies: a tenant holds no policy; mesh-policy holds its deny-all and one allow for each workload with
// callers, and network-policy admits a caller of another namespace on the port of the workload only.
func TestAppPolicies(t *testing.T) {
	out := mustRender(t, appsBackend(t, appsFixture, nil), "dev-cell-1")
	named := func(component, namespace string) []string {
		var ks []string
		for _, o := range out.Bundles[component] {
			md := o["metadata"].(map[string]any)
			if ns, _ := md["namespace"].(string); ns == namespace {
				ks = append(ks, o["kind"].(string)+"/"+md["name"].(string))
			}
		}
		return ks
	}
	for _, k := range named("shop", "shop") {
		if strings.HasPrefix(k, "AuthorizationPolicy/") {
			t.Errorf("the tenant bundle holds %s", k)
		}
	}
	mesh := named("mesh-policy", "shop")
	for _, want := range []string{"AuthorizationPolicy/deny-all", "AuthorizationPolicy/web-allow-edge-proxy-proxy", "AuthorizationPolicy/api-allow-web"} {
		if !slices.Contains(mesh, want) {
			t.Errorf("mesh-policy holds %v in shop, want %s", mesh, want)
		}
	}
	if got := named("edge-proxy", "edge-proxy"); !slices.Equal(got, []string{"ServiceAccount/proxy", "ConfigMap/proxy-config"}) {
		t.Errorf("edge-proxy holds %v, want the objects of upstream.yaml", got)
	}
	text, err := render.YAML(out.Bundles["edge-proxy"])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(text, []byte("listen: 8443")) {
		t.Errorf("the token of upstream.yaml stays in\n%s", text)
	}
	if !slices.Contains(named("namespaces", ""), "Namespace/shop") {
		t.Error("namespaces holds no Namespace shop")
	}
	var ingress []any
	for _, o := range out.Bundles["network-policy"] {
		if render.Key(o) == "NetworkPolicy/shop/workloads" {
			ingress = o["spec"].(map[string]any)["ingress"].([]any)
		}
	}
	if len(ingress) == 0 {
		t.Fatal("network-policy holds no workloads policy in shop")
	}
	last, _ := yaml.Marshal(ingress[len(ingress)-1])
	if !strings.Contains(string(last), "kubernetes.io/metadata.name: edge-proxy") || !strings.Contains(string(last), "port: 8080") {
		t.Errorf("the last ingress rule of shop admits:\n%s\nwant edge-proxy on 8080", last)
	}
}

// TestAppChecks: each broken spec stops the render and the allow-list, with the name of the rule it breaks.
func TestAppChecks(t *testing.T) {
	img := `image = "r.example/x@sha256:` + strings.Repeat("0", 64) + `"`
	for _, tc := range []struct {
		name string
		apps map[string]string
		want string
	}{
		{"tenant out of the mesh", map[string]string{"bad": `workloads { ["w"] { ` + img + `; mesh = false } }`}, "a tenant keeps workload w out of the mesh"},
		{"tenant namespace out of the mesh", map[string]string{"bad": `mesh = false`}, "a tenant leaves the mesh"},
		{"tenant with egress", map[string]string{"bad": `egress = true`}, "a tenant reaches the egress gateway"},
		{"tenant with telemetry", map[string]string{"bad": `telemetry = true`}, "a tenant sends telemetry"},
		{"tenant in the control plane", map[string]string{"bad": `placement { clusters { "dev-cp" } }`}, "a tenant runs in cells only"},
		{"reserved namespace", map[string]string{"bad": "kind = \"platform\"\nnamespace = \"istio-system\""}, "namespace istio-system belongs to the platform"},
		{"name of a component", map[string]string{"istiod": `namespace = "other"`}, "takes the name of a component"},
		{"unknown caller", map[string]string{"bad": `workloads { ["w"] { ` + img + `; port = 80; callers { "nobody" } } }`}, "caller nobody of w is not a workload of the app"},
		{"unknown cluster", map[string]string{"bad": `placement { clusters { "dev-cell-9" } }`}, "placement names dev-cell-9, which is not a cluster"},
		{"cluster without the base cell", map[string]string{"bad": `placement { clusters { "rogue" } }`}, "cluster rogue does not run the base cell"},
		{"tenant kind", map[string]string{"bad": `objects { new { apiVersion = "rbac.authorization.k8s.io/v1"; kind = "Role"; metadata { name = "r" } } }`}, "a tenant may not hold rbac.authorization.k8s.io/Role"},
		{"foreign namespace", map[string]string{"bad": "kind = \"platform\"\nobjects { new { apiVersion = \"v1\"; kind = \"ConfigMap\"; metadata { name = \"c\"; namespace = \"argocd\" } } }"}, "ConfigMap/c is in namespace argocd, not in bad"},
		{"unpinned image", map[string]string{"bad": `workloads { ["w"] { image = "r.example/x:latest" } }`}, `r.example/x:latest`},
		{"unknown field", map[string]string{"bad": `workloads { ["w"] { ` + img + `; replica = 2 } }`}, "replica"},
		{"two apps in one namespace", map[string]string{"one": `namespace = "shared"`, "two": `namespace = "shared"`}, "share the namespace shared"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := appsBackend(t, "", tc.apps)
			_, err := b.Render(context.Background(), "dev-cell-1", fixture(t))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("render error = %v, want one that names %q", err, tc.want)
			}
		})
	}
}

// TestAppDefaultPlacementIsNone: an app that names no placement renders nowhere and stays out of the allow-list.
func TestAppDefaultPlacementIsNone(t *testing.T) {
	b := appsBackend(t, "", map[string]string{"idle": `workloads { ["w"] { image = "r.example/x@sha256:` + strings.Repeat("0", 64) + `" } }`})
	for _, cluster := range []string{"dev-cell-1", "dev-cp", "management"} {
		out := mustRender(t, b, cluster)
		if slices.ContainsFunc(out.Set, func(c bundle.Component) bool { return c.Name == "idle" }) || out.Bundles["idle"] != nil {
			t.Errorf("%s runs idle", cluster)
		}
	}
	allow, err := b.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(allow), "idle") {
		t.Error("the allow-list names idle")
	}
}

// TestAppReadsStayInTheTree: an app reads no file outside config/pkl and apps, no environment and no URL.
func TestAppReadsStayInTheTree(t *testing.T) {
	for name, uri := range map[string]string{
		"file of the repository": "../../secret.txt",
		"absolute file":          "file:///etc/hosts",
		"environment":            "env:HOME",
		"http":                   "https://example.invalid/x",
	} {
		t.Run(name, func(t *testing.T) {
			b := appsBackend(t, "", map[string]string{"bad": `kind = "platform"` + "\n" + `objects { new { apiVersion = "v1"; kind = "ConfigMap"; metadata { name = "c" }; data { x = read("` + uri + `").toString() } } }`})
			if err := os.WriteFile(filepath.Join(b.Dir, "secret.txt"), []byte("s"), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := b.Render(context.Background(), "dev-cell-1", fixture(t))
			if err == nil || !strings.Contains(err.Error(), "Refusing to") {
				t.Errorf("render error = %v, want a refused read", err)
			}
		})
	}
}

// TestAllowListCurrent: allow.json follows config/pkl/policy and the directories under apps/.
func TestAllowListCurrent(t *testing.T) {
	p, err := pklrender.Find()
	if err != nil || os.Getenv("SPIKE_PKL") != "1" {
		t.Skip("needs pkl and SPIKE_PKL=1")
	}
	b := &pklrender.Backend{Dir: root, Pkl: p}
	t.Cleanup(func() { _ = b.Close() })
	want, err := b.Policy(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(root, pklrender.AllowPath))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("%s is stale; run mise run config:policy", pklrender.AllowPath)
	}
}
