package render_test

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundleapply"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
)

// The fixture apps of testdata/apps:
//   - shop: a tenant of our own code on every cell. web takes calls from edge-proxy, api from web.
//   - edge-proxy: a platform app of third-party objects (upstream.yaml) in dev-cell-1 and dev-cp, with egress.
const appsFixture = "testdata/apps"

// appsOverlay puts the apps of dir, plus extra (by name, the text of app.cue), in place of apps/ and the registry.
func appsOverlay(t *testing.T, dir string, extra map[string]string) map[string][]byte {
	t.Helper()
	absRoot, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	ov := map[string][]byte{}
	if dir != "" {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			data, err := os.ReadFile(filepath.Join(dir, e.Name(), "app.cue"))
			if err != nil {
				t.Fatal(err)
			}
			files[e.Name()] = string(data)
			// The other files of the app, such as an upstream.yaml that app.cue embeds.
			others, err := os.ReadDir(filepath.Join(dir, e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			for _, o := range others {
				if o.Name() == "app.cue" {
					continue
				}
				data, err := os.ReadFile(filepath.Join(dir, e.Name(), o.Name()))
				if err != nil {
					t.Fatal(err)
				}
				ov[filepath.Join(absRoot, cuerender.AppsDir, e.Name(), o.Name())] = data
			}
		}
	}
	for n, text := range extra {
		files[n] = text
	}
	var names []string
	for n, text := range files {
		names = append(names, n)
		ov[filepath.Join(absRoot, cuerender.AppsDir, n, "app.cue")] = []byte(text)
	}
	slices.Sort(names)
	reg, err := cuerender.RegistryOverlay(root, cuerender.AppsRegistry(names))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range reg {
		ov[k] = v
	}
	return ov
}

func decodeBundle(t *testing.T, objs []map[string]any) []bundleapply.Object {
	t.Helper()
	var buf bytes.Buffer
	for _, o := range objs {
		b, err := yaml.Marshal(o)
		if err != nil {
			t.Fatal(err)
		}
		buf.WriteString("---\n")
		buf.Write(b)
	}
	decoded, err := bundleapply.Decode(buf.Bytes(), 1000)
	if err != nil {
		t.Fatal(err)
	}
	return decoded
}

func renderWith(t *testing.T, ov map[string][]byte, cluster string, only ...string) (render.Output, error) {
	t.Helper()
	b := &cuerender.Backend{Dir: root, Overlay: ov, Only: only}
	return b.Render(context.Background(), cluster, fixture(t))
}

func setEntries(out render.Output) []string {
	var got []string
	for _, c := range out.Set {
		got = append(got, c.Name)
	}
	return got
}

// TestAppsPlacement: each app joins the set of the clusters that its placement names, after the sets, and no other.
func TestAppsPlacement(t *testing.T) {
	ov := appsOverlay(t, appsFixture, nil)
	for cluster, want := range map[string][]string{
		"dev-cell-1": {"edge-proxy", "shop"},
		"dev-cell-2": {"shop"},
		"dev-cp":     {"edge-proxy"},
		"management": nil,
	} {
		t.Run(cluster, func(t *testing.T) {
			out, err := renderWith(t, ov, cluster, "namespaces")
			if err != nil {
				t.Fatal(err)
			}
			set := setEntries(out)
			var apps []string
			for _, n := range set {
				if n == "shop" || n == "edge-proxy" {
					apps = append(apps, n)
				}
			}
			if !slices.Equal(apps, want) {
				t.Fatalf("apps of %s = %v, want %v", cluster, apps, want)
			}
			if len(want) > 0 && !slices.Equal(set[len(set)-len(want):], want) {
				t.Errorf("the apps of %s come after the sets: %v", cluster, set)
			}
			for _, c := range out.Set {
				if slices.Contains(want, c.Name) && (c.Wave != 10 || c.Namespace != c.Name) {
					t.Errorf("%s: wave %d namespace %s, want the defaults 10 and %s", c.Name, c.Wave, c.Namespace, c.Name)
				}
			}
		})
	}
}

// TestAppBundlesPassTheEngine: the bundles that the apps give or change pass the checks of the bundle engine, with the
// allow-list that config/cue/policy derives from them, and the set composes into a root. So an app needs no edit of
// the allow-list by hand.
func TestAppBundlesPassTheEngine(t *testing.T) {
	ov := appsOverlay(t, appsFixture, nil)
	allow, err := cuerender.Policy(root, ov)
	if err != nil {
		t.Fatal(err)
	}
	policy, err := bundle.ParsePolicy(allow)
	if err != nil {
		t.Fatal(err)
	}
	for cluster, role := range map[string]string{"dev-cell-1": "cell", "dev-cp": "cp"} {
		t.Run(cluster, func(t *testing.T) {
			out, err := renderWith(t, ov, cluster)
			if err != nil {
				t.Fatal(err)
			}
			checker, err := bundleapply.NewChecker(role, policy, bundleapply.HarnessRefs{})
			if err != nil {
				t.Fatal(err)
			}
			// The kinds of the Istio CRDs, which istio-base holds.
			checker.AddScopes(nil, []string{"security.istio.io/AuthorizationPolicy", "security.istio.io/PeerAuthentication", "telemetry.istio.io/Telemetry"})
			for _, name := range []string{"shop", "edge-proxy", "namespaces", "network-policy", "mesh-policy"} {
				if _, ok := out.Bundles[name]; !ok && name != "shop" {
					t.Fatalf("%s renders no %s", cluster, name)
				} else if !ok {
					continue
				}
				if err := checker.Check(context.Background(), name, decodeBundle(t, out.Bundles[name])); err != nil {
					t.Errorf("the engine refuses %s in %s: %v", name, cluster, err)
				}
			}
			// Without the apps, the allow-list refuses the same bundle, so the check above has teeth.
			if role == "cell" {
				bare, err := bundleapply.NewChecker(role, bundle.DefaultPolicy(), bundleapply.HarnessRefs{})
				if err != nil {
					t.Fatal(err)
				}
				if err := bare.Check(context.Background(), "shop", decodeBundle(t, out.Bundles["shop"])); err == nil {
					t.Error("the allow-list without apps takes the bundle of shop")
				}
			}
			set := bundle.Set{Components: slices.Clone(out.Set)}
			slices.SortFunc(set.Components, func(a, b bundle.Component) int { return strings.Compare(a.Name, b.Name) })
			for i := range set.Components {
				set.Components[i].Digest = "sha256:" + strings.Repeat("ab", 32)
			}
			if _, err := bundle.ComposeRoot(role, set, policy); err != nil {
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
	ov := appsOverlay(t, appsFixture, nil)
	out, err := renderWith(t, ov, "dev-cell-1", "shop", "edge-proxy", "mesh-policy", "network-policy", "namespaces")
	if err != nil {
		t.Fatal(err)
	}
	kinds := func(component, namespace string) []string {
		var ks []string
		for _, o := range out.Bundles[component] {
			md, _ := o["metadata"].(map[string]any)
			if md["namespace"] == namespace || (namespace == "" && md["name"] != nil) {
				ks = append(ks, o["kind"].(string)+"/"+md["name"].(string))
			}
		}
		return ks
	}
	shop := kinds("shop", "shop")
	for _, k := range shop {
		if strings.HasPrefix(k, "AuthorizationPolicy/") {
			t.Errorf("the tenant bundle holds %s", k)
		}
	}
	mesh := kinds("mesh-policy", "shop")
	for _, want := range []string{"AuthorizationPolicy/deny-all", "AuthorizationPolicy/web-allow-edge-proxy-proxy", "AuthorizationPolicy/api-allow-web"} {
		if !slices.Contains(mesh, want) {
			t.Errorf("mesh-policy holds %v in shop, want %s", mesh, want)
		}
	}
	if got := kinds("edge-proxy", "edge-proxy"); !slices.Equal(got, []string{"ServiceAccount/proxy", "ConfigMap/proxy-config"}) {
		t.Errorf("edge-proxy holds %v in its namespace, want the objects of upstream.yaml", got)
	}
	for _, o := range out.Bundles["edge-proxy"] {
		if o["kind"] == "ConfigMap" && !strings.Contains(o["data"].(map[string]any)["proxy.yaml"].(string), "listen: 8443") {
			t.Errorf("the token of upstream.yaml stays in %v", o["data"])
		}
	}
	if !slices.Contains(kinds("namespaces", ""), "Namespace/shop") {
		t.Error("namespaces holds no Namespace shop")
	}
	var np map[string]any
	for _, o := range out.Bundles["network-policy"] {
		md := o["metadata"].(map[string]any)
		if md["namespace"] == "shop" && md["name"] == "workloads" {
			np = o
		}
	}
	if np == nil {
		t.Fatal("network-policy holds no workloads policy in shop")
	}
	ingress := np["spec"].(map[string]any)["ingress"].([]any)
	last, _ := yaml.Marshal(ingress[len(ingress)-1])
	if !strings.Contains(string(last), "kubernetes.io/metadata.name: edge-proxy") || !strings.Contains(string(last), "port: 8080") {
		t.Errorf("the last ingress rule of shop admits:\n%s\nwant edge-proxy on 8080", last)
	}
}

// TestAppChecks: each broken spec stops the render with the name of the rule it breaks.
func TestAppChecks(t *testing.T) {
	const img = `"r.example/x@sha256:` + "0000000000000000000000000000000000000000000000000000000000000000" + `"`
	spec := func(pkg, body string) string {
		return "package " + pkg + "\n\nimport \"cell.poc.internal/config/cue/app\"\n\nApp: app.#App & {\n" + body + "\n}\n"
	}
	for _, tc := range []struct {
		name, body, want string
	}{
		{"tenant out of the mesh", `placement: roles: ["cell"]
workloads: w: {image: ` + img + `, mesh: false}`, "tenant workload w is in the mesh"},
		{"tenant with telemetry", `placement: roles: ["cell"]
telemetry: true`, "a tenant sends no telemetry"},
		{"tenant in the control plane", `placement: clusters: ["dev-cp"]`, "a tenant runs in cells only"},
		{"reserved namespace", `kind: "platform"
namespace: "istio-system"`, "the namespace istio-system is its own"},
		{"unknown caller", `workloads: w: {image: ` + img + `, port: 80, callers: ["nobody"]}`, "caller nobody of w is a workload of the app"},
		{"unknown cluster", `placement: clusters: ["dev-cell-9"]`, "the placement names the cluster dev-cell-9"},
		{"tenant kind", `objects: [{apiVersion: "rbac.authorization.k8s.io/v1", kind: "Role", metadata: name: "r"}]`, "a tenant may hold rbac.authorization.k8s.io/Role"},
		{"foreign namespace", `kind: "platform"
objects: [{apiVersion: "v1", kind: "ConfigMap", metadata: {name: "c", namespace: "argocd"}}]`, "object ConfigMap/c is in namespace bad"},
		{"unpinned image", `workloads: w: image: "r.example/x:latest"`, "image"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ov := appsOverlay(t, "", map[string]string{"bad": spec("bad", tc.body)})
			_, err := renderWith(t, ov, "dev-cell-1", "namespaces")
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("render error = %v, want one that names %q", err, tc.want)
			}
		})
	}
	t.Run("two apps in one namespace", func(t *testing.T) {
		ov := appsOverlay(t, "", map[string]string{
			"one": spec("one", `namespace: "shared"`),
			"two": spec("two", `namespace: "shared"`),
		})
		if _, err := renderWith(t, ov, "dev-cell-1", "namespaces"); err == nil || !strings.Contains(err.Error(), "apps take distinct namespaces") {
			t.Fatalf("render error = %v", err)
		}
	})
}

// TestAppDefaultPlacementIsNone: an app that names no placement renders nowhere and stays out of the allow-list.
func TestAppDefaultPlacementIsNone(t *testing.T) {
	ov := appsOverlay(t, "", map[string]string{"idle": `package idle

import "cell.poc.internal/config/cue/app"

App: app.#App & {workloads: w: image: "r.example/x@sha256:` + strings.Repeat("0", 64) + `"}
`})
	for _, cluster := range []string{"dev-cell-1", "dev-cp", "management"} {
		out, err := renderWith(t, ov, cluster, "namespaces")
		if err != nil {
			t.Fatal(err)
		}
		if slices.Contains(setEntries(out), "idle") {
			t.Errorf("%s runs idle", cluster)
		}
	}
	allow, err := cuerender.Policy(root, ov)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(allow), "idle") {
		t.Error("the allow-list names idle")
	}
}

// TestAppsFilesCurrent: the registry, harness/apps.yaml and allow.json follow the directories under apps/.
func TestAppsFilesCurrent(t *testing.T) {
	files, err := cuerender.AppsFiles(root)
	if err != nil {
		t.Fatal(err)
	}
	for rel, want := range files {
		got, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs from apps/; run mise run config:apps", rel)
		}
	}
}

// TestAppsRegistry: a name with dashes imports its package, which has the name without dashes.
func TestAppsRegistry(t *testing.T) {
	got := string(cuerender.AppsRegistry([]string{"edge-proxy", "shop"}))
	for _, want := range []string{
		`app_edgeproxy "cell.poc.internal/apps/edge-proxy:edgeproxy"`,
		`app_shop "cell.poc.internal/apps/shop"`,
		`"edge-proxy": app_edgeproxy.App & {name: "edge-proxy"}`,
	} {
		if !strings.Contains(got, want) {
			t.Errorf("registry lacks %s:\n%s", want, got)
		}
	}
}

// TestAppProjectsMatchEngine: the AppProjects that config/cue/policy derives are the specs that the applier expects
// (bundle.ExpectedAppProjectSpec), with the digest of allow.json, so the argocd bundle follows the allow-list without
// a step of its own.
func TestAppProjectsMatchEngine(t *testing.T) {
	policy := bundle.DefaultPolicy()
	for cluster, role := range map[string]string{"dev-cell-1": "cell", "dev-cp": "cp"} {
		t.Run(cluster, func(t *testing.T) {
			out, err := fixtureRender(t, sharedCUE, cluster)
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, o := range out.Bundles["argocd"] {
				if o["kind"] != "AppProject" {
					continue
				}
				md := o["metadata"].(map[string]any)
				name := md["name"].(string)
				if locked, ok := policy.LockedAppProjects[name]; ok {
					got, _ := json.Marshal(o["spec"])
					want, _ := json.Marshal(locked)
					if !bytes.Equal(got, want) {
						t.Errorf("locked AppProject %s:\n  config %s\n  allow  %s", name, got, want)
					}
					continue
				}
				names = append(names, name)
				want, err := bundle.ExpectedAppProjectSpec(role, name, policy)
				if err != nil {
					t.Fatal(err)
				}
				got, _ := json.Marshal(o["spec"])
				wantJSON, _ := json.Marshal(want)
				if !bytes.Equal(got, wantJSON) {
					t.Errorf("AppProject %s:\n  config %s\n  engine %s", name, got, wantJSON)
				}
				if a, _ := md["annotations"].(map[string]any); a["poc.internal/allow-sha256"] != bundle.AllowSHA256() {
					t.Errorf("AppProject %s has the allow digest %v, want %s", name, a["poc.internal/allow-sha256"], bundle.AllowSHA256())
				}
			}
			if !slices.Equal(names, policy.Roles[role].AppProjects) {
				t.Errorf("AppProjects %v, want %v", names, policy.Roles[role].AppProjects)
			}
		})
	}
}
