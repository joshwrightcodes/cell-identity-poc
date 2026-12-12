package render_test

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
)

const (
	root   = "../.."
	refDir = root + "/config/testdata/reference"
)

// sharedCUE builds config/cue once for the tests of this package; each render fills its own facts.
// sharedCUE renders without the apps of apps/, as the references of the scripts hold no app. appsCUE renders them.
var (
	sharedCUE = &cuerender.Backend{Dir: root, NoApps: true}
	appsCUE   = &cuerender.Backend{Dir: root}
)

// fixtureRenders keeps the render of each cluster from the fixture facts, which several tests read. A test that
// changes the facts or reads the lock renders on its own.
var fixtureRenders sync.Map

type fixtureResult struct {
	out render.Output
	err error
}

func fixtureRender(t *testing.T, b render.Backend, cluster string) (render.Output, error) {
	t.Helper()
	key := fmt.Sprintf("%p/%s", b, cluster)
	if r, ok := fixtureRenders.Load(key); ok {
		return r.(fixtureResult).out, r.(fixtureResult).err
	}
	out, err := b.Render(context.Background(), cluster, fixture(t))
	fixtureRenders.Store(key, fixtureResult{out, err})
	return out, err
}

func backends(t *testing.T) []render.Backend {
	t.Helper()
	return []render.Backend{sharedCUE}
}

func fixture(t *testing.T) *facts.Recorder {
	t.Helper()
	f, err := facts.ReadFixture(refDir + "/facts.json")
	if err != nil {
		t.Fatal(err)
	}
	return facts.NewRecorder(f)
}

// TestBundlesMatchRenderScripts renders each cluster from the fixture facts, and compares every bundle that the
// backend renders with the render.sh output in config/testdata/reference, object by object. TestPortParity in
// test/render runs hydrate.sh itself and writes these references.
func TestBundlesMatchRenderScripts(t *testing.T) {
	entries, err := os.ReadDir(refDir)
	if err != nil {
		t.Fatal(err)
	}
	var clusters []string
	for _, e := range entries {
		if e.IsDir() {
			clusters = append(clusters, e.Name())
		}
	}
	if len(clusters) == 0 {
		t.Fatal("no reference renders")
	}
	for _, b := range backends(t) {
		for _, cluster := range clusters {
			out, err := fixtureRender(t, b, cluster)
			if err != nil {
				t.Fatalf("%s: %v", cluster, err)
			}
			for _, component := range slices.Sorted(mapsKeys(out.Bundles)) {
				t.Run(b.Name()+"/"+cluster+"/"+component, func(t *testing.T) {
					data, err := os.ReadFile(filepath.Join(refDir, cluster, component+".yaml"))
					if err != nil {
						t.Fatal(err)
					}
					want, err := render.Docs(data)
					if err != nil {
						t.Fatal(err)
					}
					var diffs []string
					for _, d := range render.Diff(want, out.Bundles[component], render.ParityNormalise) {
						// Argo CD and kubectl apply order the objects of a bundle themselves.
						if !strings.HasPrefix(d, "order differs") {
							diffs = append(diffs, d)
						}
					}
					if len(diffs) > 0 {
						t.Errorf("%d differences:\n%s", len(diffs), strings.Join(diffs, "\n"))
					}
				})
			}
		}
	}
}

func mapsKeys[V any](m map[string]V) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// libSets reads the component sets of scripts/lib.sh: set name to the entries of its array.
func libSets(t *testing.T) (components, harness, link map[string][]string) {
	t.Helper()
	data, err := os.ReadFile(root + "/scripts/lib.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	arrays := map[string][]string{}
	for _, m := range regexp.MustCompile(`(?ms)^([A-Z_]+)=\(\n(.*?)^\)`).FindAllStringSubmatch(text, -1) {
		for _, e := range regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(m[2], -1) {
			arrays[m[1]] = append(arrays[m[1]], e[1])
		}
	}
	components, harness, link = map[string][]string{}, map[string][]string{}, map[string][]string{}
	for _, m := range regexp.MustCompile(`(?m)^ +([a-z-]+(?: \| [a-z-]+)*)\) (COMPONENTS|HARNESS_COMPONENTS|LINK_COMPONENTS)\+=\("\$\{([A-Z_]+)\[@\]\}"\)`).FindAllStringSubmatch(text, -1) {
		for name := range strings.SplitSeq(m[1], " | ") {
			switch m[2] {
			case "COMPONENTS":
				components[name] = arrays[m[3]]
			case "HARNESS_COMPONENTS":
				harness[name] = arrays[m[3]]
			default:
				link[name] = arrays[m[3]]
			}
		}
	}
	if len(components) == 0 || len(harness) == 0 || len(link) == 0 {
		t.Fatal("could not read the component sets of scripts/lib.sh")
	}
	return components, harness, link
}

type topology struct {
	Clusters []struct {
		Name          string   `json:"name"`
		PodSubnet     string   `json:"podSubnet"`
		ServiceSubnet string   `json:"serviceSubnet"`
		Issuer        string   `json:"issuer"`
		Components    []string `json:"components"`
	} `json:"clusters"`
}

// TestSetsMatchTopology checks layer 1 and the sets of layers 2 and 3 against harness/topology.yaml,
// scripts/lib.sh and components/*/application.yaml, for every cluster, and composes each root with
// bundle.ComposeRoot, the code that celld and envd run.
func TestSetsMatchTopology(t *testing.T) {
	data, err := os.ReadFile(root + "/harness/topology.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var topo topology
	if err := yaml.Unmarshal(data, &topo); err != nil {
		t.Fatal(err)
	}
	libComponents, libHarness, libLink := libSets(t)
	placed := appsPlacement(t)
	policy := bundle.DefaultPolicy()
	for _, b := range []render.Backend{appsCUE} {
		for _, c := range topo.Clusters {
			t.Run(b.Name()+"/"+c.Name, func(t *testing.T) {
				out, err := fixtureRender(t, b, c.Name)
				if err != nil {
					t.Fatal(err)
				}
				k := out.Bootstrap.Kind
				if k["podSubnet"] != c.PodSubnet || k["serviceSubnet"] != c.ServiceSubnet || k["issuer"] != c.Issuer {
					t.Errorf("bootstrap kind = %v, topology has %s %s %s", k, c.PodSubnet, c.ServiceSubnet, c.Issuer)
				}
				var want, gotSet, wantH, gotH, wantL, gotL []string
				for _, s := range c.Components {
					want = append(want, libComponents[s]...)
					wantH = append(wantH, libHarness[s]...)
					wantL = append(wantL, libLink[s]...)
				}
				// lib.sh adds the apps of harness/apps.yaml after the sets.
				want = append(want, placed[c.Name]...)
				for _, comp := range out.Set {
					gotSet = append(gotSet, fmt.Sprintf("%s:%d:%s", comp.Name, comp.Wave, comp.Namespace))
					if slices.ContainsFunc(placed[c.Name], func(e string) bool { return strings.HasPrefix(e, comp.Name+":") }) {
						continue
					}
					extra := extras(t, comp.Name)
					var got any
					if len(comp.IgnoreDifferences) > 0 {
						_ = json.Unmarshal(comp.IgnoreDifferences, &got)
					}
					if fmt.Sprint(got) != fmt.Sprint(extra) {
						t.Errorf("%s ignoreDifferences = %v, application.yaml has %v", comp.Name, got, extra)
					}
				}
				for _, h := range out.Harness {
					gotH = append(gotH, fmt.Sprintf("%s:%s", h["name"], h["namespace"]))
				}
				for _, l := range out.Link {
					gotL = append(gotL, fmt.Sprintf("%s:%s", l["name"], l["namespace"]))
				}
				for _, p := range []struct {
					what      string
					want, got []string
				}{{"set", want, gotSet}, {"harness", wantH, gotH}, {"link", wantL, gotL}} {
					if !slices.Equal(p.want, p.got) {
						t.Errorf("%s:\n  lib.sh %v\n  config %v", p.what, p.want, p.got)
					}
				}
				role := roleOf(c.Components)
				if role == "open" || len(out.Set) == 0 {
					return
				}
				set := bundle.Set{Components: slices.Clone(out.Set)}
				// A signed set lists its components by name. The waves keep the order.
				slices.SortFunc(set.Components, func(a, b bundle.Component) int { return strings.Compare(a.Name, b.Name) })
				for i := range set.Components {
					set.Components[i].Digest = "sha256:" + strings.Repeat("ab", 32)
				}
				if _, err := bundle.ComposeRoot(role, set, policy); err != nil {
					t.Errorf("ComposeRoot refuses the set of %s: %v", c.Name, err)
				}
			})
		}
	}
}

func roleOf(sets []string) string {
	switch {
	case slices.Contains(sets, "cell-identity"):
		return "cell"
	case slices.Contains(sets, "envd"):
		return "cp"
	}
	return "open"
}

// extras returns the ignoreDifferences of components/<name>/application.yaml, or nil.
// appsPlacement reads harness/apps.yaml: the apps of each cluster as <name>:<wave>:<namespace>.
func appsPlacement(t *testing.T) map[string][]string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "harness", "apps.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var placed map[string][]string
	if err := yaml.Unmarshal(data, &placed); err != nil {
		t.Fatal(err)
	}
	return placed
}

func extras(t *testing.T, name string) any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "components", name, "application.yaml"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		t.Fatal(err)
	}
	var app struct {
		Spec struct {
			IgnoreDifferences any `json:"ignoreDifferences"`
		} `json:"spec"`
	}
	if err := yaml.Unmarshal(data, &app); err != nil {
		t.Fatal(err)
	}
	return app.Spec.IgnoreDifferences
}

// TestRenderRefusesKeytestTraces gives dev-cell-2 a trace of the M2 key rotation test: the render of dev-cp
// must fail with the rule that render.sh applies.
func TestRenderRefusesKeytestTraces(t *testing.T) {
	f, err := facts.ReadFixture(refDir + "/facts.json")
	if err != nil {
		t.Fatal(err)
	}
	f["keytest/dev-cell-2"] = json.RawMessage(`["kube-apiserver flag --service-account-key-file=/etc/m2-test.pub"]`)
	// spire-server holds the rule, so the test renders only that component.
	b := &cuerender.Backend{Dir: root, Only: []string{"spire-server"}}
	_, err = b.Render(context.Background(), "dev-cp", facts.NewRecorder(f))
	if err == nil || !strings.Contains(err.Error(), "dev-cell-2") {
		t.Errorf("err = %v, want a refusal that names dev-cell-2", err)
	}
}

// TestReplayIsByteIdentical renders dev-cp from the fixture, then again from the lock alone, and compares the
// YAML of every bundle and the lock bytes. It also checks that the lock holds the security facts of dev-cp.
func TestReplayIsByteIdentical(t *testing.T) {
	for _, b := range backends(t) {
		rec := fixture(t)
		first, err := b.Render(context.Background(), "dev-cp", rec)
		if err != nil {
			t.Fatal(err)
		}
		lock := rec.Lock()
		for _, name := range []string{"keytest/dev-cell-1", "keytest/dev-cell-2", "live-cells", "mgmt-signing-pub", "operator-keys/dev-cp"} {
			if _, ok := lock.Facts[name]; !ok {
				t.Errorf("%s: the lock of dev-cp has no %s; it holds %v", b.Name(), name, slices.Sorted(mapsKeys(lock.Facts)))
			}
		}
		again := facts.NewRecorder(facts.Replay(lock))
		second, err := b.Render(context.Background(), "dev-cp", again)
		if err != nil {
			t.Fatal(err)
		}
		for name, objs := range first.Bundles {
			a, _ := render.YAML(objs)
			c, _ := render.YAML(second.Bundles[name])
			if string(a) != string(c) {
				t.Errorf("%s: %s differs on replay", b.Name(), name)
			}
		}
		if lock.Digest() != again.Lock().Digest() {
			t.Errorf("%s: lock digest differs on replay", b.Name())
		}
	}
}

// TestManagementReadsNoCellFacts checks that the Argo CD components of a cluster with no agent cell read no live
// cell, no cell and no key. The link components of management (mgmt-api and the views) read the cells on purpose.
func TestManagementReadsNoCellFacts(t *testing.T) {
	out, err := fixtureRender(t, sharedCUE, "management")
	if err != nil {
		t.Fatal(err)
	}
	var only []string
	for _, c := range out.Set {
		only = append(only, c.Name)
	}
	b := &cuerender.Backend{Dir: root, Only: only}
	rec := fixture(t)
	if _, err := b.Render(context.Background(), "management", rec); err != nil {
		t.Fatal(err)
	}
	for name := range rec.Lock().Facts {
		if strings.Contains(name, "dev-cell") || strings.HasPrefix(name, "live-cells") || strings.HasPrefix(name, "keytest/") ||
			strings.HasPrefix(name, "operator-keys") || strings.HasPrefix(name, "mgmt-signing") {
			t.Errorf("the Argo CD components of management read %s", name)
		}
	}
}

// TestSettingsMatchEnv checks that cells/<cluster>.env and cells/common.env hold exactly the settings of
// config/cue, so the scripts, which still read the files, see what the config renders.
func TestSettingsMatchEnv(t *testing.T) {
	files, err := filepath.Glob(root + "/cells/*.env")
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range backends(t) {
		for _, f := range files {
			cluster := strings.TrimSuffix(filepath.Base(f), ".env")
			if cluster == "common" {
				continue
			}
			t.Run(b.Name()+"/"+cluster, func(t *testing.T) {
				out, err := fixtureRender(t, b, cluster)
				if err != nil {
					t.Fatal(err)
				}
				for _, p := range []struct {
					file string
					want map[string]string
				}{{f, out.Env}, {root + "/cells/common.env", out.CommonEnv}} {
					got := readEnv(t, p.file)
					for _, k := range slices.Sorted(maps.Keys(mergeKeys(got, p.want))) {
						if got[k] != p.want[k] {
							t.Errorf("%s: %s = %q, config/cue has %q", filepath.Base(p.file), k, got[k], p.want[k])
						}
					}
				}
			})
		}
	}
}

func mergeKeys(a, b map[string]string) map[string]bool {
	m := map[string]bool{}
	for k := range a {
		m[k] = true
	}
	for k := range b {
		m[k] = true
	}
	return m
}

// readEnv reads KEY=value lines of an env file; a value may be in double quotes, as the files write lists.
func readEnv(t *testing.T, path string) map[string]string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{}
	for line := range strings.SplitSeq(string(data), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("%s: line %q is not KEY=value", path, line)
		}
		if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
			v = v[1 : len(v)-1]
		}
		env[k] = v
	}
	return env
}

// TestPolicyMatchesAllowJSON checks that internal/bundle/allow.json is the allow value of config/cue/policy
// (mise run config:policy writes it).
func TestPolicyMatchesAllowJSON(t *testing.T) {
	got, err := cuerender.Policy(root, nil)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(root + "/internal/bundle/allow.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("internal/bundle/allow.json differs from config/cue/policy; run mise run config:policy\n%s", firstDiff(string(want), string(got)))
	}
}

// firstDiff shows the first line where two texts differ.
func firstDiff(want, got string) string {
	w, g := strings.Split(want, "\n"), strings.Split(got, "\n")
	for i := range max(len(w), len(g)) {
		var a, b string
		if i < len(w) {
			a = w[i]
		}
		if i < len(g) {
			b = g[i]
		}
		if a != b {
			return fmt.Sprintf("line %d:\n  file   %q\n  config %q", i+1, a, b)
		}
	}
	return ""
}

// TestEmbeddedCopiesMatch: CUE embeds only files of the package directory, so config/cue/lib holds copies of the
// SPIRE agent configs of components/lib, which the render scripts read. The copies must stay equal.
func TestEmbeddedCopiesMatch(t *testing.T) {
	for _, name := range []string{"spire-agent-cluster-jwt.conf", "spire-agent-k8s-psat.conf"} {
		want, err := os.ReadFile(filepath.Join(root, "components/lib", name))
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(root, "config/cue/lib", name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Errorf("config/cue/lib/%s differs from components/lib/%s", name, name)
		}
	}
}

// TestOperatorPubAbsent: the fact operator-pub is null while management has no ConfigMap operator-pub. A null fact
// must reach CUE as null, so mgmt-api renders without the operator key instead of failing.
func TestOperatorPubAbsent(t *testing.T) {
	f, err := facts.ReadFixture(refDir + "/facts.json")
	if err != nil {
		t.Fatal(err)
	}
	f["operator-pub"] = json.RawMessage("null")
	b := &cuerender.Backend{Dir: root, Only: []string{"mgmt-api"}}
	out, err := b.Render(context.Background(), "management", facts.NewRecorder(f))
	if err != nil {
		t.Fatal(err)
	}
	y, err := render.YAML(out.Bundles["mgmt-api"])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(y), "name: operator-key\n") || !strings.Contains(string(y), "operator-key-sha256: absent") {
		t.Errorf("mgmt-api with no operator-pub holds the operator key, or lacks the absent annotation")
	}
}
