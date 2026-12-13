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
	"testing"

	"sigs.k8s.io/yaml"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/pklrender"
)

const (
	root   = "../.."
	refDir = root + "/config/testdata/reference"
)

func backends(t *testing.T) []render.Backend {
	t.Helper()
	out := []render.Backend{&cuerender.Backend{Dir: root + "/config/cue"}}
	if p, err := pklrender.Find(); err == nil {
		if os.Getenv("SPIKE_PKL") == "1" {
			b := &pklrender.Backend{Dir: root, Pkl: p}
			t.Cleanup(func() { _ = b.Close() })
			out = append(out, b)
		}
	} else {
		t.Logf("no Pkl backend: %v", err)
	}
	return out
}

func fixture(t *testing.T) *facts.Recorder {
	t.Helper()
	f, err := facts.ReadFixture(refDir + "/facts.json")
	if err != nil {
		t.Fatal(err)
	}
	return facts.NewRecorder(f)
}

// cuePorts are the components that config/cue ports. config/pkl also ports those that an app changes.
var cuePorts = []string{"network-policy", "spire-server"}

var checksumRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// normalise removes the differences that the port makes on purpose:
//   - The config checksum: render.sh hashes the yq text of the ConfigMaps before hydrate replaces @CELL_NAME@, and
//     the port hashes the final ConfigMaps. Both are a SHA-256, and both change when the config changes.
//   - The entries of spire-entries: yq and the language print each entry with other YAML spacing. The test
//     compares the parsed entries.
func normalise(o map[string]any) map[string]any {
	data, _ := json.Marshal(o)
	var c map[string]any
	_ = json.Unmarshal(data, &c)
	if render.Key(c) == "StatefulSet/spire-system/spire-server" {
		ann := c["spec"].(map[string]any)["template"].(map[string]any)["metadata"].(map[string]any)["annotations"].(map[string]any)
		if s, _ := ann["cell.poc.internal/config-checksum"].(string); checksumRE.MatchString(s) {
			ann["cell.poc.internal/config-checksum"] = "<sha256>"
		}
	}
	if render.Key(c) == "ConfigMap/spire-system/spire-entries" {
		if d, ok := c["data"].(map[string]any); ok {
			for k, v := range d {
				var e any
				_ = yaml.Unmarshal([]byte(v.(string)), &e)
				d[k] = e
			}
		}
	}
	return c
}

// TestBundlesMatchRenderScripts renders the ported components with each backend from the fixture facts of
// TestSpikeReference, and compares them with the render.sh output, object by object.
func TestBundlesMatchRenderScripts(t *testing.T) {
	refs, err := filepath.Glob(refDir + "/*/*.yaml")
	if err != nil || len(refs) == 0 {
		t.Fatalf("no reference renders: %v", err)
	}
	for _, b := range backends(t) {
		outputs := map[string]render.Output{}
		for _, ref := range refs {
			cluster, component := filepath.Base(filepath.Dir(ref)), strings.TrimSuffix(filepath.Base(ref), ".yaml")
			t.Run(b.Name()+"/"+cluster+"/"+component, func(t *testing.T) {
				out, ok := outputs[cluster]
				if !ok {
					out, err = b.Render(context.Background(), cluster, fixture(t))
					if err != nil {
						t.Fatal(err)
					}
					outputs[cluster] = out
				}
				data, err := os.ReadFile(ref)
				if err != nil {
					t.Fatal(err)
				}
				want, err := render.Docs(data)
				if err != nil {
					t.Fatal(err)
				}
				if b.Name() == "cue" && !slices.Contains(cuePorts, component) {
					t.Skip("config/cue does not port it")
				}
				got, ok := out.Bundles[component]
				if !ok {
					t.Fatalf("no bundle %s; bundles: %v", component, slices.Sorted(mapsKeys(out.Bundles)))
				}
				d := render.Diff(want, got, normalise)
				if !slices.Contains(cuePorts, component) {
					// kustomize sorts the objects of its output. Argo CD orders those of a bundle itself.
					d = slices.DeleteFunc(d, func(s string) bool { return strings.HasPrefix(s, "order differs") })
				}
				if len(d) > 0 {
					t.Errorf("%d differences:\n%s", len(d), strings.Join(d, "\n"))
				}
			})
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
	policy := bundle.DefaultPolicy()
	for _, b := range backends(t) {
		for _, c := range topo.Clusters {
			t.Run(b.Name()+"/"+c.Name, func(t *testing.T) {
				out, err := b.Render(context.Background(), c.Name, fixture(t))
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
				for _, comp := range out.Set {
					gotSet = append(gotSet, fmt.Sprintf("%s:%d:%s", comp.Name, comp.Wave, comp.Namespace))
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
	for _, b := range backends(t) {
		_, err := b.Render(context.Background(), "dev-cp", facts.NewRecorder(f))
		if err == nil || !strings.Contains(err.Error(), "dev-cell-2") {
			t.Errorf("%s: err = %v, want a refusal that names dev-cell-2", b.Name(), err)
		}
	}
}

// TestReplayIsByteIdentical renders dev-cp from the fixture, then again from the lock alone, and compares the
// YAML of every bundle and the lock bytes. It also checks that the render read only the facts it needs.
func TestReplayIsByteIdentical(t *testing.T) {
	for _, b := range backends(t) {
		rec := fixture(t)
		first, err := b.Render(context.Background(), "dev-cp", rec)
		if err != nil {
			t.Fatal(err)
		}
		lock := rec.Lock()
		names := slices.Sorted(mapsKeys(lock.Facts))
		want := []string{"cluster/dev-cp", "image/cluster-jwt-server", "keytest/dev-cell-1", "keytest/dev-cell-2", "live-cells", "mgmt-signing-pub", "operator-keys/dev-cp"}
		if !slices.Equal(names, want) {
			t.Errorf("%s read %v, want %v", b.Name(), names, want)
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

// TestManagementReadsNoCellFacts checks that a cluster with no agent cell reads no live cell and no key.
func TestManagementReadsNoCellFacts(t *testing.T) {
	for _, b := range backends(t) {
		rec := fixture(t)
		if _, err := b.Render(context.Background(), "management", rec); err != nil {
			t.Fatal(err)
		}
		if names := slices.Sorted(mapsKeys(rec.Lock().Facts)); !slices.Equal(names, []string{"cluster/management"}) {
			t.Errorf("%s: management read %v", b.Name(), names)
		}
	}
}

// TestBackendsAgree renders every cluster with each backend and compares the whole output byte for byte, and the
// facts that each read. The writer prints embedded YAML and the config checksum, so nothing may differ.
func TestBackendsAgree(t *testing.T) {
	bs := backends(t)
	if len(bs) < 2 {
		t.Skip("needs both backends (SPIKE_PKL=1)")
	}
	for _, cluster := range []string{"management", "dev-cp", "dev-cell-1", "dev-cell-2", "rogue"} {
		var want []byte
		var wantLock facts.Lock
		for i, b := range bs {
			rec := fixture(t)
			out, err := b.Render(context.Background(), cluster, rec)
			if err != nil {
				t.Fatalf("%s %s: %v", b.Name(), cluster, err)
			}
			maps.DeleteFunc(out.Bundles, func(n string, _ []map[string]any) bool { return !slices.Contains(cuePorts, n) })
			got, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			if i == 0 {
				want, wantLock = got, rec.Lock()
				continue
			}
			if string(got) != string(want) {
				var w, g map[string]any
				_ = json.Unmarshal(want, &w)
				_ = json.Unmarshal(got, &g)
				t.Errorf("%s: %s and %s differ:\n%s", cluster, bs[0].Name(), b.Name(), render.Diff([]map[string]any{w}, []map[string]any{g}, func(m map[string]any) map[string]any { return m }))
			}
			if a, b := wantLock.Digest(), rec.Lock().Digest(); a != b {
				t.Errorf("%s: the backends read other facts: %s and %s", cluster, a, b)
			}
		}
	}
}

// TestEmbeddedFilesMatchComponents: CUE embeds only files of its module and Pkl reads only below its root
// directory, so each config holds a copy of server.conf, controller-manager.yaml and datastore.yaml. The copies must stay
// equal to components/spire-server.
func TestEmbeddedFilesMatchComponents(t *testing.T) {
	for _, name := range []string{"server.conf", "controller-manager.yaml", "datastore.yaml"} {
		want, err := os.ReadFile(filepath.Join(root, "components/spire-server", name))
		if err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{"config/cue/layers/platform/spireserver", "config/pkl/layers/platform/spireserver"} {
			got, err := os.ReadFile(filepath.Join(root, dir, name))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != string(want) {
				t.Errorf("%s/%s differs from components/spire-server/%s: copy it again", dir, name, name)
			}
		}
	}
}
