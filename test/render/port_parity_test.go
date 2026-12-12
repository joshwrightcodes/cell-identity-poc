package render

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	cfgrender "github.com/joshwrightcodes/cell-identity-poc/internal/render"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/cuerender"
	"github.com/joshwrightcodes/cell-identity-poc/internal/render/facts"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// The parity harness of the CUE port. For each cluster it runs scripts/hydrate.sh with the stub host commands,
// renders config/cue with the live fact readers under the same stubs, and compares each component that config/cue
// ports with the bundle of hydrate, object by object.
//
//	PORT_ONLY=<component>[,<component>]  compares only those components.
//	PORT_CLUSTERS=<cluster>[,<cluster>]  runs only those clusters (not with PORT_REFERENCE_WRITE).
//	PORT_REFERENCE_WRITE=1               writes config/testdata/reference: the bundles of hydrate and facts.json,
//	                                     the facts that the stubs serve, for the fast tests of internal/render.

const portRefDir = "../../config/testdata/reference"

// portClusters are the clusters with components. rogue has none.
var portClusters = []string{"management", "dev-cp", "dev-cell-1", "dev-cell-2"}

// portBinaries are the binaries of the stub image, so every ko image of a render has its binary.
const portBinaries = "/ko-app/cell-proxy /ko-app/cellgw /ko-app/cluster-jwt-agent /ko-app/cluster-jwt-server /ko-app/mgmtd /ko-app/netprobe"

// portFacts is the facts.env of every cluster under the stubs.
const portFacts = "POD_CIDR='10.244.0.0/16'\nSERVICE_CIDR='10.111.0.0/16'\nNODE_IPS='172.18.0.4'\nAPI_SERVER_IPS='172.18.0.4'\n" +
	"API_SERVER_PORT='6443'\nAPI_SERVICE_IP='10.111.0.1'\nDNS_SERVICE_IP='10.111.0.10'\n"

type portRender struct {
	bundles map[string][]byte
	build   string
}

// hydrateUnderStubs runs scripts/hydrate.sh for cluster with the stub host commands and returns its bundles. It
// renders every component through render.sh or kustomize (HYDRATE_ENGINE=scripts), the reference of the port.
func hydrateUnderStubs(t *testing.T, cluster string) portRender {
	return hydrateWith(t, cluster, "scripts")
}

func hydrateWith(t *testing.T, cluster, engine string) portRender {
	t.Helper()
	testtool.Need(t, "kustomize", "helm")
	build := t.TempDir()
	if err := os.MkdirAll(filepath.Join(build, cluster), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(build, cluster, "facts.env"), []byte(portFacts), 0o644); err != nil {
		t.Fatal(err)
	}
	r := runStubbed(t, portBinaries, "", []string{repoRoot(t) + "/scripts/hydrate.sh"}, "CELL="+cluster, "POC_BUILD_ROOT="+build, "HYDRATE_ENGINE="+engine, "RENDER_APPS=0")
	if r.err != nil {
		t.Fatalf("hydrate %s: %v\n%s", cluster, r.err, r.stderr)
	}
	out := portRender{bundles: map[string][]byte{}, build: build}
	entries, err := os.ReadDir(filepath.Join(build, cluster, "bundles"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(build, cluster, "bundles", e.Name(), "manifests.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		out.bundles[e.Name()] = data
	}
	return out
}

// renderCUE renders cluster with config/cue, reading facts through the live readers under the stubs.
func renderCUE(t *testing.T, cluster, build string) (cfgrender.Output, facts.Lock) {
	t.Helper()
	st := newStubs(t, portBinaries, "POC_BUILD_ROOT="+build)
	rec := facts.NewRecorder(facts.Live{Root: repoRoot(t), BuildRoot: build, Env: st.env})
	// The scripts know no app, so the CUE side renders without the apps too.
	be := &cuerender.Backend{Dir: repoRoot(t), NoApps: true}
	out, err := be.Render(context.Background(), cluster, rec)
	if err != nil {
		t.Fatalf("cue render of %s: %v", cluster, err)
	}
	return out, rec.Lock()
}

func TestPortParity(t *testing.T) {
	t.Parallel()
	only := map[string]bool{}
	for n := range strings.SplitSeq(os.Getenv("PORT_ONLY"), ",") {
		if n != "" {
			only[n] = true
		}
	}
	write := os.Getenv("PORT_REFERENCE_WRITE") == "1"
	var mu sync.Mutex
	allFacts := map[string]json.RawMessage{}
	var wg sync.WaitGroup
	clusters := portClusters
	if v := os.Getenv("PORT_CLUSTERS"); v != "" {
		if write {
			t.Fatal("PORT_REFERENCE_WRITE needs every cluster, so it cannot go with PORT_CLUSTERS")
		}
		clusters = strings.Split(v, ",")
	}
	for _, cluster := range clusters {
		wg.Add(1)
		t.Run(cluster, func(t *testing.T) {
			defer wg.Done()
			h := hydrateUnderStubs(t, cluster)
			out, lock := renderCUE(t, cluster, h.build)
			if write {
				writeReference(t, cluster, h.bundles)
				mu.Lock()
				for name, e := range lock.Facts {
					if prev, ok := allFacts[name]; ok && string(prev) != string(e.Value) {
						t.Errorf("fact %s differs between clusters: %s and %s", name, prev, e.Value)
					}
					allFacts[name] = e.Value
				}
				mu.Unlock()
			}
			var unported []string
			for name := range h.bundles {
				if _, ok := out.Bundles[name]; !ok {
					unported = append(unported, name)
				}
			}
			slices.Sort(unported)
			if len(unported) > 0 {
				t.Logf("not ported yet: %s", strings.Join(unported, " "))
			}
			for _, name := range slices.Sorted(maps.Keys(out.Bundles)) {
				if len(only) > 0 && !only[name] {
					continue
				}
				want, ok := h.bundles[name]
				if !ok {
					t.Errorf("%s: config/cue renders a bundle that hydrate does not", name)
					continue
				}
				wantObjs, err := cfgrender.Docs(want)
				if err != nil {
					t.Fatalf("%s: hydrate output: %v", name, err)
				}
				var diffs []string
				for _, d := range cfgrender.Diff(wantObjs, out.Bundles[name], cfgrender.ParityNormalise) {
					// Argo CD and kubectl apply order the objects of a bundle themselves.
					if !strings.HasPrefix(d, "order differs") {
						diffs = append(diffs, d)
					}
				}
				if len(diffs) > 0 {
					t.Errorf("%s/%s differs from hydrate in %d objects:\n%s", cluster, name, len(diffs), strings.Join(diffs, "\n"))
				}
			}
		})
	}
	wg.Wait()
	if write {
		data, err := json.MarshalIndent(allFacts, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(portRefDir, "facts.json"), append(data, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func writeReference(t *testing.T, cluster string, bundles map[string][]byte) {
	t.Helper()
	dir := filepath.Join(portRefDir, cluster)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, data := range bundles {
		if err := os.WriteFile(filepath.Join(dir, name+".yaml"), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// TestUpstreamCurrent checks that every components/<name>/upstream.yaml is the output of its upstream.sh.
func TestUpstreamCurrent(t *testing.T) {
	t.Parallel()
	testtool.Need(t, "kustomize", "helm")
	r := runStubbed(t, portBinaries, "", []string{repoRoot(t) + "/scripts/config-upstream.sh", "--check"})
	if r.err != nil {
		t.Fatalf("upstream.yaml differs from upstream.sh (run mise run config:upstream): %v\n%s%s", r.err, r.stdout, r.stderr)
	}
}

// TestHydrateRendersThroughCUE runs scripts/hydrate.sh with the default engine, which renders the ported components
// through bundlectl render, and compares every bundle with the scripts engine.
func TestHydrateRendersThroughCUE(t *testing.T) {
	t.Parallel()
	const cluster = "dev-cp"
	want := hydrateWith(t, cluster, "scripts")
	got := hydrateWith(t, cluster, "cue")
	if _, err := os.Stat(filepath.Join(got.build, cluster, "render", "facts.lock.json")); err != nil {
		t.Fatalf("hydrate did not render through bundlectl: %v", err)
	}
	for _, name := range slices.Sorted(maps.Keys(want.bundles)) {
		w, err := cfgrender.Docs(want.bundles[name])
		if err != nil {
			t.Fatal(err)
		}
		g, err := cfgrender.Docs(got.bundles[name])
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, d := range cfgrender.Diff(w, g, cfgrender.ParityNormalise) {
			if !strings.HasPrefix(d, "order differs") {
				t.Errorf("%s: %s", name, d)
			}
		}
	}
}
