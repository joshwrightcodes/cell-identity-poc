package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// spikeRefDir holds the render.sh output that the config language spike (internal/render) compares with. The
// files are written by TestSpikeReference with SPIKE_REFERENCE_WRITE=1, and checked against the scripts otherwise.
const spikeRefDir = "../../config/testdata/reference"

// spikeNodeIPs is the node address that the network-policy reference renders with.
const spikeNodeIPs = "172.18.0.4"

// TestSpikeReference renders network-policy and spire-server with the stub host commands, and the kustomizations that
// the Pkl config ports, for the clusters that the spike ports, and compares the output with config/testdata/reference. SPIKE_REFERENCE_WRITE=1 rewrites the files.
// It also writes facts.json there: the facts that the stubs serve, in the form of the fixture source of
// internal/render/facts, so the spike renders from the same inputs.
func TestSpikeReference(t *testing.T) {
	t.Parallel()
	write := os.Getenv("SPIKE_REFERENCE_WRITE") == "1"
	type job struct{ component, cluster string }
	jobs := []job{
		{"network-policy", "management"}, {"network-policy", "dev-cp"}, {"network-policy", "dev-cell-1"},
		{"spire-server", "management"}, {"spire-server", "dev-cp"},
	}
	for _, cluster := range []string{"management", "dev-cp", "dev-cell-1"} {
		for _, component := range []string{"namespaces", "mesh-policy", "apps-demo"} {
			data, err := exec.Command("kustomize", "build", "../../components/"+component).Output()
			if err != nil {
				t.Fatalf("kustomize build %s: %v", component, err)
			}
			out := strings.NewReplacer("@CELL_NAME@", cluster, "@CELL_MESH_TRUST_DOMAIN@", cluster+".mesh.poc.internal").Replace(string(data))
			compareReference(t, write, cluster, component, out)
		}
	}
	digest := ""
	operatorKeys := map[string][]string{}
	for _, j := range jobs {
		r := renderScript(t, j.component, "/ko-app/cluster-jwt-server",
			append([]string{"STUB_CELL=" + j.cluster, "NODE_IPS=" + spikeNodeIPs}, serverFacts...)...)
		if r.err != nil {
			t.Fatalf("%s %s: render failed: %v\n%s", j.component, j.cluster, r.err, r.stderr)
		}
		digest = r.digest
		out := strings.ReplaceAll(r.stdout, "@CELL_NAME@", j.cluster)
		if j.component == "spire-server" {
			if m := regexp.MustCompile(`operator_public_keys = \[(.*)\]`).FindStringSubmatch(out); m != nil {
				for k := range strings.SplitSeq(m[1], ", ") {
					operatorKeys[j.cluster] = append(operatorKeys[j.cluster], strings.Trim(k, `"`))
				}
			}
		}
		compareReference(t, write, j.cluster, j.component, out)
	}
	sum := sha256.Sum256([]byte(stubBinary))
	facts := map[string]any{
		"cluster/management": clusterFacts(),
		"cluster/dev-cp":     clusterFacts(),
		"cluster/dev-cell-1": clusterFacts(),
		"cluster/dev-cell-2": clusterFacts(),
		"live-cells":         []string{"management", "dev-cp", "dev-cell-1", "dev-cell-2", "rogue"},
		"mgmt-signing-pub":   stubMgmtKey,
		"image/cluster-jwt-server": map[string]string{
			"ref":    "localhost:5001/cluster-jwt-server@" + digest,
			"sha256": hex.EncodeToString(sum[:]),
		},
		"keytest/dev-cell-1": []string{},
		"keytest/dev-cell-2": []string{},
	}
	for cluster, keys := range operatorKeys {
		facts["operator-keys/"+cluster] = keys
	}
	data, err := json.MarshalIndent(facts, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	data = append(data, '\n')
	path := filepath.Join(spikeRefDir, "facts.json")
	if write {
		if err := os.WriteFile(path, data, 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	if want, err := os.ReadFile(path); err != nil || string(want) != string(data) {
		t.Errorf("%s differs from the stub facts. Run: SPIKE_REFERENCE_WRITE=1 mise run test -- ./test/render -run TestSpikeReference", path)
	}
}

// compareReference compares the render of a component with its reference file, or writes the file.
func compareReference(t *testing.T, write bool, cluster, component, out string) {
	t.Helper()
	path := filepath.Join(spikeRefDir, cluster, component+".yaml")
	if write {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("%v. Run: SPIKE_REFERENCE_WRITE=1 mise run test -- ./test/render -run TestSpikeReference", err)
	}
	if string(want) != out {
		t.Errorf("%s differs from the render of %s for %s. Run: SPIKE_REFERENCE_WRITE=1 mise run test -- ./test/render -run TestSpikeReference", path, component, cluster)
	}
}

// clusterFacts returns the facts.env values of serverFacts and spikeNodeIPs, as the fixture source holds them.
func clusterFacts() map[string]string {
	f := map[string]string{"NODE_IPS": spikeNodeIPs}
	for _, kv := range serverFacts {
		k, v, _ := strings.Cut(kv, "=")
		f[k] = v
	}
	return f
}
