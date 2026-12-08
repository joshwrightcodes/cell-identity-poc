package scripts

import (
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/topology"
)

// TestTopologyAdmissionSetEveryCluster: each cluster with components lists the set admission last, rogue lists none, and
// scripts/lib.sh turns the set into the harness component admission:kube-system after the other harness components.
func TestTopologyAdmissionSetEveryCluster(t *testing.T) {
	t.Parallel()
	topo, err := topology.Load("../../harness/topology.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(topo.Clusters) == 0 {
		t.Fatal("the topology holds no cluster")
	}
	for _, c := range topo.Clusters {
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			if len(c.Components) == 0 {
				if c.Name != "rogue" {
					t.Errorf("%s has no components, and only rogue may have none", c.Name)
				}
				return
			}
			if c.Name == "rogue" {
				t.Errorf("rogue lists the components %v, want none", c.Components)
			}
			if last := c.Components[len(c.Components)-1]; last != "admission" {
				t.Errorf("%s lists %v, want admission last", c.Name, c.Components)
			}
			out, errOut, err := libFunc(t, c.Name, `printf '%s\n' "${HARNESS_COMPONENTS[@]}"`)
			if err != nil {
				t.Fatalf("lib.sh failed for %s: %v\n%s", c.Name, err, errOut)
			}
			lines := strings.Fields(out)
			if len(lines) == 0 || lines[len(lines)-1] != "admission:kube-system" {
				t.Errorf("%s has the harness components %v, want admission:kube-system last", c.Name, lines)
			}
		})
	}
	if rogue, ok := topo.Cluster("rogue"); !ok || len(rogue.Components) != 0 {
		t.Errorf("rogue is %v, want a cluster with no components", rogue)
	}
}
