//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

const m10ApprovalState = "approval-state"

// m10FloorRead returns the floor in ConfigMap approval-state of the cell. A cell with no floor file has the floor 0.0.
func m10FloorRead(t *testing.T, cell string) bundle.Version {
	t.Helper()
	out, err := kubectl(t, cell, "", "-n", "cell-ops-system", "get", "configmap", m10ApprovalState, "--ignore-not-found", "-o", `jsonpath={.data.floor\.json}`)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(out) == "" {
		return bundle.Version{}
	}
	var f struct {
		Floor bundle.Version `json:"floor"`
	}
	if err := json.Unmarshal([]byte(out), &f); err != nil {
		t.Fatalf("the floor of %s does not decode: %v\n%s", cell, err, out)
	}
	return f.Floor
}

// m10CelldScale sets the replicas of celld in the cell, and when it scales to 0 waits until no pod of celld is left.
func m10CelldScale(t *testing.T, cell string, replicas int) {
	t.Helper()
	// Only the harness-replicas field manager may change the replicas of a harness Deployment, so the call goes through setReplicas.
	setReplicas(t, cell, celldNamespace, "deployment/"+celldDeployment, replicas)
	if replicas == 0 {
		waitFor(t, "no celld pod in "+cell, 3*time.Minute, func() (bool, string) {
			out, err := kubectl(t, cell, "", "-n", celldNamespace, "get", "pods", "-l", "app.kubernetes.io/name="+celldDeployment, "-o", "name")
			return err == nil && strings.TrimSpace(out) == "", out
		})
		return
	}
	if _, err := kubectl(t, cell, "", "-n", celldNamespace, "rollout", "status", "deployment/"+celldDeployment, "--timeout=300s"); err != nil {
		t.Fatalf("wait for celld of %s: %v", cell, err)
	}
}

// m10FloorManager is the field manager of the floor writes of the harness. Only the harness lowers a floor, and celld never does, so the write
// carries its own name, which cell:verify accepts on approval-state when the entry owns floor.json alone. A running celld keeps the higher floor in
// memory and writes it back (approvestore prepare and flush on each Held and Floor call), so the caller writes only while no celld pod runs.
const m10FloorManager = "harness-floor"

// m10FloorPatch writes the floor into ConfigMap approval-state, as a writer of the ConfigMap can.
func m10FloorPatch(t *testing.T, cell string, v bundle.Version) {
	t.Helper()
	raw := m10JSONBody(t, map[string]any{"floor": v})
	patch := m10JSONBody(t, map[string]any{"data": map[string]string{"floor.json": raw}})
	if _, err := kubectl(t, cell, "", "-n", "cell-ops-system", "patch", "configmap", m10ApprovalState, "--type=merge", "--field-manager="+m10FloorManager, "-p", patch); err != nil {
		t.Fatalf("write the floor %s of %s: %v", m10Version(v), cell, err)
	}
}

// m10FloorSet writes the floor with celld scaled to 0, scales celld back to 1, waits for the rollout, and reads the floor again.
func m10FloorSet(t *testing.T, cell string, v bundle.Version) error {
	t.Helper()
	m10CelldScale(t, cell, 0)
	m10FloorPatch(t, cell, v)
	m10CelldScale(t, cell, 1)
	if got := m10FloorRead(t, cell); got != v {
		return fmt.Errorf("the floor of %s is %s after the write, want %s", cell, m10Version(got), m10Version(v))
	}
	return nil
}

// m10FloorRestore records the floor of the cell in build/gate/m10-floors, and registers the write back in t.Cleanup: celld scales to 0, the floor
// goes back to the ConfigMap, celld scales to 1, and the ConfigMap is read again before the marker goes. The engine never lowers a floor itself.
func m10FloorRestore(t *testing.T, cell string) {
	t.Helper()
	was := m10FloorRead(t, cell)
	line := cell + " " + m10Version(was)
	m10Mark(t, "m10-floors", line)
	t.Cleanup(func() {
		if err := m10FloorSet(t, cell, was); err != nil {
			t.Errorf("%v", err)
			return
		}
		m10Unmark(t, "m10-floors", line)
	})
}

// m10ApplyApproved signs a marker change of the app class, approves it as approver-c, and waits until the cell applies it. It returns the set
// and the attestation with the approval, as mgmtd holds it.
func m10ApplyApproved(t *testing.T, target string, raiseFloor bool) (mgmtapi.BundleSignResult, mgmtapi.PendingBundle) {
	t.Helper()
	m8WaitNoOpen(t, target)
	comps := m10Change(t, target, "app")
	res := m10Sign(t, target, comps, m10Author, raiseFloor)
	m10PushRoot(t, target, comps, res)
	p := m10ApproveAs(t, target, "approver-c", res)
	if !p.Served {
		t.Fatalf("the approval of approver-c did not serve the set of %s: waiting %q", target, p.Waiting)
	}
	m10Cosign(t, target)
	tb := m8Wait(t, target, p.OpID, m8SetWait)
	m8WantResult(t, tb.Result, op.OutcomeApplied, "", "*")
	if t.Failed() {
		t.FailNow()
	}
	return res, p
}

// TestM10Floor applies an approved set S1 and then an approved set S2 that raises the floor, on dev-cell-1. Gate check 3.
func TestM10Floor(t *testing.T) {
	m10Need(t)
	const cell = "dev-cell-1"
	// The cleanups run last in first out: the floor goes back first, and then the hydrated set takes a version above every probe set.
	m10RestoreTarget(t, cell)
	m10FloorRestore(t, cell)

	_, s1 := m10ApplyApproved(t, cell, false)
	s2Res, _ := m10ApplyApproved(t, cell, true)
	want := s2Res.Version

	t.Run("raised", func(t *testing.T) {
		began := time.Now()
		m15Within(t, "FLOOR_SECONDS", "the floor of S2 in the bundle status of "+cell, began, 3*time.Minute, func() (bool, string) {
			st := cellStatusOf(t, cell).BundleStatus
			if st == nil {
				return false, "no bundle status"
			}
			return st.Floor == want, "floor " + m10Version(st.Floor)
		})
		if got := m10FloorRead(t, cell); got != want {
			t.Errorf("approval-state of %s holds the floor %s, want %s", cell, m10Version(got), m10Version(want))
		}
	})

	// A writer of the bundle state lowers its mark. The version check then passes, and only the floor stops the replay of S1.
	t.Run("replay_below_floor", func(t *testing.T) {
		m8WaitNoOpen(t, cell)
		lowerMark(t, cell)
		served := m10Serve(t, cell, false, s1.Envelope)
		m10WantRefusal(t, m10Result(t, cell, served.OpID), op.ReasonVersionOld, "floor")
	})

	// Repair restores good[0] only above the floor. The test raises the floor above good[0], as a writer of the ConfigMap can.
	t.Run("repair_refuses", func(t *testing.T) {
		good := m8State(t, cell)
		if len(good.Good) == 0 {
			t.Fatalf("%s records no good set", cell)
		}
		above := good.Good[0].Version
		above.Counter += 1000
		// celld stays down while the floor is raised, so that the engine never takes it into memory.
		m10CelldScale(t, cell, 0)
		m10FloorPatch(t, cell, above)
		out, err := m8Command(t, 10*time.Minute, "", "run", "bundle", "--", "repair", "--target", cell)
		m10FloorPatch(t, cell, want)
		m10CelldScale(t, cell, 1)
		if err == nil {
			t.Errorf("bundle -- repair of %s succeeded with good[0] at %s below the floor %s:\n%s", cell, m10Version(good.Good[0].Version), m10Version(above), out)
			return
		}
		text := out + err.Error()
		if !strings.Contains(text, "below the floor") {
			t.Errorf("bundle -- repair refused for another reason than the floor: %s", text)
		}
	})
}

// lowerMark sets the version of the bundle state of the cell to 0.0, the mark that a writer of the ConfigMap can reach.
func lowerMark(t *testing.T, cell string) {
	t.Helper()
	ns := m8StateNamespace(cell)
	out, err := kubectl(t, cell, "", "-n", ns, "get", "configmap", "bundle-state", "-o", `jsonpath={.data.state\.json}`)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &st); err != nil {
		t.Fatalf("the bundle state of %s does not decode: %v", cell, err)
	}
	st["version"] = json.RawMessage(`{"epoch":0,"counter":0}`)
	raw := m10JSONBody(t, st)
	patch := m10JSONBody(t, map[string]any{"data": map[string]string{"state.json": raw}})
	if _, err := kubectl(t, cell, "", "-n", ns, "patch", "configmap", "bundle-state", "--type=merge", "-p", patch); err != nil {
		t.Fatalf("lower the mark of the bundle state of %s: %v", cell, err)
	}
	if got := m8State(t, cell).Version; got != (bundle.Version{}) {
		t.Fatalf("the mark of %s is %s after the write, want 0.0", cell, m10Version(got))
	}
}
