//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

const (
	// m11RefusalWait bounds the wait for a refusal in the log of celld.
	m11RefusalWait = 4 * time.Minute
	// m11AppliedWait is the time that each cell and envd have to hold a valid change.
	m11AppliedWait = 3 * time.Minute
)

// TestM11KeysetRules serves sets that the rules of the key sets refuse, with --force, which models a compromised mgmtd, so that each cell decides
// alone. A refused set must leave the held versions as they are. A valid change of the recovery set comes first: it gives the lower set, and
// the cells and envd then hold it.
func TestM11KeysetRules(t *testing.T) {
	m11Need(t)
	for _, class := range []string{"env-roots", "recovery"} {
		t.Cleanup(func() { m11Unserve(t, class) })
	}
	before, _ := m11Held(t, "recovery")

	t.Run("valid_change", func(t *testing.T) {
		out, err := m8Command(t, 15*time.Minute, "", "run", "recovery:rotate-key", "--", "--index", "5")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		_, set := m11Held(t, "recovery")
		m11WaitVersion(t, "recovery", set.Version, m11AppliedWait)
		if out, err := m8Command(t, m10Bound, "", "run", "keysets", "--", "show", "--write"); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	})

	t.Run("lower_version", func(t *testing.T) {
		_, now := m11Held(t, "recovery")
		prev := m11SetOf(t, before)
		if prev.Version.Compare(now.Version) >= 0 {
			t.Fatalf("the recovery set before the change is %s, not below the held %s", m10Version(prev.Version), m10Version(now.Version))
		}
		sets := m11SnapshotSets(t)
		served := m11Serve(t, "recovery", before)
		m11WaitRefusal(t, served, "recovery", "version", "below", m11RefusalWait)
		m11WantSets(t, sets)
		for _, cell := range m11Cells {
			if n := len(m11CelldLines(t, cell, served, "keyset_adopted", "recovery", "", "")); n != 0 {
				t.Errorf("%s adopted a recovery set after the lower set was served", cell)
			}
		}
		m11Unserve(t, "recovery")
	})

	held, _ := m11Held(t, "env-roots")
	change := m11Next(t, held)
	pending := m11Propose(t, change, true)
	s1 := m11Sign(t, 1, pending, change)
	s2 := m11Sign(t, 2, pending, change)

	// refused serves the envelope, waits for each cell to refuse it with the detail, and checks that no cell moved.
	refused := func(t *testing.T, envelope []byte, detail, text string) {
		t.Helper()
		sets := m11SnapshotSets(t)
		served := m11Serve(t, "env-roots", envelope)
		m11WaitRefusal(t, served, "env-roots", detail, text, m11RefusalWait)
		m11WantSets(t, sets)
	}

	t.Run("mgmtd_alone", func(t *testing.T) { refused(t, pending, "signers", "0 recovery keys signed") })

	t.Run("two_quorum", func(t *testing.T) { refused(t, m11Assemble(t, change, s1, s2), "signers", "2 recovery keys signed") })

	t.Run("skipped_counter", func(t *testing.T) {
		skipped := change
		skipped.Version.Counter++
		envelope := m11Assemble(t, skipped, m11Sig{ID: "recovery-1", Sig: m11Unsigned})
		refused(t, m11Assemble(t, skipped, m11Sign(t, 1, envelope, skipped), m11Sign(t, 2, envelope, skipped), m11Sign(t, 3, envelope, skipped)), "version", "after")
	})

	t.Run("same_key_twice", func(t *testing.T) {
		refused(t, m11Assemble(t, change, s1, s1, s2), "signers", "2 recovery keys signed")
	})
}

// TestM11RepairEnvRoots resets the cells that hold an env-roots set above mgmtd, which a mutated celld adopted in same_key_twice. mgmtd signs
// nothing while a cell reports a higher version (state_behind), so no proposal can repair it. The test deletes ConfigMap keyset-state in exactly
// those cells and restarts celld there: celld takes env-roots 1.1 from its pin and the newer sets from the records. It runs only with
// GATE_M11_REPAIR_ENVROOTS=1, and it refuses to run when no cell holds env-roots above mgmtd.
func TestM11RepairEnvRoots(t *testing.T) {
	if os.Getenv("GATE_M11_REPAIR_ENVROOTS") != "1" {
		t.Skip("set GATE_M11_REPAIR_ENVROOTS=1 to reset the key sets of the cells after a mutated run")
	}
	m11Need(t)
	_, base := m11Held(t, "env-roots")
	var ahead []string
	for _, cell := range m11Cells {
		if v, ok := m11CellSets(t, cell)["env-roots"]; ok && v.Compare(base.Version) > 0 {
			ahead = append(ahead, cell)
		}
	}
	if len(ahead) == 0 {
		t.Fatalf("no cell holds an env-roots set above %s of mgmtd: nothing to reset", m10Version(base.Version))
	}
	for _, cell := range ahead {
		if _, err := kubectl(t, cell, "", "-n", m11OpsNamespace, "delete", "configmap", m11KeysetState, "--ignore-not-found"); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		cmd := exec.CommandContext(ctx, "mise", "run", "cell:restart")
		cmd.Env = append(os.Environ(), "HARNESS_ONLY=cell-identity", "CELL="+cell)
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("cell:restart of %s: %v\n%s", cell, err, out)
		}
	}
	waitFor(t, "each reset cell to hold env-roots "+m10Version(base.Version)+" and mgmtd to be no longer behind", m11AppliedWait, func() (bool, string) {
		seen := ""
		for _, cell := range ahead {
			got := m11CellSets(t, cell)["env-roots"]
			seen += cell + "=" + m10Version(got) + " "
			if got != base.Version {
				return false, seen
			}
		}
		behind := mgmtStatus(t).Behind
		return !behind, seen + "behind=" + fmt.Sprint(behind)
	})
}
