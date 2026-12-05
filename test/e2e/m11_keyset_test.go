//go:build e2e

package e2e

import (
	"os"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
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

// TestM11RepairEnvRoots puts mgmtd on the env-roots set that the cells hold after a mutated celld adopted the set of same_key_twice. It proposes
// the same set again, signs it with three recovery keys and lets mgmtd adopt it, so that the payload of mgmtd and of the cells is one. It runs
// only with GATE_M11_REPAIR_ENVROOTS=1. It refuses to run unless a cell holds the env-roots set one counter above mgmtd, with the payload that
// the proposal would have, and no cell holds another payload above mgmtd.
func TestM11RepairEnvRoots(t *testing.T) {
	if os.Getenv("GATE_M11_REPAIR_ENVROOTS") != "1" {
		t.Skip("set GATE_M11_REPAIR_ENVROOTS=1 to repair the env-roots set after a mutated run")
	}
	m11Need(t)
	held, base := m11Held(t, "env-roots")
	change := m11Next(t, held)
	want := m11Digest(t, change)
	above := 0
	for _, cell := range m11Cells {
		h, ok := m11CellHeld(t, cell)["env-roots"]
		if !ok || h.Set.Version.Compare(base.Version) <= 0 {
			continue
		}
		above++
		if h.Set.Version != change.Version || h.PayloadSHA256 != want {
			t.Fatalf("%s holds the env-roots set %s with the digest %s, and the proposal would be %s with %s: nothing was proposed",
				cell, m10Version(h.Set.Version), h.PayloadSHA256, m10Version(change.Version), want)
		}
	}
	if above == 0 {
		t.Fatalf("no cell holds an env-roots set above %s of mgmtd: nothing to repair", m10Version(base.Version))
	}
	t.Cleanup(func() { m11Unserve(t, "env-roots") })
	pending := m11Propose(t, change, true)
	for _, i := range []int{1, 2, 3} {
		m11Post(t, "env-roots", m11Sign(t, i, pending, change))
	}
	now, set := m11Held(t, "env-roots")
	if h, _, err := keyset.Parse(now); err != nil || h.PayloadSHA256 != want {
		t.Fatalf("mgmtd holds the env-roots set %s with another digest than the proposal", m10Version(set.Version))
	}
	m11WaitVersion(t, "env-roots", set.Version, m11AppliedWait)
	for _, cell := range m11Cells {
		if h := m11CellHeld(t, cell)["env-roots"]; h.PayloadSHA256 != want {
			t.Errorf("%s holds the env-roots digest %s, want %s", cell, h.PayloadSHA256, want)
		}
	}
}
