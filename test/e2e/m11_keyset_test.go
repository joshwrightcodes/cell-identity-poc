//go:build e2e

package e2e

import (
	"testing"
	"time"
)

const (
	// m11RefusalWait bounds the wait for a refusal in the log of celld.
	m11RefusalWait = 4 * time.Minute
	// m11AppliedWait is the time that each cell and envd have to hold a valid change.
	m11AppliedWait = 3 * time.Minute
	// m11Soak is the time that a set with no refusal line stays served before the test reads the cells.
	m11Soak = 90 * time.Second
)

// TestM11KeysetRules serves sets that the rules of the key sets refuse, with --force, which models a compromised mgmtd, so that each cell decides
// alone. A refused set must leave the held versions as they are. A valid change of the recovery set comes first: it gives the lower set, and
// the cells and envd then hold it.
func TestM11KeysetRules(t *testing.T) {
	m11Need(t)
	t.Cleanup(func() {
		for _, class := range []string{"env-roots", "recovery"} {
			m11Unserve(t, class)
		}
	})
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
		time.Sleep(m11Soak)
		m11WantSets(t, sets)
		for _, cell := range m11Cells {
			if n := len(m11CelldLines(t, cell, served, "keyset_adopted", "recovery", "")); n != 0 {
				t.Errorf("%s adopted a recovery set after the lower set was served", cell)
			}
			for _, l := range m11Refusals(t, cell, served, "recovery", "") {
				if l.str("detail") != "version" {
					t.Errorf("%s refused the lower recovery set with detail %q, want version", cell, l.str("detail"))
				}
			}
		}
		m11Unserve(t, "recovery")
	})

	held, roots := m11Held(t, "env-roots")
	change := m11Build(t, "env-roots", held, "--add", m11Root(t, roots.Env))
	pending := m11Propose(t, change, true)
	s1 := m11Sign(t, 1, pending, change)
	s2 := m11Sign(t, 2, pending, change)

	// refused serves the envelope, waits for each cell to refuse it with the detail, and checks that no cell moved.
	refused := func(t *testing.T, envelope []byte, detail string) {
		t.Helper()
		sets := m11SnapshotSets(t)
		served := m11Serve(t, "env-roots", envelope)
		m11WaitRefusal(t, served, "env-roots", detail, m11RefusalWait)
		m11WantSets(t, sets)
	}

	t.Run("mgmtd_alone", func(t *testing.T) { refused(t, pending, "signers") })

	t.Run("two_quorum", func(t *testing.T) { refused(t, m11Assemble(t, change, s1, s2), "signers") })

	t.Run("same_key_twice", func(t *testing.T) { refused(t, m11Assemble(t, change, s1, s1, s2), "signers") })

	t.Run("skipped_counter", func(t *testing.T) {
		skipped := change
		skipped.Version.Counter++
		envelope := m11Assemble(t, skipped, m11Sig{ID: "recovery-1", Sig: m11Unsigned})
		refused(t, m11Assemble(t, skipped, m11Sign(t, 1, envelope, skipped), m11Sign(t, 2, envelope, skipped), m11Sign(t, 3, envelope, skipped)), "version")
	})
}
