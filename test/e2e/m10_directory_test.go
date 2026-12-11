//go:build e2e

package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

const (
	// m10Removed is the approver that the directory tests remove and add again. It holds the role app.
	m10Removed = "approver-c"
	// m10ProposeBound bounds one approvers -- propose call, which reads two seeds and waits for mgmtd.
	m10ProposeBound = 10 * time.Minute
)

// m10View returns the directory that mgmtd holds.
func m10View(t *testing.T) mgmtapi.ApproversView {
	t.Helper()
	out, err := mgmtCtlErr("approvers", "get")
	if err != nil {
		t.Fatalf("mise run mgmt -- approvers get: %v\n%s", err, out)
	}
	var v mgmtapi.ApproversView
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &v); err != nil {
		t.Fatalf("mgmt -- approvers get printed %q: %v", out, err)
	}
	return v
}

// m10Holds reports whether the directory view lists the approver.
func m10Holds(v mgmtapi.ApproversView, id string) bool {
	return slices.ContainsFunc(v.Approvers, func(a mgmtapi.ApproverView) bool { return a.ID == id })
}

// m10IDs returns the sorted IDs of the approvers of the view.
func m10IDs(v mgmtapi.ApproversView) []string {
	var ids []string
	for _, a := range v.Approvers {
		ids = append(ids, a.ID)
	}
	slices.Sort(ids)
	return ids
}

// m10Propose runs approvers -- propose with the arguments. POC_APPROVER and one other approver sign the change.
func m10Propose(t *testing.T, args ...string) {
	t.Helper()
	out, err := m8Command(t, m10ProposeBound, "", append([]string{"run", "approvers", "--", "propose"}, args...)...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// m10CellsAt returns why each cell of the list does not hold the directory version, and nothing when every cell holds it. A cell in skip is
// left out, as a cut cell is.
func m10CellsAt(t *testing.T, cells []string, want bundle.Version, skip ...string) string {
	t.Helper()
	st := mgmtStatus(t)
	var lag []string
	for _, name := range cells {
		if slices.Contains(skip, name) {
			continue
		}
		found := false
		for _, cs := range st.Cells {
			if cs.Name != name {
				continue
			}
			found = true
			if !cs.Bound || cs.Approvers != want {
				lag = append(lag, fmt.Sprintf("%s holds %s", name, m10Version(cs.Approvers)))
			}
		}
		if !found {
			lag = append(lag, name+" is unknown to mgmtd")
		}
	}
	return strings.Join(lag, "; ")
}

// m10WaitCells waits until each connected cell reports the version that mgmtd holds now, and returns when the wait began from the end of the change.
func m10WaitCells(t *testing.T, name string, cells []string, began time.Time, skip ...string) bool {
	t.Helper()
	return m15Within(t, name, "each connected cell to hold the approver directory of mgmtd", began, m10DirectoryWait, func() (bool, string) {
		want := mgmtStatus(t).Approvers
		lag := m10CellsAt(t, cells, want, skip...)
		return lag == "", "mgmtd holds " + m10Version(want) + ": " + lag
	})
}

// m10RecoverCell recovers a cell that is more than 8 directory changes behind: celld scales to 0, because a running celld writes the
// ConfigMap again from memory, then the test deletes ConfigMap approval-state, and celld takes the current pin when it starts again.
func m10RecoverCell(t *testing.T, cell string) {
	t.Helper()
	m10CelldScale(t, cell, 0)
	if _, err := kubectl(t, cell, "", "-n", "cell-ops-system", "delete", "configmap", m10ApprovalState, "--ignore-not-found"); err != nil {
		t.Errorf("delete approval-state of %s: %v", cell, err)
	}
	m10CelldScale(t, cell, 1)
}

// m10EnsureApprover adds the approver again when the directory lacks it, after the breadcrumb m10-removed named it. A cell that does not
// follow within the wait gets the recovery of a cell that is far behind. The breadcrumb goes only when the directory holds the approver and owned is set: the test added the line.
func m10EnsureApprover(t *testing.T, id string, cells []string, owned bool) {
	t.Helper()
	if !m10Holds(m10View(t), id) {
		roles, pub := m10KeyEntry(t, id)
		m10Propose(t, "--add", id+":"+roles+":"+pub)
	}
	end := time.Now().Add(m10DirectoryWait)
	for m10CellsAt(t, cells, mgmtStatus(t).Approvers) != "" && time.Now().Before(end) {
		time.Sleep(5 * time.Second)
	}
	st := mgmtStatus(t)
	for _, c := range cells {
		lag := m10CellsAt(t, []string{c}, st.Approvers)
		if lag == "" {
			continue
		}
		bound := false
		for _, cs := range st.Cells {
			bound = bound || (cs.Name == c && cs.Bound)
		}
		if !bound {
			t.Errorf("%s is not bound, so the test does not recover it: %s", c, lag)
			continue
		}
		t.Errorf("%s. The recovery deletes ConfigMap approval-state of %s and with it the floor of the cell", lag, c)
		m10RecoverCell(t, c)
	}
	if !m10Holds(m10View(t), id) {
		t.Errorf("the directory of mgmtd lacks %s after the restore", id)
		return
	}
	if owned {
		m10Unmark(t, "m10-removed", id)
	}
}

// m10CelldLogHas reports whether the celld log of the cell since the time holds a line with the message and the detail.
func m10CelldLogHas(t *testing.T, cell string, since time.Time, msg, detail string) (bool, string) {
	t.Helper()
	logs, err := m9ptCelldLog(t, cell, since)
	if err != nil {
		return false, err.Error()
	}
	n := len(matching(logs, func(l logLine) bool { return l.str("msg") == msg && l.str("detail") == detail }))
	return n > 0, lastLines(logs, 2)
}

// TestM10DirectoryChange changes the approver directory on every cell. Verify row 5.
func TestM10DirectoryChange(t *testing.T) {
	m10Need(t)
	const target = "dev-cell-1"
	cells := clustersWith(t, agentCellSet)
	m10RestoreTarget(t, target)
	removedAdded := false
	t.Cleanup(func() { m10EnsureApprover(t, m10Removed, cells, removedAdded) })
	holds := m10Holds(m10View(t), m10Removed)
	if !holds {
		t.Fatalf("the directory lacks %s. Run: mise run gate:m10:repair", m10Removed)
	}

	// mgmtd alone cannot change the directory: a directory with no approver signature is no change for a cell. The marker goes before the force.
	t.Run("mgmtd_alone_refused", func(t *testing.T) {
		before := m10View(t)
		m10Mark(t, "m10-forced", time.Now().UTC().Format(time.RFC3339))
		t.Cleanup(func() {
			if _, err := os.Stat(m10GateFile("m10-forced")); err != nil {
				return
			}
			out, err := m8Command(t, m10ProposeBound, "", "run", "approvers", "--", "restore")
			if err != nil {
				t.Errorf("restore the directory: %v\n%s", err, out)
				return
			}
			_ = os.Remove(m10GateFile("m10-forced"))
		})
		change := m10ForcedChange(t, before)
		began := time.Now()
		if out, err := m8Command(t, m10Bound, change, "run", "mgmt", "--", "approvers", "propose", "--force"); err != nil {
			t.Fatalf("force the directory: %v\n%s", err, out)
		}
		for _, cell := range cells {
			waitFor(t, cell+" to log approvers_refused with the detail signers", m10DirectoryWait, func() (bool, string) {
				return m10CelldLogHas(t, cell, began.Add(-logMargin), "approvers_refused", "signers")
			})
		}
		st := mgmtStatus(t)
		for _, cs := range st.Cells {
			if slices.Contains(cells, cs.Name) && cs.Approvers != before.Version {
				t.Errorf("%s reports the directory %s after the forced change, want it to keep %s", cs.Name, m10Version(cs.Approvers), m10Version(before.Version))
			}
		}
		if out, err := m8Command(t, m10ProposeBound, "", "run", "approvers", "--", "restore"); err != nil {
			t.Fatalf("restore the directory: %v\n%s", err, out)
		}
		now := m10View(t)
		if ids, want := m10IDs(now), m10IDs(before); !slices.Equal(ids, want) {
			t.Errorf("mgmtd lists the approvers %v after the restore, want %v", ids, want)
		}
		_ = os.Remove(m10GateFile("m10-forced"))
		m10WaitCells(t, "RESTORE_SECONDS", cells, time.Now())
	})

	// Two approvers change the directory, and every cell follows. The breadcrumb goes before the removal.
	t.Run("two_approvers_adopted", func(t *testing.T) {
		before := mgmtStatus(t).Approvers
		removedAdded = m10Mark(t, "m10-removed", m10Removed)
		m10Propose(t, "--remove", m10Removed)
		began := time.Now()
		if now := mgmtStatus(t).Approvers; now.Compare(before) <= 0 {
			t.Fatalf("mgmtd holds the directory %s after the removal, want a version above %s", m10Version(now), m10Version(before))
		}
		m10WaitCells(t, "DIRECTORY_SECONDS", cells, began)
		if m10Holds(m10View(t), m10Removed) {
			t.Errorf("the directory still lists %s", m10Removed)
		}
	})

	// A removed approver signs a set with its own key. mgmtd would refuse the approval, so the test attaches it with no check and serves with force.
	t.Run("removed_approver_refused", func(t *testing.T) {
		m8WaitNoOpen(t, target)
		comps := m10Change(t, target, "app")
		res := m10Sign(t, target, comps, m10Author, false)
		before := m8Snapshot(t, target)
		m10Approve(t, target, m10Removed, m10Signature(t, target, m10Removed, res), true)
		served := m10Serve(t, target, true, nil)
		m10WantRefusal(t, m10Result(t, target, served.OpID), op.ReasonApprovalMissing, "unknown_approver")
		m8RequireSame(t, before, m8Snapshot(t, target))
	})

	t.Run("readd", func(t *testing.T) {
		roles, pub := m10KeyEntry(t, m10Removed)
		m10Propose(t, "--add", m10Removed+":"+roles+":"+pub)
		began := time.Now()
		m10WaitCells(t, "READD_SECONDS", cells, began)
		if !m10Holds(m10View(t), m10Removed) {
			t.Errorf("the directory lacks %s after it was added again", m10Removed)
		}
	})
}

// m10ForcedChange returns the unsigned directory that adds an approver which only this test holds to the held directory. approverctl makes the
// canonical form, as approvers -- propose does. The files hold public data only.
func m10ForcedChange(t *testing.T, held mgmtapi.ApproversView) string {
	t.Helper()
	dir := t.TempDir()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	heldFile, pubFile := filepath.Join(dir, "held.env"), filepath.Join(dir, "new.pub")
	if err := os.WriteFile(heldFile, held.Envelope, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pubFile, []byte(base64.StdEncoding.EncodeToString(pub)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	id := "m10-" + randomHex(t, 3)
	out, err := m8Command(t, m10Bound, "", "run", "approverctl", "--", "directory", "change", "--from", heldFile, "--add", id+":app:"+pubFile)
	if err != nil {
		t.Fatalf("approverctl directory change: %v\n%s", err, out)
	}
	line := m10LastJSON(out)
	if !strings.Contains(line, id) {
		t.Fatalf("approverctl directory change printed %q, want a directory with %s", out, id)
	}
	return line
}

// TestM10DirectoryFirstOnReconnect cuts dev-cell-2 from dev-cp, queues an approved set for it, removes the approver, and heals. The cell must
// adopt the directory before it reads the queued set, so it refuses the set. Reads during the cut use mgmtd and the gateway, the connected side.
func TestM10DirectoryFirstOnReconnect(t *testing.T) {
	m10Need(t)
	const target = "dev-cell-2"
	cells := clustersWith(t, agentCellSet)
	if !slices.Contains(cells, target) {
		t.Skipf("the topology has no %s", target)
	}
	m10RestoreTarget(t, target)
	// The cleanups run last in first out: the heal goes first, then the approver comes back, and then the hydrated set.
	removedAdded := false
	t.Cleanup(func() { m10EnsureApprover(t, m10Removed, cells, removedAdded) })
	if !m10Holds(m10View(t), m10Removed) {
		t.Fatalf("the directory lacks %s. Run: mise run gate:m10:repair", m10Removed)
	}
	m8WaitNoOpen(t, target)
	comps := m10Change(t, target, "app")
	res := m10Sign(t, target, comps, m10Author, false)
	m10PushRoot(t, target, comps, res)
	removedAdded = m10Mark(t, "m10-removed", m10Removed)

	cut := cutLink(t, target, spireCluster, "both", 10*time.Minute)
	waitFor(t, "the gateway to hold no stream of "+target, 3*time.Minute, func() (bool, string) {
		s := gwStatus(t)
		return s.Streams[target] == 0, fmt.Sprintf("streams %v", s.Streams)
	})
	p := m10ApproveAs(t, target, m10Removed, res)
	if !p.Served {
		t.Fatalf("the approval of %s did not serve the set of %s: waiting %q", m10Removed, target, p.Waiting)
	}
	m10Cosign(t, target)
	waitFor(t, "the gateway to queue the set for "+target, 2*time.Minute, func() (bool, string) {
		s := gwStatus(t)
		return s.Queued[target] > 0, fmt.Sprintf("queued %v", s.Queued)
	})
	before := mgmtStatus(t).Approvers
	m10Propose(t, "--remove", m10Removed)
	// mgmtd and the connected cell follow. The cut cell cannot, and mgmtd shows what it reported last.
	m10WaitCells(t, "CONNECTED_SECONDS", cells, time.Now(), target)
	now := mgmtStatus(t).Approvers
	if now.Compare(before) <= 0 {
		t.Fatalf("mgmtd holds the directory %s after the removal, want a version above %s", m10Version(now), m10Version(before))
	}
	if got := cellStatusOf(t, target).Approvers; got == now {
		t.Fatalf("%s reports the new directory %s during the cut", target, m10Version(got))
	}
	cut.Heal(t)
	if !cut.healed {
		t.Fatalf("the cut %s of %s is not healed", cut.Tag, target)
	}
	healed := time.Now()

	t.Run("directory_first", func(t *testing.T) {
		m10WaitCells(t, "DIRECTORY_FIRST_SECONDS", cells, healed)
		tb := m8Wait(t, target, p.OpID, 5*time.Minute)
		m10WantRefusal(t, tb.Result, op.ReasonApprovalMissing, "unknown_approver")
	})
	t.Run("readd", func(t *testing.T) {
		roles, pub := m10KeyEntry(t, m10Removed)
		m10Propose(t, "--add", m10Removed+":"+roles+":"+pub)
		m10WaitCells(t, "READD_SECONDS", cells, time.Now())
	})
}

// TestM10ApproversLagAlert proves that the rule "Approvers behind mgmtd" fires when a cell reports a version below that of mgmtd for 10 minutes,
// and clears when the cell reports the version again. The synthetic cell reports 0, and then a version far above that of mgmtd.
func TestM10ApproversLagAlert(t *testing.T) {
	creds := m15RequireGrafana(t)
	const slack = 3 * time.Minute
	cell := func(value float64) func(string) []m15Synth {
		return func(v string) []m15Synth { return []m15Synth{m15Cell("celld.approvers.version", value, v)} }
	}
	m10AlertProof(t, creds, "Approvers behind mgmtd", "platform_cell", cell(0), cell(1<<30), 10*time.Minute+slack, slack)
}
