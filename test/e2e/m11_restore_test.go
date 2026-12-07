//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const (
	// m11RestoreStateWait bounds mgmt:restore-state: the scale down, the Job and the scale up.
	m11RestoreStateWait = 15 * time.Minute
	// m11ResumeWait bounds mgmt:resume: the epoch bump, the restores and the wait for behind:false.
	m11ResumeWait = 30 * time.Minute
	// m11ReportWait is the time that envd and the cells have to report to a restarted mgmtd, and to answer a spec that it serves.
	m11ReportWait = 6 * time.Minute
	// m11EnvdRefusalWait covers the window of five minutes in which envd logs one refusal of a pair, with a margin.
	m11EnvdRefusalWait = 7 * time.Minute
	// m11PinWait bounds the cell:up of dev-cp that pins the new key of mgmtd.
	m11PinWait = 25 * time.Minute
)

var m11BackupName = regexp.MustCompile(`^state\.json\.backup-[0-9A-Za-z.-]+$`)

// m11RestoreClean skips the test unless GATE_M11_RESTORE is 1, and fails it when a restore is under way or mgmtd is not in a state to start from.
func m11RestoreClean(t *testing.T) {
	t.Helper()
	if os.Getenv("GATE_M11_RESTORE") != "1" {
		t.Skip("GATE_M11_RESTORE is not 1")
	}
	m11Need(t)
	m10Need(t)
	if _, err := os.Stat(m10GateFile("m11-restore")); err == nil {
		t.Fatal("build/gate/m11-restore exists. Run: mise run gate:m11:repair")
	}
	if st := mgmtStatus(t); st.Behind || st.StagedKey != "" || st.Reason != "" || st.RestoreActive {
		t.Fatalf("mgmtd shows behind %v, stagedKey %q, reason %q and restoreActive %v. Run: mise run gate:m11:repair", st.Behind, st.StagedKey, st.Reason, st.RestoreActive)
	}
	if !m10Holds(m10View(t), m10Removed) {
		t.Fatalf("the directory lacks %s. Run: mise run gate:m10:repair", m10Removed)
	}
}

// m11Backup has mgmtd copy its state and returns the name of the copy.
func m11Backup(t *testing.T) string {
	t.Helper()
	out, err := m8Command(t, m10Bound, "", "run", "mgmt", "--", "backup")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var res mgmtapi.BackupResult
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &res); err != nil || !m11BackupName.MatchString(res.Name) {
		t.Fatalf("mgmt -- backup printed %q, want a backup name: %v", out, err)
	}
	return res.Name
}

// m11RestoreState puts the backup in place of the state of mgmtd with mgmt:restore-state.
func m11RestoreState(t *testing.T, backup string) {
	t.Helper()
	out, err := m8Command(t, m11RestoreStateWait, "", "run", "mgmt:restore-state", "--", "--from", backup)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// m11Resume runs mgmt:resume and waits until mgmtd is not behind.
func m11Resume(t *testing.T) {
	t.Helper()
	out, err := m8Command(t, m11ResumeWait, "", "run", "mgmt:resume")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	waitFor(t, "mgmtd to show behind false", m11ReportWait, func() (bool, string) {
		st := mgmtStatus(t)
		return !st.Behind, fmt.Sprintf("behind %v, marks %s", st.Behind, m11BehindMarks(st.Marks))
	})
}

// m11BehindMarks lists the marks whose held value differs from the reported one.
func m11BehindMarks(marks []mgmtapi.Mark) string {
	var out []string
	for _, m := range marks {
		if m.Held != m.Reported {
			out = append(out, fmt.Sprintf("%s held %s reported %s", m.Name, m.Held, m.Reported))
		}
	}
	return strings.Join(out, "; ")
}

// m11Marks returns the marks of the status by name.
func m11Marks(marks []mgmtapi.Mark) map[string]mgmtapi.Mark {
	out := map[string]mgmtapi.Mark{}
	for _, m := range marks {
		out[m.Name] = m
	}
	return out
}

// m11EpochView returns the answer of mgmt -- epoch get.
func m11EpochView(t *testing.T) mgmtapi.EpochView {
	t.Helper()
	out, err := m8Command(t, m10Bound, "", "run", "mgmt", "--", "epoch", "get")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var v mgmtapi.EpochView
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &v); err != nil {
		t.Fatalf("mgmt -- epoch get printed %q: %v", out, err)
	}
	return v
}

// m11ProposeEpoch has mgmtd propose the epoch above every reported epoch, and returns the epoch and the pending statement. mgmtd refuses the
// proposal with state_behind until envd and each cell have reported since the start. A forced serve moves no mark, so the next epoch that the
// marks allow is the epoch of the last forced serve again. atLeast gives a new epoch, which envd logs at once as a new pair.
func m11ProposeEpoch(t *testing.T, atLeast uint64) (uint64, json.RawMessage) {
	t.Helper()
	out, err := m8Command(t, m10Bound, "", "run", "epoch", "--", "show")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var show struct {
		Next uint64 `json:"next"`
	}
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &show); err != nil || show.Next == 0 {
		t.Fatalf("epoch -- show printed %q: %v", out, err)
	}
	n := max(show.Next, atLeast)
	var pending json.RawMessage
	waitFor(t, "mgmtd to hold a proposal for the epoch above the reported ones", m11ReportWait, func() (bool, string) {
		out, err := m8Command(t, m10Bound, "", "run", "mgmt", "--", "epoch", "propose", "--epoch", strconv.FormatUint(n, 10))
		if err != nil {
			text := out + err.Error()
			switch {
			case strings.Contains(text, "no_report_since_start"):
				return false, "mgmtd waits for the first reports"
			case strings.Contains(text, "lower"):
				n++
				return false, "the epoch was below the floor of mgmtd"
			}
			t.Fatalf("%v\n%s", err, out)
		}
		var v mgmtapi.EpochView
		if err := json.Unmarshal([]byte(m10LastJSON(out)), &v); err != nil || len(v.Pending) == 0 {
			t.Fatalf("mgmt -- epoch propose printed %q, want a pending statement: %v", out, err)
		}
		pending = v.Pending
		return true, ""
	})
	return n, pending
}

// m11SignEpoch signs the pending statement as recovery-<index> only when it equals the statement that keysetctl builds from the env, the epoch and the
// time in the statement, and gives the signature to mgmtd. mgmtd answers quorum below three signatures, so that answer is no failure here.
func m11SignEpoch(t *testing.T, index int, pending json.RawMessage, env string, epoch uint64) {
	t.Helper()
	body, _, err := record.Signatures(pending, keyset.EpochPayloadType)
	if err != nil {
		t.Fatalf("the pending statement does not decode: %v", err)
	}
	var st struct {
		Env      string `json:"env"`
		Epoch    uint64 `json:"epoch"`
		IssuedAt string `json:"issuedAt"`
	}
	if err := json.Unmarshal(body, &st); err != nil {
		t.Fatalf("the pending statement holds no statement: %v", err)
	}
	if st.Env != env || st.Epoch != epoch {
		t.Fatalf("the pending statement is for env %q and epoch %d, want %q and %d", st.Env, st.Epoch, env, epoch)
	}
	built, err := m8Command(t, m10Bound, "", "run", "keysetctl", "--", "epoch", "build", "--env", st.Env, "--epoch", strconv.FormatUint(st.Epoch, 10), "--issued-at", st.IssuedAt)
	if err != nil {
		t.Fatalf("%v\n%s", err, built)
	}
	sig := m11SignExpect(t, index, pending, []byte(m10LastJSON(built)+"\n"))
	out, err := m8Command(t, m10Bound, sig.Sig, "run", "mgmt", "--", "epoch", "sign", "--id", sig.ID)
	if err != nil && !strings.Contains(out+err.Error(), "quorum") {
		t.Fatalf("%v\n%s", err, out)
	}
}

// m11RecoverySigners returns how many recovery keys signed the envelope.
func m11RecoverySigners(t *testing.T, envelope []byte) int {
	t.Helper()
	_, sigs, err := record.Signatures(envelope, keyset.EpochPayloadType)
	if err != nil {
		t.Fatalf("the statement does not decode: %v", err)
	}
	n := 0
	for _, s := range sigs {
		if strings.HasPrefix(s.KeyID, "recovery-") {
			n++
		}
	}
	return n
}

// m11ServeEpoch has mgmtd serve the statement at its epoch with no check (mgmt -- epoch serve --force), after the gap that envd needs between two
// refusals of one pair. It returns the time on the clock scale of the nodes, taken before the serve.
func m11ServeEpoch(t *testing.T, statement []byte) time.Time {
	t.Helper()
	last := m11LastServe
	if m11LastRefusal.After(last) {
		last = m11LastRefusal
	}
	if wait := m11ServeGap - time.Since(last); wait > 0 {
		time.Sleep(wait)
	}
	since := m9Now(t)
	m11HostServeStart = time.Now()
	out, err := m8Command(t, m10Bound, string(statement), "run", "mgmt", "--", "epoch", "serve", "--force")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	m11LastServe = time.Now()
	return since
}

// m11WaitEnvdRefusal waits until envd logs "spec refused" for the epoch with the reason and the key detail after the time.
func m11WaitEnvdRefusal(t *testing.T, since time.Time, epoch uint64, reason, detail string) {
	t.Helper()
	waitFor(t, fmt.Sprintf("envd to log spec refused %s %s at the epoch %d", reason, detail, epoch), m11EnvdRefusalWait, func() (bool, string) {
		n := len(matching(envdLog(t, since.Add(-time.Second)), func(l logLine) bool {
			return l.str("msg") == "spec refused" && l.str("reason") == reason && l.str("key_detail") == detail && l["epoch"] == float64(epoch)
		}))
		return n > 0, fmt.Sprintf("%d lines", n)
	})
	m11LastRefusal = time.Now()
}

// m11HostServeStart is the time on this Mac before the last forced serve of the restore test, for the log of the host service.
var m11HostServeStart time.Time

// m11WaitHostDenial waits for the host service to log spec_denied with the reason after the last forced serve, and checks that its spec revision
// stays below the served epoch. The host service holds no epoch mark of its own over the recovery set, so a forced epoch must not reach it.
func m11WaitHostDenial(t *testing.T, reason string, epoch uint64) {
	t.Helper()
	waitFor(t, "the host service to log spec_denied "+reason+" after the forced serve", m11EnvdRefusalWait, func() (bool, string) {
		data, err := os.ReadFile(hostsvcLogFile)
		if err != nil {
			t.Fatalf("read the host service log: %v", err)
		}
		n := 0
		for line := range strings.SplitSeq(string(data), "\n") {
			var rec struct {
				Time   time.Time `json:"time"`
				Msg    string    `json:"msg"`
				Reason string    `json:"reason"`
				Rev    struct {
					Epoch uint64 `json:"epoch"`
				} `json:"revision"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.Msg == "spec_denied" && rec.Reason == reason && rec.Rev.Epoch == epoch && !rec.Time.Before(m11HostServeStart) {
				n++
			}
		}
		return n > 0, fmt.Sprintf("%d lines", n)
	})
	if got := hostSpecRevision(t); got == nil || got.Epoch >= epoch {
		t.Errorf("the host service holds the spec revision %v, want a revision with an epoch below the forced epoch %d", got, epoch)
	}
}

// m11PlanesHoldKey reports whether the published key and the pinned keys of envd and of the gateway equal the key that mgmtd signs with.
func m11PlanesHoldKey(t *testing.T) (bool, string) {
	t.Helper()
	live := ctlPub(t)
	pins := map[string]string{"mgmt-signing-pub": mgmtSigningPub(t)}
	for name, ns := range map[string]string{"envd": envdNamespace, "gateway": "gateway-system"} {
		out, err := kubectl(t, spireCluster, "", "-n", ns, "get", "configmap", "mgmt-spec-key", "-o", `jsonpath={.data.spec\.pub}`)
		if err != nil {
			return false, err.Error()
		}
		pins[name] = strings.TrimSpace(out)
	}
	var off []string
	for name, pin := range pins {
		if pin != live {
			off = append(off, name)
		}
	}
	slices.Sort(off)
	return len(off) == 0, "pins that differ: " + strings.Join(off, ",")
}

// TestM11OldBackupRefused backs up the state of mgmtd, raises the marks (the approver directory, a set of dev-cell-1, the revision of the spec) and
// restores the backup. The restored mgmtd is behind and signs nothing. envd refuses its old spec, and refuses a spec at a higher epoch that no
// recovery quorum signed: none with a statement of the plane and none with two signatures. Only mgmt:resume, which has three recovery signers
// sign the next epoch, brings it back. A last step resets the state of mgmtd, so that envd keeps its mark over the new key. It runs only with
// GATE_M11_RESTORE=1 and needs the recovery seeds through POC_SECRET_READ_CMD. Gate check 3 and, for the epoch path, check 5.
func TestM11OldBackupRefused(t *testing.T) {
	m11RestoreClean(t)
	const cell = "dev-cell-1"
	started := time.Now()
	m10RestoreTarget(t, cell)

	backup := m11Backup(t)
	t.Logf("backed up the state of mgmtd as %s", backup)
	before := mgmtStatus(t)

	removedAdded := m10Mark(t, "m10-removed", m10Removed)
	m10Propose(t, "--remove", m10Removed)
	m10EnsureApprover(t, m10Removed, m11Cells, removedAdded)
	res, _ := m10ApplyApproved(t, cell, false)
	comps := m8LiveSet(t, cell)
	raised := mgmtStatus(t)
	if raised.Approvers.Compare(before.Approvers) <= 0 || raised.Signed == before.Signed {
		t.Fatalf("the marks did not rise: directory %s to %s, signed %v to %v", m10Version(before.Approvers), m10Version(raised.Approvers), before.Signed, raised.Signed)
	}
	waitApplied(t, raised.Signed.Counter, envdApplyWait)
	t.Logf("raised the marks: directory %s, signed %v, set %s of %s", m10Version(raised.Approvers), raised.Signed, m10Version(res.Version), cell)

	restoredAt := time.Now()
	restoreAdded := m10Mark(t, "m11-restore", "restore")
	m11RestoreState(t, backup)
	sets := m11SnapshotSets(t)

	t.Run("behind", func(t *testing.T) {
		waitFor(t, "mgmtd to show behind true with the marks that the backup lacks", m11ReportWait, func() (bool, string) {
			st := mgmtStatus(t)
			marks := m11Marks(st.Marks)
			applied, dir, set := marks["envd_applied"], marks["directory_version/"+cell], marks["bundle_version/"+cell]
			ok := st.Behind && applied.Held != applied.Reported && dir.Held != dir.Reported && set.Held != set.Reported
			return ok, fmt.Sprintf("behind %v, marks %s", st.Behind, m11BehindMarks(st.Marks))
		})
		if st := mgmtStatus(t); st.Signed != before.Signed {
			t.Errorf("mgmtd signed %v after the restore, want the backup value %v", st.Signed, before.Signed)
		}
		body, err := json.Marshal(sortedComponents(comps))
		if err != nil {
			t.Fatal(err)
		}
		out, err := m8Command(t, m10Bound, string(body), "run", "mgmt", "--", "bundle", "sign", "--target", cell, "--author", m10Author)
		if err == nil || !strings.Contains(out+err.Error(), mgmtapi.ReasonStateBehind) {
			t.Errorf("mgmt -- bundle sign answered %q (%v), want %s", out, err, mgmtapi.ReasonStateBehind)
		}
	})

	t.Run("envd_refuses_old", func(t *testing.T) {
		waitFor(t, "envd to log spec refused revision_old and to report it to mgmtd", m11ReportWait, func() (bool, string) {
			logged := len(matching(envdLog(t, restoredAt.Add(-logMargin)), func(l logLine) bool {
				return l.str("msg") == "spec refused" && l.str("reason") == mgmtapi.ReasonRevisionOld
			})) > 0
			got := mgmtStatus(t).LastRefusal
			return logged && got != nil && got.Reason == mgmtapi.ReasonRevisionOld, fmt.Sprintf("logged %v, status refusal %s", logged, refusalText(got))
		})
		if sp, _, err := readLiveRecords(t); err != nil || sp.Revision.Compare(raised.Signed) < 0 {
			t.Errorf("cell-records holds %v (%v), want it not below %v", sp.Revision, err, raised.Signed)
		}
	})

	var forced uint64
	t.Run("forced_epoch_refused", func(t *testing.T) {
		n, pending := m11ProposeEpoch(t, 0)
		forced = n
		if got := m11RecoverySigners(t, pending); got != 0 {
			t.Fatalf("the proposal holds %d recovery signatures, want none", got)
		}
		since := m11ServeEpoch(t, pending)
		m11WaitEnvdRefusal(t, since, n, "epoch_unproven", keyset.DetailQuorum)
		m11WaitHostDenial(t, "epoch_unproven", n)
		waitFor(t, "mgmtd to show the refusal epoch_unproven and the epoch of envd unchanged", m11ReportWait, func() (bool, string) {
			st := mgmtStatus(t)
			return st.EnvdEpoch == before.EnvdEpoch && st.LastRefusal != nil && st.LastRefusal.Reason == "epoch_unproven",
				fmt.Sprintf("envd epoch %d (want %d), refusal %s", st.EnvdEpoch, before.EnvdEpoch, refusalText(st.LastRefusal))
		})
		m11WantSets(t, sets)
	})

	t.Run("two_quorum", func(t *testing.T) {
		n, pending := m11ProposeEpoch(t, forced+1)
		for _, index := range []int{1, 2} {
			m11SignEpoch(t, index, pending, before.Env, n)
		}
		view := m11EpochView(t)
		if got := m11RecoverySigners(t, view.Pending); got != 2 {
			t.Fatalf("the pending statement holds %d recovery signatures, want 2", got)
		}
		since := m11ServeEpoch(t, view.Pending)
		m11WaitEnvdRefusal(t, since, n, "epoch_unproven", keyset.DetailQuorum)
		m11WaitHostDenial(t, "epoch_unproven", n)
		waitFor(t, "mgmtd to show the epoch of envd unchanged", m11ReportWait, func() (bool, string) {
			st := mgmtStatus(t)
			return st.EnvdEpoch == before.EnvdEpoch, fmt.Sprintf("envd epoch %d (want %d)", st.EnvdEpoch, before.EnvdEpoch)
		})
		m11WantSets(t, sets)
	})

	bumped := t.Run("quorum_bump", func(t *testing.T) {
		m11Resume(t)
		if restoreAdded {
			m10Unmark(t, "m11-restore", "restore")
		}
		st := mgmtStatus(t)
		if st.Signed.Epoch <= before.Signed.Epoch {
			t.Errorf("mgmtd signs at the epoch %d, want one above %d", st.Signed.Epoch, before.Signed.Epoch)
		}
		want := strconv.FormatUint(st.Signed.Epoch, 10)
		waitFor(t, "envd to accept the spec at the epoch "+want+" and each cell to hold the statement", m11ReportWait, func() (bool, string) {
			st := mgmtStatus(t)
			marks := m11Marks(st.Marks)
			seen := ""
			ok := !st.Behind && st.LastRefusal == nil && st.Applied == st.Signed
			for _, name := range append([]string{"envd_epoch"}, prefixed("epoch/", m11Cells)...) {
				m, found := marks[name]
				seen += fmt.Sprintf("%s=%s/%s ", name, m.Held, m.Reported)
				ok = ok && found && m.Held == want && m.Reported == want
			}
			return ok, fmt.Sprintf("behind %v, applied %v, signed %v, refusal %s, %s", st.Behind, st.Applied, st.Signed, refusalText(st.LastRefusal), seen)
		})
		waitFor(t, "the host service to hold the spec revision that mgmtd signed", m11ReportWait, func() (bool, string) {
			signed := mgmtStatus(t).Signed
			got := hostSpecRevision(t)
			return got != nil && *got == signed, fmt.Sprintf("host service %v, mgmtd signed %v", got, signed)
		})
		// The probe set of the raised marks adds the Application apps-sample, and harness:status counts it. The hydrated set removes it, and
		// mgmtd signs it at the new epoch above the newer set that the cell kept.
		pub, err := m8PublishHydrated(t, cell)
		if err != nil || pub["outcome"] != op.OutcomeApplied {
			t.Fatalf("the hydrated set of %s after the resume: outcome %v, error %v, want %s", cell, pub["outcome"], err, op.OutcomeApplied)
		}
		waitFor(t, "bundle_version/"+cell+" to be held and reported at the epoch "+want, m11ReportWait, func() (bool, string) {
			mark, ok := m11Marks(mgmtStatus(t).Marks)["bundle_version/"+cell]
			return ok && mark.Held == mark.Reported && strings.HasPrefix(mark.Held, want+"."), fmt.Sprintf("held %q, reported %q, mark found %v", mark.Held, mark.Reported, ok)
		})
		m8DeleteProbeObjects(t, cell)
		deadline := time.Now().Add(statusRetryWindow)
		for {
			if _, out, code := statusOnce(t); code == 0 {
				break
			} else if time.Now().After(deadline) {
				t.Fatalf("harness:status exited %d after the resume, want 0:\n%s", code, out)
			}
			time.Sleep(30 * time.Second)
		}
		if !m10Holds(m10View(t), m10Removed) {
			t.Errorf("the directory lacks %s after the resume", m10Removed)
		}
	})

	t.Run("reset_state_refused", func(t *testing.T) {
		if !bumped {
			t.Fatal("quorum_bump did not pass, so the harness is not in a state to reset, and the reset was not proven")
		}
		if st := mgmtStatus(t); st.Behind {
			t.Fatalf("mgmtd is behind after quorum_bump, so the reset was not proven: %s", m11BehindMarks(st.Marks))
		}
		m11ResetRefused(t, backup)
	})
	t.Logf("the restore of an old backup of mgmtd took %s", time.Since(started).Round(time.Second))
}

// m11UndoReset puts back the state and the key from before the reset with mgmt:restore-state --undo-reset.
func m11UndoReset(t *testing.T, key string) {
	t.Helper()
	out, err := m8Command(t, m11RestoreStateWait, "", "run", "mgmt:restore-state", "--", "--undo-reset", key)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// m11RenderEnvd renders envd of dev-cp with no signature, so that it pins the published key of mgmtd.
func m11RenderEnvd(t *testing.T) {
	t.Helper()
	if out, err := miseRun(t, m11PinWait, []string{"CELL=dev-cp", "HARNESS_ONLY=envd"}, "cell:up"); err != nil {
		t.Fatalf("the envd render of dev-cp failed: %v\n%s", err, out)
	}
}

// m11ResetRefused resets the state of mgmtd while envd holds a higher mark. mgmtd then has a new key and an empty state at epoch 1. The full cell:up
// of dev-cp exits non-zero with state_behind, because mgmtd is behind and refuses to sign. The envd render of dev-cp pins the new key, and envd then
// keeps its mark over it and refuses the new spec with revision_old, so mgmtd stays behind. The step ends with the undo of the reset, an envd render
// that pins the old key again, and the wait until the planes hold that key. The marker names the backup and the old key, so that gate:m11:repair undoes the reset.
func m11ResetRefused(t *testing.T, backup string) {
	t.Helper()
	held := mgmtStatus(t)
	if held.Behind {
		t.Fatalf("mgmtd is behind before the reset: %s", m11BehindMarks(held.Marks))
	}
	oldKey := ctlPub(t)
	resetLine := "reset " + backup + " " + oldKey
	restoreAdded := m10Mark(t, "m11-restore", "restore")
	resetAdded := m10Mark(t, "m11-restore", resetLine)
	out, err := m8Command(t, 10*time.Minute, "", "run", "mgmt", "--", "reset-state")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var res struct {
		Reset bool     `json:"reset"`
		Next  []string `json:"next"`
	}
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &res); err != nil || !res.Reset {
		t.Fatalf("reset-state printed %q, want reset true: %v", out, err)
	}
	if stdout, stderr, code := runMiseBounded(t, m11PinWait, "dev-cp", "cell:up"); code == 0 || !strings.Contains(stdout+stderr, "state_behind") {
		t.Fatalf("the full cell:up of dev-cp exited %d, want non-zero with state_behind:\nstdout: %s\nstderr: %s", code, stdout, stderr)
	}
	m11RenderEnvd(t)
	pinned := m9Now(t)

	waitFor(t, "mgmtd to stay behind with a mark of envd, envd to keep its epoch and to refuse the new spec with revision_old", m11ReportWait, func() (bool, string) {
		st := mgmtStatus(t)
		marks := m11Marks(st.Marks)
		envdBehind := ""
		for _, m := range st.Marks {
			if strings.HasPrefix(m.Name, "envd_") && m.Held != m.Reported {
				envdBehind = m.Name
			}
		}
		fresh := st.LastReportAt.After(pinned) && st.LastRefusal != nil && st.LastRefusal.Reason == mgmtapi.ReasonRevisionOld
		kept := marks["envd_epoch"].Reported == strconv.FormatUint(held.Signed.Epoch, 10)
		return st.Behind && envdBehind != "" && fresh && kept, fmt.Sprintf("behind %v, envd mark %q, report at %s, refusal %s", st.Behind, envdBehind, st.LastReportAt.Format(time.RFC3339), refusalText(st.LastRefusal))
	})
	if sp, _, err := readLiveRecordsUnder(t, oldKey); err != nil || sp.Revision != held.Signed {
		t.Errorf("cell-records holds %v (%v), want it to stay at %v", sp.Revision, err, held.Signed)
	}

	m11UndoReset(t, oldKey)
	if got := ctlPub(t); got != oldKey {
		t.Fatalf("mgmtd signs with %s after the undo, want the key from before the reset %s", got, oldKey)
	}
	m11RenderEnvd(t)
	waitFor(t, "the pins to equal the key of mgmtd, and mgmtd to sign at the epoch from before the reset with no mark behind", m11ReportWait, func() (bool, string) {
		if ok, why := m11PlanesHoldKey(t); !ok {
			return false, why
		}
		st := mgmtStatus(t)
		return !st.Behind && st.Signed.Epoch == held.Signed.Epoch && st.Signed.Compare(held.Signed) >= 0, fmt.Sprintf("behind %v, signed %v, want %v or later at the same epoch", st.Behind, st.Signed, held.Signed)
	})
	if resetAdded {
		m10Unmark(t, "m11-restore", resetLine)
	}
	if restoreAdded {
		m10Unmark(t, "m11-restore", "restore")
	}
	if !m10Holds(m10View(t), m10Removed) {
		t.Errorf("the directory lacks %s after the undo of the reset", m10Removed)
	}
}

// prefixed returns the names with the prefix.
func prefixed(prefix string, names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = prefix + n
	}
	return out
}

// sortedComponents returns the components in the order that mgmt -- bundle sign takes.
func sortedComponents(comps []bundle.Component) []bundle.Component {
	out := slices.Clone(comps)
	slices.SortFunc(out, func(a, b bundle.Component) int { return strings.Compare(a.Name, b.Name) })
	return out
}
