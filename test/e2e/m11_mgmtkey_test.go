//go:build e2e

package e2e

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cmdrun"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const (
	// m11KeyPlannedWait bounds one run of the planned rotation: two approvals, the planes and the acknowledgements of two sets.
	m11KeyPlannedWait = 75 * time.Minute
	// m11KeyEmergencyWait bounds one run of the emergency rotation: the quorum and the planes.
	m11KeyEmergencyWait = 45 * time.Minute
	// m11KeyHold is the time that the cut of the island holds. The test heals it earlier.
	m11KeyHold = 90 * time.Minute
	// m11KeySetWait is the time that a connected cell has to hold the new set after the run.
	m11KeySetWait = 5 * time.Minute
	// m11OldOpTTL is the lifetime of the operation that the old key signs before the quorum removes it.
	m11OldOpTTL = 15 * time.Minute
)

// m11KeyResult is the JSON line that scripts/mgmt-rotate-key.sh prints after a rotation.
type m11KeyResult struct {
	Rotated bool   `json:"rotated"`
	OldSHA  string `json:"old_key_sha256"`
	NewSHA  string `json:"new_key_sha256"`
	Epoch   uint64 `json:"epoch"`
	Seconds int    `json:"seconds"`
	// Republish lists the commands that the emergency rotation prints for the owner.
	Republish []string `json:"republish"`
}

// m11FingerprintOf returns the SHA-256 in hex of the public key in standard base64, the form of the fingerprints of the script.
func m11FingerprintOf(t *testing.T, pub string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(pub)
	if err != nil {
		t.Fatalf("the public key is no base64: %v", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// m11MgmtKeyClean fails the test when a rotation of the mgmtd key is under way, or mgmtd is not in a state that a rotation can start from.
func m11MgmtKeyClean(t *testing.T) {
	t.Helper()
	if os.Getenv("GATE_M11_MGMTKEY") != "1" {
		t.Skip("GATE_M11_MGMTKEY is not 1")
	}
	m11Need(t)
	if len(m11View(t).Classes["mgmt-keys"].Envelope) == 0 {
		t.Skip("mgmtd holds no mgmt-keys set")
	}
	m11KeyStateClean(t)
}

// m11KeyStateClean fails the test when the marker of a rotation exists, a mgmt-keys set is pending, a key is staged, or the held set does not hold one key.
func m11KeyStateClean(t *testing.T) {
	t.Helper()
	if _, err := os.Stat(m10GateFile("m11-mgmtkey")); err == nil {
		t.Fatal("build/gate/m11-mgmtkey exists. Run: mise run gate:m11:repair")
	}
	v := m11View(t)
	if len(v.Pending["mgmt-keys"]) > 0 {
		t.Fatal("mgmtd holds a pending mgmt-keys set, so a rotation is under way. Run: mise run gate:m11:repair")
	}
	st := mgmtStatus(t)
	if st.StagedKey != "" || st.Behind || st.Reason != "" {
		t.Fatalf("mgmtd shows stagedKey %q, behind %v and reason %q. Run: mise run gate:m11:repair", st.StagedKey, st.Behind, st.Reason)
	}
	if _, set := m11Held(t, "mgmt-keys"); len(set.Keys) != 1 {
		t.Fatalf("mgmtd holds %d mgmt-keys keys, want 1. Run: mise run gate:m11:repair", len(set.Keys))
	}
}

// m11RunRotation runs mise run mgmt -- rotate-signing-key with the arguments and returns the result line. It never prints a key.
func m11RunRotation(t *testing.T, within time.Duration, args ...string) m11KeyResult {
	t.Helper()
	start := time.Now()
	res0, err := cmdrun.Run(within, "../..", nil, "mise", append([]string{"run", "mgmt", "--", "rotate-signing-key"}, args...)...)
	if err == nil && res0.Code != 0 {
		err = fmt.Errorf("exit status %d", res0.Code)
	}
	out := res0.Stdout
	t.Logf("rotate-signing-key %s took %s (error: %v)", strings.Join(args, " "), time.Since(start).Round(time.Second), err)
	if err != nil {
		t.Fatalf("%v\nstdout: %s\nstderr (the remaining commands):\n%s", err, res0.Stdout, res0.Stderr)
	}
	var res m11KeyResult
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &res); err != nil || !res.Rotated || res.NewSHA == "" || res.NewSHA == res.OldSHA {
		t.Fatalf("rotate-signing-key printed %+v (%v), want rotated true and a new key\n%s", res, err, out)
	}
	return res
}

// m11CelldPods is the identity of the celld pods of a cell: their UIDs and the sum of the restarts of their containers.
type m11CelldPods struct {
	UIDs     []string
	Restarts int
}

func m11PodsOf(t *testing.T, cell string) m11CelldPods {
	t.Helper()
	var out m11CelldPods
	for _, p := range celldPods(t, cell) {
		out.UIDs = append(out.UIDs, p.Metadata.UID)
		for _, c := range p.Status.ContainerStatuses {
			out.Restarts += c.RestartCount
		}
	}
	slices.Sort(out.UIDs)
	return out
}

// m11EpochMarks returns the held and the reported value of each mark that holds an epoch or a bundle version.
func m11EpochMarks(t *testing.T) map[string][2]string {
	t.Helper()
	out := map[string][2]string{}
	for _, m := range mgmtStatus(t).Marks {
		if m.Name == "envd_epoch" || m.Name == "envd_bundle_version" || strings.HasPrefix(m.Name, "epoch/") || strings.HasPrefix(m.Name, "bundle_version/") {
			out[m.Name] = [2]string{m.Held, m.Reported}
		}
	}
	return out
}

// m11MarkAtOrAbove reports why a version mark "<epoch>.<counter>" is not the same epoch with a counter at or above the one before, or "".
func m11MarkAtOrAbove(got, before string) string {
	if got == before {
		return ""
	}
	ge, gc, ok1 := strings.Cut(got, ".")
	be, bc, ok2 := strings.Cut(before, ".")
	gn, err1 := strconv.ParseUint(gc, 10, 64)
	bn, err2 := strconv.ParseUint(bc, 10, 64)
	switch {
	case !ok1 || !ok2 || err1 != nil || err2 != nil:
		return fmt.Sprintf("%q and %q are no version marks", got, before)
	case ge != be:
		return fmt.Sprintf("%q is not in the epoch of %q", got, before)
	case gn < bn:
		return fmt.Sprintf("%q is below %q", got, before)
	}
	return ""
}

// m11CellMgmtKeys returns the data of the keys in the mgmt-keys set that the cell holds, and the version of the set.
func m11CellMgmtKeys(t *testing.T, cell string) (keys []string, v keyset.Version) {
	t.Helper()
	h, ok := m11CellHeld(t, cell)["mgmt-keys"]
	if !ok {
		return nil, keyset.Version{}
	}
	for _, k := range h.Set.Keys {
		keys = append(keys, k.Data)
	}
	return keys, h.Set.Version
}

// m11WaitCellKey waits until the cell holds a mgmt-keys set with exactly the key.
func m11WaitCellKey(t *testing.T, cell, pub string, within time.Duration) {
	t.Helper()
	waitFor(t, cell+" to hold a mgmt-keys set with the new key alone", within, func() (bool, string) {
		keys, v := m11CellMgmtKeys(t, cell)
		return len(keys) == 1 && keys[0] == pub, fmt.Sprintf("%d keys at %s", len(keys), m10Version(v))
	})
}

// m11SignedRootsVerify checks dev-cp and each cell after a planned rotation. The set that the bundle state records must come from the new
// key and have a good root, and bundle -- verify must accept the root. The first check proves the publish. The second matches harness:status.
func m11SignedRootsVerify(t *testing.T, newPub string) {
	t.Helper()
	want := m11FingerprintOf(t, newPub)
	for _, target := range append([]string{"dev-cp"}, m11Cells...) {
		st := m8State(t, target)
		if st.Source != "signed" {
			continue
		}
		if st.KeySHA256 != want || st.State != "healthy" || len(st.Good) == 0 || st.Good[0].Root.Digest != st.Root.Digest {
			t.Errorf("the bundle state of %s holds key %s, state %q, root %s, want a healthy good root from the new key %s", target, st.KeySHA256, st.State, st.Root.Digest, want)
		}
		if out, err := m8Command(t, 5*time.Minute, "", "run", "bundle", "--", "verify", "--target", target); err != nil {
			t.Errorf("the root of %s does not verify against the key of mgmtd after the rotation: %v\n%s", target, err, out)
		}
	}
}

// TestM11PlannedKeyRotation rotates the signing key of mgmtd with two approvers (mise run mgmt -- rotate-signing-key). The cells take the key
// through the mgmt-keys set, so no celld pod restarts, the pinned key stays in mgmt-op-key, and no epoch moves. It runs only with
// GATE_M11_MGMTKEY=1 and needs the approvers of the rotation (POC_ROTATE_APPROVERS in .envrc.local).
func TestM11PlannedKeyRotation(t *testing.T) {
	m11MgmtKeyClean(t)
	started := time.Now()
	pods := map[string]m11CelldPods{}
	pins := map[string]map[string]string{}
	for _, cell := range m11Cells {
		pods[cell] = m11PodsOf(t, cell)
		pins[cell] = opKeys(t, cell)
	}
	before := mgmtStatus(t)
	marks := m11EpochMarks(t)
	oldPub := ctlPub(t)
	_, heldBefore := m11Held(t, "mgmt-keys")

	plannedAdded := m10Mark(t, "m11-mgmtkey", "mode=planned")
	res := m11RunRotation(t, m11KeyPlannedWait, "--yes")
	newPub := ctlPub(t)
	if newPub == oldPub || m11FingerprintOf(t, newPub) != res.NewSHA || m11FingerprintOf(t, oldPub) != res.OldSHA {
		t.Fatalf("mgmtd signs with the key %s, the run printed the old key %s and the new key %s", m11FingerprintOf(t, newPub), res.OldSHA, res.NewSHA)
	}
	t.Logf("the key %s replaced the key %s at epoch %d", res.NewSHA, res.OldSHA, res.Epoch)
	_, heldAfter := m11Held(t, "mgmt-keys")

	t.Run("no_cell_pass", func(t *testing.T) {
		for _, cell := range m11Cells {
			if got := m11PodsOf(t, cell); !slices.Equal(got.UIDs, pods[cell].UIDs) || got.Restarts != pods[cell].Restarts {
				t.Errorf("the celld pods of %s changed from %+v to %+v", cell, pods[cell], got)
			}
			if got := opKeys(t, cell); !equalStringMaps(got, pins[cell]) {
				t.Errorf("mgmt-op-key of %s holds %d keys that differ from the %d keys before the rotation", cell, len(got), len(pins[cell]))
			}
		}
	})
	t.Run("same_epoch", func(t *testing.T) {
		after := mgmtStatus(t)
		if after.Signed.Epoch != before.Signed.Epoch || res.Epoch != before.Signed.Epoch {
			t.Errorf("the signed epoch of mgmtd is %d (the run printed %d), want %d", after.Signed.Epoch, res.Epoch, before.Signed.Epoch)
		}
		if after.EnvdEpoch != before.EnvdEpoch {
			t.Errorf("envd reports the epoch %d, want %d", after.EnvdEpoch, before.EnvdEpoch)
		}
		waitFor(t, "the epoch marks to equal the marks before the rotation, and the version marks to keep their epoch and not fall", 3*time.Minute, func() (bool, string) {
			got := m11EpochMarks(t)
			var diff []string
			for name, want := range marks {
				version := strings.Contains(name, "bundle_version")
				for i, side := range []string{"held", "reported"} {
					switch {
					case !version && got[name][i] != want[i]:
						diff = append(diff, fmt.Sprintf("%s %s is %q, want %q", name, side, got[name][i], want[i]))
					case version:
						if why := m11MarkAtOrAbove(got[name][i], want[i]); why != "" {
							diff = append(diff, fmt.Sprintf("%s %s: %s", name, side, why))
						}
					}
				}
			}
			slices.Sort(diff)
			return len(diff) == 0, strings.Join(diff, "; ")
		})
	})
	t.Run("cells_new_key", func(t *testing.T) {
		if heldAfter.Version.Compare(heldBefore.Version) <= 0 {
			t.Errorf("the held mgmt-keys set is %s after the rotation, want above %s", m10Version(heldAfter.Version), m10Version(heldBefore.Version))
		}
		if len(heldAfter.Keys) != 1 || heldAfter.Keys[0].Data != newPub {
			t.Errorf("mgmtd holds %d mgmt-keys keys after the rotation, want the new key alone", len(heldAfter.Keys))
		}
		closer := newOpCloser(t)
		for _, cell := range m11Cells {
			m11WaitCellKey(t, cell, newPub, m11KeySetWait)
			if _, v := m11CellMgmtKeys(t, cell); v != heldAfter.Version {
				t.Errorf("%s holds the mgmt-keys set %s, want %s", cell, m10Version(v), m10Version(heldAfter.Version))
			}
			id := opCreate(t, cell, "m11 planned key "+randomHex(t, 4), 5*time.Minute)
			closer.add(id)
			waitOpReported(t, cell, id, opWait)
			if n := demoLogCount(t, cell, id); n != 1 {
				t.Errorf("demo-log of %s holds %d lines of %s, want 1", cell, n, id)
			}
		}
	})

	t.Run("signed_roots", func(t *testing.T) { m11SignedRootsVerify(t, newPub) })
	if st := mgmtStatus(t); st.Behind || st.StagedKey != "" {
		t.Errorf("mgmtd shows behind %v and stagedKey %q after the rotation", st.Behind, st.StagedKey)
	}
	if plannedAdded {
		m10Unmark(t, "m11-mgmtkey", "mode=planned")
	}
	t.Logf("verify row 10: the planned rotation of the mgmtd key took %s", time.Since(started).Round(time.Second))
}

// equalStringMaps reports whether two maps hold the same entries.
func equalStringMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

// m11SigIDs returns the IDs of the recovery signatures of an envelope.
func m11SigIDs(t *testing.T, envelope []byte) []string {
	t.Helper()
	_, sigs, err := record.Signatures(envelope, keyset.PayloadType)
	if err != nil {
		t.Fatalf("the pending envelope does not decode: %v", err)
	}
	var ids []string
	for _, s := range sigs {
		if strings.HasPrefix(s.KeyID, "recovery-") {
			ids = append(ids, s.KeyID)
		}
	}
	slices.Sort(ids)
	return ids
}

// TestM11QuorumKeyRemoval removes the signing key of mgmtd with the recovery quorum (mise run mgmt -- rotate-signing-key --emergency) while
// dev-cell-2 is an island, cut from dev-cp. Two signatures leave the set pending. The connected cell then refuses an operation of the old
// key, and the island adopts the set before it claims the operation that waited in the queue. It runs only with GATE_M11_MGMTKEY=1.
func TestM11QuorumKeyRemoval(t *testing.T) {
	m11MgmtKeyClean(t)
	connected := m11Cells[0]
	if connected == islandCell {
		t.Fatal("the connected cell is the island cell")
	}
	started := time.Now()
	closer := newOpCloser(t)
	oldPub := ctlPub(t)
	_, heldBefore := m11Held(t, "mgmt-keys")

	emergencyAdded := m10Mark(t, "m11-mgmtkey", "mode=emergency")
	cut := cutLink(t, islandCell, spireCluster, "both", m11KeyHold)
	cutAt := time.Now()
	t.Logf("%s is cut from %s", islandCell, spireCluster)
	waitFor(t, "the gateway to hold no stream of "+islandCell, 3*time.Minute, func() (bool, string) {
		s := gwStatus(t)
		return s.Streams[islandCell] == 0, fmt.Sprintf("streams %v", s.Streams)
	})

	oldID, oldEnvelope, err := m9SignOp(connected, "m11 old key "+randomHex(t, 3), m11OldOpTTL)
	if err != nil {
		t.Fatal(err)
	}
	closer.add(oldID)

	t.Run("two_quorum", func(t *testing.T) {
		out, err := m8Command(t, m10Bound, "", "run", "mgmt", "--", "rotate-key", "--emergency")
		if err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
		var staged struct {
			NextPub   string `json:"next.pub"`
			Emergency bool   `json:"emergency"`
		}
		if err := json.Unmarshal([]byte(m10LastJSON(out)), &staged); err != nil || staged.NextPub == "" || !staged.Emergency {
			t.Fatalf("rotate-key --emergency printed %q (%v), want a staged key and emergency true", out, err)
		}
		pending := m11View(t).Pending["mgmt-keys"]
		if len(pending) == 0 {
			t.Fatal("mgmtd holds no pending mgmt-keys set after the emergency proposal")
		}
		set := m11SetOf(t, pending)
		if len(set.Keys) != 1 || set.Keys[0].Data != staged.NextPub {
			t.Fatalf("the pending set holds %d keys, want the staged key alone", len(set.Keys))
		}
		for _, index := range []int{1, 2} {
			m11Post(t, "mgmt-keys", m11Sign(t, index, pending, set))
		}
		v := m11View(t)
		if got := m11SigIDs(t, v.Pending["mgmt-keys"]); !slices.Equal(got, []string{"recovery-1", "recovery-2"}) {
			t.Errorf("the pending set holds the signatures %v, want recovery-1 and recovery-2", got)
		}
		if !v.QuorumOnly["mgmt-keys"] {
			t.Error("mgmtd does not mark the pending mgmt-keys set as quorum only")
		}
		if got := v.Classes["mgmt-keys"].Version; got != heldBefore.Version {
			t.Errorf("mgmtd holds the mgmt-keys set %s after two signatures, want %s", m10Version(got), m10Version(heldBefore.Version))
		}
		if got := ctlPub(t); got != oldPub {
			t.Error("mgmtd signs with another key after two signatures")
		}
	})

	res := m11RunRotation(t, m11KeyEmergencyWait, "--emergency")
	newPub := ctlPub(t)
	if newPub == oldPub || m11FingerprintOf(t, newPub) != res.NewSHA {
		t.Fatalf("mgmtd signs with the key %s, the run printed the new key %s", m11FingerprintOf(t, newPub), res.NewSHA)
	}
	t.Logf("the quorum replaced the key %s with %s after %s", res.OldSHA, res.NewSHA, time.Since(cutAt).Round(time.Second))
	want := m11View(t).Classes["mgmt-keys"].Version
	if want.Compare(heldBefore.Version) <= 0 {
		t.Fatalf("mgmtd holds the mgmt-keys set %s after the quorum, want above %s", m10Version(want), m10Version(heldBefore.Version))
	}

	// The commit of the quorum signed the open operation again under the new key, so celld verifies this envelope and answers expired.
	if v := opGet(t, oldID); v.State == "open" && len(v.Envelope) > 0 {
		closer.addForged(connected, oldID, []byte(v.Envelope))
	} else {
		t.Errorf("the operation %s is %s after the quorum, want open with an envelope of the new key", oldID, v.State)
	}

	t.Run("connected_cell", func(t *testing.T) {
		m11WaitCellKey(t, connected, newPub, m11KeySetWait)
		before := demoLog(t, connected)
		since := time.Now().Add(-logMargin)
		enqueueSigned(t, connected, oldEnvelope, true)
		waitCelldSaw(t, connected, since, oldID, op.OutcomeRefused, op.ReasonSignatureInvalid, 5*time.Minute)
		requireDemoLog(t, connected, before)
		requireNoRecord(t, connected, oldID)
	})

	id, envelope, err := m9SignOp(islandCell, "m11 key island "+randomHex(t, 3), m9OpTTL)
	if err != nil {
		t.Fatal(err)
	}
	closer.add(id)
	if err := m9Enqueue(islandCell, envelope); err != nil {
		t.Fatal(err)
	}
	if n := demoLogCount(t, islandCell, id); n != 0 {
		t.Fatalf("the demo log of %s holds the queued operation %s %d times before the heal", islandCell, id, n)
	}
	if keys, v := m11CellMgmtKeys(t, islandCell); len(keys) != 1 || keys[0] != oldPub || v.Compare(want) >= 0 {
		t.Fatalf("%s holds %d mgmt-keys keys at %s during the cut, want the old key alone below %s", islandCell, len(keys), m10Version(v), m10Version(want))
	}
	t.Logf("queued the operation %s for %s", id, islandCell)

	since := m9Now(t)
	cut.Heal(t)
	t.Logf("healed the cut after %s", time.Since(cutAt).Round(time.Second))

	t.Run("island_cell_on_heal", func(t *testing.T) {
		seen := map[string]m11CelldEvent{}
		var adopted, result, refused *m11CelldEvent
		waitFor(t, "celld of "+islandCell+" to log keyset_adopted for mgmt-keys "+m10Version(want)+" and the result of "+id+" (the adopting celld pod may have been replaced before its log was read)", 15*time.Minute, func() (bool, string) {
			m11CelldEvents(t, islandCell, since, seen)
			adopted, result, refused = nil, nil, nil
			for _, e := range seen {
				switch {
				case e.Line.str("msg") == "keyset_adopted" && e.Line.str("class") == "mgmt-keys" && e.Line["counter"] == float64(want.Counter) && e.Line["epoch"] == float64(want.Epoch):
					if adopted == nil || e.At.Before(adopted.At) {
						adopted = &e
					}
				case e.Line.str("msg") == "operation result" && (e.Line.str("op_id") == id || e.Line.str("peeked_id") == id) && e.Line.str("outcome") == "refused":
					if refused == nil || e.At.Before(refused.At) {
						refused = &e
					}
				case e.Line.str("msg") == "operation result" && e.Line.str("op_id") == id && e.Line.str("outcome") == "applied":
					if result == nil || e.At.Before(result.At) {
						result = &e
					}
				}
			}
			return adopted != nil && result != nil, fmt.Sprintf("%d celld lines, adopted %v, result %v", len(seen), adopted != nil, result != nil)
		})
		if refused != nil {
			t.Errorf("celld of %s refused the queued operation %s at %s (pod %s, reason %s), want no refusal before it adopts the set",
				islandCell, id, refused.At.Format(time.RFC3339Nano), refused.Pod, refused.Line.str("reason"))
		}
		if !adopted.At.Before(result.At) {
			t.Errorf("celld logged keyset_adopted at %s (pod %s) and the result of %s at %s (pod %s), want the set first",
				adopted.At.Format(time.RFC3339Nano), adopted.Pod, id, result.At.Format(time.RFC3339Nano), result.Pod)
		}
		m11WaitCellKey(t, islandCell, newPub, m11KeySetWait)
		waitFor(t, "the operation "+id+" to be applied in "+islandCell, 5*time.Minute, func() (bool, string) {
			n := demoLogCount(t, islandCell, id)
			return n == 1, fmt.Sprintf("demo-log holds %d lines of it", n)
		})
		if st := opRecordState(t, islandCell, id); st != "applied" && st != "reported" {
			t.Errorf("the record op-%s in %s is in the state %q", id, islandCell, st)
		}
	})

	m9ptSettled(t, islandCell)
	if st := mgmtStatus(t); st.Behind || st.StagedKey != "" || st.Reason != "" {
		t.Errorf("mgmtd shows behind %v, stagedKey %q and reason %q after the heal", st.Behind, st.StagedKey, st.Reason)
	}
	// The owner runs each command that the rotation printed. The marker stays when a step fails, so that gate:m11:repair publishes.
	republished := t.Run("republish", func(t *testing.T) {
		for _, target := range append([]string{"dev-cp"}, m11Cells...) {
			if !slices.Contains(res.Republish, "mise run bundle -- publish --target "+target+" --wait") {
				t.Fatalf("the rotation printed the republish commands %q, want one for %s", res.Republish, target)
			}
		}
		for _, cmd := range res.Republish {
			f := strings.Fields(cmd)
			if len(f) < 3 || f[0] != "mise" || f[1] != "run" || f[2] != "bundle" {
				t.Fatalf("the rotation printed %q, want a mise run bundle command", cmd)
			}
			if out, err := m8Command(t, 10*time.Minute, "", f[1:]...); err != nil {
				t.Fatalf("%s: %v\n%s", cmd, err, out)
			}
		}
	})
	signed := republished && t.Run("signed_roots", func(t *testing.T) { m11SignedRootsVerify(t, newPub) })
	if emergencyAdded && signed {
		m10Unmark(t, "m11-mgmtkey", "mode=emergency")
	}
	t.Logf("verify row 10: the removal of the mgmtd key by the quorum with an island took %s", time.Since(started).Round(time.Second))
}
