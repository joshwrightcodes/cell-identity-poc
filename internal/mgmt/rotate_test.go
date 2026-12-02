package mgmt

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

func heldMgmt(t *testing.T, r *rig) keyset.Held {
	t.Helper()
	h, ok := r.plane.snap.Load().st.heldKeyset(keyset.ClassMgmtKeys)
	if !ok {
		t.Fatal("no mgmt-keys set")
	}
	return h
}

func mgmtAcked(counter uint64) map[string]bundle.Version {
	return map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, counter)}
}

// approvePending signs the pending mgmt-keys set with the approvers at idx.
func (k *ksRig) approvePending(t *testing.T, appr []apprKey, idx ...int) {
	t.Helper()
	for _, i := range idx {
		pend := k.plane.Keysets().Pending[keyset.ClassMgmtKeys]
		if pend == nil {
			t.Fatal("no pending set")
		}
		if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[i].id, sigOf(t, pend, appr[i].id, appr[i].priv)); err != nil {
			t.Fatalf("approver %s: %v", appr[i].id, err)
		}
	}
}

func pendingOf(t *testing.T, r *rig) (keyset.Held, []record.Signature) {
	t.Helper()
	pend := r.plane.Keysets().Pending[keyset.ClassMgmtKeys]
	if pend == nil {
		t.Fatal("no pending mgmt-keys set")
	}
	h, sigs, err := keyset.Parse(pend)
	if err != nil {
		t.Fatal(err)
	}
	return h, sigs
}

// stagedRig returns a rig with acknowledged genesis sets and one staged key.
func stagedRig(t *testing.T) (*ksRig, []apprKey, ed25519.PublicKey) {
	t.Helper()
	k := boundKsRig(t).initKeysets(t)
	appr := k.approvers(t)
	k.ackAll(mgmtAcked(1))
	pub, err := k.plane.StageKey(t.Context())
	if err != nil {
		t.Fatalf("StageKey: %v", err)
	}
	return k, appr, pub
}

func TestStageProposesPlannedSet(t *testing.T) {
	k, _, staged := stagedRig(t)
	old := k.pubOfPlane()
	h, sigs := pendingOf(t, k.rig)
	if h.Set.Version != ver(1, 2) || len(h.Set.Keys) != 2 || !setHasKey(h, old) || !setHasKey(h, staged) {
		t.Fatalf("pending set %+v", h.Set)
	}
	if len(sigs) != 1 || sigs[0].KeyID != "mgmtd" {
		t.Fatalf("signatures %+v", sigs)
	}
	if ks := k.plane.snap.Load().st.KeySets[keyset.ClassMgmtKeys]; ks.Mode != keyset.Planned || ks.Emergency {
		t.Fatalf("mode %v emergency %v", ks.Mode, ks.Emergency)
	}
	if got := heldMgmt(t, k.rig).Set.Version; got != ver(1, 1) || !k.pubOfPlane().Equal(old) {
		t.Fatalf("held %v, the signing key moved", got)
	}
	// A second stage returns the same key and the same proposal.
	before := k.plane.Keysets().Pending[keyset.ClassMgmtKeys]
	again, err := k.plane.StageKey(t.Context())
	if err != nil || !again.Equal(staged) || string(k.plane.Keysets().Pending[keyset.ClassMgmtKeys]) != string(before) {
		t.Fatalf("second stage: %v", err)
	}
	// A cell below the held version stops a stage, and leaves no staged key.
	r := boundKsRig(t)
	r.initKeysets(t)
	_, err = r.plane.StageKey(t.Context())
	wantKeyset(t, err, mgmtapi.ReasonNotAcknowledged, strings.Join([]string{cell1, cell2}, ","))
	if _, ok := r.plane.StagedPublicKey(); ok {
		t.Fatal("a refused stage left a staged key")
	}
}

func TestCommitWaitsForAck(t *testing.T) {
	k, appr, staged := stagedRig(t)
	old := k.pubOfPlane()
	// The set with the staged key is pending: no commit.
	_, err := k.plane.CommitStagedKey(t.Context())
	wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, detailNotAdopted)
	k.approvePending(t, appr, 0, 1)
	if got := heldMgmt(t, k.rig).Set.Version; got != ver(1, 2) {
		t.Fatalf("held %v", got)
	}
	// Adopted, and no cell acknowledged it.
	_, err = k.plane.CommitStagedKey(t.Context())
	wantKeyset(t, err, mgmtapi.ReasonNotAcknowledged, strings.Join([]string{cell1, cell2}, ","))
	k.ack(cell1, mgmtAcked(2))
	_, err = k.plane.CommitStagedKey(t.Context())
	wantKeyset(t, err, mgmtapi.ReasonNotAcknowledged, cell2)
	if !k.pubOfPlane().Equal(old) {
		t.Fatal("a refused commit changed the signing key")
	}
	k.ack(cell2, mgmtAcked(2))
	if _, err := k.plane.CommitStagedKey(t.Context()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if !k.pubOfPlane().Equal(staged) {
		t.Fatal("the commit kept the old key")
	}
}

// committed returns a rig after a planned commit: the new key signs and the retire set is pending.
func committed(t *testing.T) (*ksRig, []apprKey, ed25519.PublicKey) {
	t.Helper()
	k, appr, staged := stagedRig(t)
	k.approvePending(t, appr, 0, 1)
	k.ackAll(mgmtAcked(2))
	before := k.status().Signed
	if _, err := k.plane.CommitStagedKey(t.Context()); err != nil {
		t.Fatalf("commit: %v", err)
	}
	if got := k.status().Signed; got != next(before) {
		t.Fatalf("signed %v after %v: the epoch or the counter is wrong", got, before)
	}
	return k, appr, staged
}

func TestCommitProposesRetire(t *testing.T) {
	k, _, staged := committed(t)
	h, sigs := pendingOf(t, k.rig)
	if h.Set.Version != ver(1, 3) || len(h.Set.Keys) != 1 || !setHasKey(h, staged) {
		t.Fatalf("retire set %+v", h.Set)
	}
	body, _, err := record.Signatures(k.plane.Keysets().Pending[keyset.ClassMgmtKeys], keyset.PayloadType)
	if err != nil || len(sigs) != 1 || sigs[0].KeyID != "mgmtd" || !record.VerifySignature(keyset.PayloadType, body, sigs[0], staged) {
		t.Fatalf("the retire set is not signed by the new key: %v", err)
	}
	if got := heldMgmt(t, k.rig).Set.Version; got != ver(1, 2) {
		t.Fatalf("held %v", got)
	}
	if _, ok := k.plane.StagedPublicKey(); ok {
		t.Fatal("a staged key is left")
	}
}

func TestRetireNeedsTwoApprovers(t *testing.T) {
	k, appr, staged := committed(t)
	k.approvePending(t, appr, 0)
	if got := heldMgmt(t, k.rig).Set.Version; got != ver(1, 2) {
		t.Fatalf("one approver adopted %v", got)
	}
	// An app approver does not count as platform.
	pend := k.plane.Keysets().Pending[keyset.ClassMgmtKeys]
	if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[2].id, sigOf(t, pend, appr[2].id, appr[2].priv)); err != nil {
		t.Fatal(err)
	}
	if got := heldMgmt(t, k.rig).Set.Version; got != ver(1, 2) {
		t.Fatalf("an app approver counted: %v", got)
	}
	k.approvePending(t, appr, 1)
	h := heldMgmt(t, k.rig)
	if h.Set.Version != ver(1, 3) || len(h.Set.Keys) != 1 || !setHasKey(h, staged) {
		t.Fatalf("held %+v", h.Set)
	}
	if k.plane.Keysets().Pending[keyset.ClassMgmtKeys] != nil {
		t.Fatal("the retire set is still pending")
	}
}

func TestEmergencyNeedsQuorum(t *testing.T) {
	k := boundKsRig(t).initKeysets(t)
	appr := k.approvers(t)
	k.ackAll(mgmtAcked(1))
	old := k.pubOfPlane()
	signed := k.status().Signed
	fresh, err := k.plane.RotateKeyEmergency(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if fresh.Equal(old) || !k.pubOfPlane().Equal(old) || k.status().Signed != signed {
		t.Fatal("the emergency rotation signed with the new key before the quorum")
	}
	h, _ := pendingOf(t, k.rig)
	if ks := k.plane.snap.Load().st.KeySets[keyset.ClassMgmtKeys]; h.Set.Version != ver(1, 2) || len(h.Set.Keys) != 1 || !setHasKey(h, fresh) || !ks.Emergency || ks.Mode != keyset.Quorum {
		t.Fatalf("pending %+v, emergency %v", h.Set, ks.Emergency)
	}
	pend := k.plane.Keysets().Pending[keyset.ClassMgmtKeys]
	_, err = k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[0].id, sigOf(t, pend, appr[0].id, appr[0].priv))
	wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
	for _, s := range k.rec[:2] {
		if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, s.id, sigOf(t, pend, s.id, s.priv)); err != nil {
			t.Fatal(err)
		}
	}
	if !k.pubOfPlane().Equal(old) || heldMgmt(t, k.rig).Set.Version != ver(1, 1) {
		t.Fatal("two recovery signatures changed the key")
	}
	if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, k.rec[2].id, sigOf(t, pend, k.rec[2].id, k.rec[2].priv)); err != nil {
		t.Fatal(err)
	}
	if !k.pubOfPlane().Equal(fresh) || heldMgmt(t, k.rig).Set.Version != ver(1, 2) {
		t.Fatal("the quorum did not switch the key")
	}
	if got := k.status().Signed; got != next(signed) {
		t.Fatalf("signed %v after %v", got, signed)
	}
	if _, ok := k.plane.StagedPublicKey(); ok {
		t.Fatal("a staged key is left")
	}
	for _, c := range []string{cell1, cell2} {
		var carried keyset.Held
		for _, e := range k.verifyRecord(c).KeySets {
			if h, _, err := keyset.Parse(e); err == nil && h.Set.Class == keyset.ClassMgmtKeys {
				carried = h
			}
		}
		if carried.Set.Version != ver(1, 2) || len(carried.Set.Keys) != 1 || !setHasKey(carried, fresh) {
			t.Fatalf("record of %s carries %+v", c, carried.Set)
		}
	}
}

func TestEmergencySkipsAckGate(t *testing.T) {
	k := boundKsRig(t).initKeysets(t)
	// No cell acknowledged the held sets: a planned stage waits, an emergency does not.
	if _, err := k.plane.StageKey(t.Context()); ReasonOf(err) != mgmtapi.ReasonNotAcknowledged {
		t.Fatalf("stage: %v", err)
	}
	if _, err := k.plane.RotateKeyEmergency(t.Context()); err != nil {
		t.Fatalf("emergency: %v", err)
	}
	if k.plane.Keysets().Pending[keyset.ClassMgmtKeys] == nil {
		t.Fatal("no pending quorum set")
	}
}

func TestRecordsUnderNewKeyCarrySet(t *testing.T) {
	k, appr, staged := committed(t)
	for _, c := range []string{cell1, cell2} {
		rc := k.verifyRecord(c)
		var held keyset.Held
		for _, e := range rc.KeySets {
			h, _, err := keyset.Parse(e)
			if err != nil {
				t.Fatal(err)
			}
			if h.Set.Class == keyset.ClassMgmtKeys {
				held = h
			}
		}
		if held.Set.Version != ver(1, 2) || !setHasKey(held, staged) || len(held.Set.Keys) != 2 {
			t.Fatalf("record %s carries %+v", c, held.Set)
		}
	}
	k.approvePending(t, appr, 0, 1)
	rc := k.verifyRecord(cell1)
	var last keyset.Version
	for _, e := range rc.KeySets {
		if h, _, err := keyset.Parse(e); err == nil && h.Set.Class == keyset.ClassMgmtKeys {
			last = h.Set.Version
		}
	}
	if last != ver(1, 3) {
		t.Fatalf("record after the retire carries %v", last)
	}
}

func TestRotateKeyHTTPAnswersWithPendingSet(t *testing.T) {
	k := boundKsRig(t).initKeysets(t)
	k.ackAll(mgmtAcked(1))
	h := NewAdminHandler(k.plane, nil)
	staged := decodeMap(t, adminDo(h, "POST", "/rotate-key?stage=1", ""))
	if staged["staged"] != true || staged["keyset"] == nil || staged["spec.pub"] != nil {
		t.Fatalf("stage answer %v", staged)
	}
	em := decodeMap(t, adminDo(h, "POST", "/rotate-key", ""))
	if em["emergency"] != true || em["keyset"] == nil || em["spec.pub"] != nil || em["next.pub"] == nil {
		t.Fatalf("emergency answer %v", em)
	}
}

func TestAutomaticRotationRefusedWhileSetHeld(t *testing.T) {
	k := boundKsRig(t).initKeysets(t)
	old := k.pubOfPlane()
	signed := k.status().Signed
	_, err := k.plane.RotateKey(t.Context())
	wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, detailKeysetHeld)
	if !k.pubOfPlane().Equal(old) || k.status().Signed != signed {
		t.Fatal("a refused rotation changed the key or the revision")
	}
}

// emergencyAtTwo returns a rig with an emergency proposal that holds two of three recovery signatures.
func emergencyAtTwo(t *testing.T, k *ksRig) (old, fresh ed25519.PublicKey, oldKey ed25519.PrivateKey, pend []byte) {
	t.Helper()
	k.ackAll(mgmtAcked(1))
	old, oldKey = k.pubOfPlane(), k.plane.key
	fresh, err := k.plane.RotateKeyEmergency(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	pend = k.plane.Keysets().Pending[keyset.ClassMgmtKeys]
	for _, s := range k.rec[:2] {
		if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, s.id, sigOf(t, pend, s.id, s.priv)); err != nil {
			t.Fatal(err)
		}
	}
	return old, fresh, oldKey, pend
}

func TestCrashInEmergencySwitchKeepsKeyInSet(t *testing.T) {
	t.Run("before_save", func(t *testing.T) {
		// The .prev file exists, the save did not happen: the old key stays.
		k := boundKsRig(t).initKeysets(t)
		old, _, oldKey, _ := emergencyAtTwo(t, k)
		if err := WriteKey(k.plane.prevKeyPath(), oldKey); err != nil {
			t.Fatal(err)
		}
		k.restart(nil)
		if !k.pubOfPlane().Equal(old) || heldMgmt(t, k.rig).Set.Version != ver(1, 1) {
			t.Fatal("the plane left the held set")
		}
		if _, err := os.Stat(k.plane.prevKeyPath()); err == nil {
			t.Fatal("a stale .prev file stays")
		}
		if _, ok := k.plane.StagedPublicKey(); !ok {
			t.Fatal("the proposal lost its staged key")
		}
	})
	t.Run("after_save_before_file_move", func(t *testing.T) {
		k := boundKsRig(t).initKeysets(t)
		_, fresh, oldKey, pend := emergencyAtTwo(t, k)
		staged, _ := k.plane.stagedKey(k.plane.snap.Load().st)
		if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, k.rec[2].id, sigOf(t, pend, k.rec[2].id, k.rec[2].priv)); err != nil {
			t.Fatal(err)
		}
		// Put the files back as a crash after the save leaves them.
		if err := WriteKey(k.plane.cfg.KeyPath, oldKey); err != nil {
			t.Fatal(err)
		}
		if err := WriteKey(k.plane.nextKeyPath(), staged); err != nil {
			t.Fatal(err)
		}
		if err := WriteKey(k.plane.prevKeyPath(), oldKey); err != nil {
			t.Fatal(err)
		}
		k.restart(nil)
		h := heldMgmt(t, k.rig)
		if !k.pubOfPlane().Equal(fresh) || !setHasKey(h, k.pubOfPlane()) || k.status().Reason != "" {
			t.Fatalf("plane key in held set %v", setHasKey(h, k.pubOfPlane()))
		}
		onDisk, _, err := LoadOrCreateKey(k.plane.cfg.KeyPath)
		if err != nil || !onDisk.Public().(ed25519.PublicKey).Equal(fresh) {
			t.Fatalf("key file not repaired: %v", err)
		}
		for _, f := range []string{k.plane.nextKeyPath(), k.plane.prevKeyPath()} {
			if _, err := os.Stat(f); err == nil {
				t.Fatalf("%s stays", f)
			}
		}
		k.verifyRecord(cell1)
	})
	t.Run("no_key_in_set", func(t *testing.T) {
		k := boundKsRig(t).initKeysets(t)
		signed := k.status().Signed
		_, other, _ := ed25519.GenerateKey(rand.Reader)
		if err := WriteKey(k.plane.cfg.KeyPath, other); err != nil {
			t.Fatal(err)
		}
		k.restart(nil)
		if got := k.status().Reason; got != mgmtapi.ReasonSigningKeyNotInSet {
			t.Fatalf("status reason %q", got)
		}
		if k.logs.count("signing_key_not_in_set") == 0 {
			t.Fatal("no log line")
		}
		if k.status().Signed != signed {
			t.Fatal("a plane that holds no key of the set signed")
		}
		if _, err := k.plane.StageKey(t.Context()); ReasonOf(err) != mgmtapi.ReasonSigningKeyNotInSet {
			t.Fatalf("stage: %v", err)
		}
	})
}

func TestProposeDropsSigningKeyRefused(t *testing.T) {
	k := boundKsRig(t).initKeysets(t)
	k.ackAll(mgmtAcked(1))
	xpub, _, _ := ed25519.GenerateKey(rand.Reader)
	for _, mode := range []keyset.Mode{keyset.Planned, keyset.Quorum} {
		_, err := k.plane.ProposeKeyset(t.Context(), nextMgmtSet(heldMgmt(t, k.rig), xpub), mode, false)
		wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, detailDropsSigningKey)
	}
	// A set with the signing key passes.
	if _, err := k.plane.ProposeKeyset(t.Context(), nextMgmtSet(heldMgmt(t, k.rig), k.pubOfPlane(), xpub), keyset.Planned, false); err != nil {
		t.Fatal(err)
	}
}

func TestEmergencySwitchWakesPublisherAndLogsOnce(t *testing.T) {
	r := boundKsRig(t)
	var woke atomic.Int32
	r.mod = func(c *Config) { c.OnSigningKey = func() { woke.Add(1) } }
	r.restart(nil)
	k := r.initKeysets(t)
	_, _, _, pend := emergencyAtTwo(t, k)
	if woke.Load() != 0 || k.logs.count("signing_key_rotated") != 0 || k.logs.count("keyset_proposed") != 1 {
		t.Fatalf("a proposal woke %d, rotated %d, proposed %d", woke.Load(), k.logs.count("signing_key_rotated"), k.logs.count("keyset_proposed"))
	}
	if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, k.rec[2].id, sigOf(t, pend, k.rec[2].id, k.rec[2].priv)); err != nil {
		t.Fatal(err)
	}
	if woke.Load() != 1 || k.logs.count("signing_key_rotated") != 1 {
		t.Fatalf("the switch woke %d, rotated %d", woke.Load(), k.logs.count("signing_key_rotated"))
	}
}

func TestStageRefusedWhileEmergencyPending(t *testing.T) {
	k := boundKsRig(t).initKeysets(t)
	_, fresh, _, pend := emergencyAtTwo(t, k)
	before := k.plane.Keysets().Pending[keyset.ClassMgmtKeys]
	_, err := k.plane.StageKey(t.Context())
	wantKeyset(t, err, mgmtapi.ReasonConflict, detailEmergencyPending)
	if string(k.plane.Keysets().Pending[keyset.ClassMgmtKeys]) != string(before) {
		t.Fatal("a stage replaced the quorum proposal")
	}
	if staged, ok := k.plane.StagedPublicKey(); !ok || !staged.Equal(fresh) {
		t.Fatal("the emergency key left")
	}
	// The held signatures still count: the third one adopts.
	if _, err := k.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, k.rec[2].id, sigOf(t, pend, k.rec[2].id, k.rec[2].priv)); err != nil {
		t.Fatal(err)
	}
	if !k.pubOfPlane().Equal(fresh) {
		t.Fatal("the quorum did not adopt")
	}
}

func TestCommitAfterCrashProposesRetire(t *testing.T) {
	k, appr, staged := stagedRig(t)
	k.approvePending(t, appr, 0, 1)
	k.ackAll(mgmtAcked(2))
	key, ok := k.plane.stagedKey(k.plane.snap.Load().st)
	if !ok {
		t.Fatal("no staged key")
	}
	// The crash left the new key in the key file and the save undone.
	if err := WriteKey(k.plane.cfg.KeyPath, key); err != nil {
		t.Fatal(err)
	}
	k.restart(nil)
	if !k.pubOfPlane().Equal(staged) || !setHasKey(heldMgmt(t, k.rig), k.pubOfPlane()) {
		t.Fatal("the plane signs with a key outside the held set")
	}
	k.ackAll(mgmtAcked(2))
	if _, err := k.plane.CommitStagedKey(t.Context()); err != nil {
		t.Fatalf("commit after the crash: %v", err)
	}
	h, _ := pendingOf(t, k.rig)
	if h.Set.Version != ver(1, 3) || len(h.Set.Keys) != 1 || !setHasKey(h, staged) {
		t.Fatalf("retire set %+v", h.Set)
	}
	// A second commit has nothing to do.
	if _, err := k.plane.CommitStagedKey(t.Context()); err != ErrNotStaged {
		t.Fatalf("second commit: %v", err)
	}
}

func TestCommitRefusesWhileBehind(t *testing.T) {
	k, appr, _ := stagedRig(t)
	k.approvePending(t, appr, 0, 1)
	k.ackAll(mgmtAcked(2))
	old := k.pubOfPlane()
	last := k.status().Signed
	k.plane.Report(mgmtapi.StatusReport{Applied: spec.Revision{Epoch: last.Epoch, Counter: last.Counter + 3}})
	_, err := k.plane.CommitStagedKey(t.Context())
	if r, d := reasonDetail(err); r != mgmtapi.ReasonStateBehind || !strings.HasPrefix(d, markApplied) {
		t.Fatalf("commit: %v", err)
	}
	if !k.pubOfPlane().Equal(old) {
		t.Fatal("a refused commit changed the key")
	}
}

func TestEmergencyBehindKeepsStagedKey(t *testing.T) {
	k, _, staged := stagedRig(t)
	last := k.status().Signed
	k.plane.Report(mgmtapi.StatusReport{Applied: spec.Revision{Epoch: last.Epoch, Counter: last.Counter + 3}})
	_, err := k.plane.RotateKeyEmergency(t.Context())
	if r, _ := reasonDetail(err); r != mgmtapi.ReasonStateBehind {
		t.Fatalf("emergency: %v", err)
	}
	if got, ok := k.plane.StagedPublicKey(); !ok || !got.Equal(staged) {
		t.Fatal("a refused emergency dropped the staged key")
	}
}
