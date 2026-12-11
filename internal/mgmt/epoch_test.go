package mgmt

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// epochSigOf returns the raw signature of the key over the payload of an epoch envelope.
func epochSigOf(t testing.TB, env []byte, k recKey) []byte {
	t.Helper()
	body, _, err := record.Signatures(env, keyset.EpochPayloadType)
	if err != nil {
		t.Fatal(err)
	}
	one, err := record.SignEnvelopeAs(keyset.EpochPayloadType, k.id, body, k.priv)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := record.Signatures(one, keyset.EpochPayloadType)
	if err != nil {
		t.Fatal(err)
	}
	return sigs[0].Sig
}

// statusWith reports a status of the cell that mod changes.
func (r *rig) statusWith(cell string, mod func(*op.Status)) {
	r.t.Helper()
	st := op.Status{Cell: cell, Pod: "celld-0", PodUID: "pod-uid", Seq: 1000 + ksStatusSeq.Add(1), At: r.clk.Now()}
	mod(&st)
	if out := r.one(r.item(cell, "status", st, r.signers[cell], nil)); out.Outcome != mgmtapi.OutcomeAccepted {
		r.t.Fatalf("status of %s: %+v", cell, out)
	}
}

// signEpoch proposes epoch n and signs it with the recovery keys at idx. It returns the last
// answer of SignEpoch.
func (k *ksRig) signEpoch(t *testing.T, n uint64, idx ...int) (mgmtapi.EpochView, error) {
	t.Helper()
	view, err := k.plane.ProposeEpoch(t.Context(), n)
	if err != nil {
		t.Fatalf("ProposeEpoch(%d): %v", n, err)
	}
	for _, i := range idx {
		view, err = k.plane.SignEpoch(t.Context(), k.rec[i].id, epochSigOf(t, view.Pending, k.rec[i]))
		if err != nil && ReasonOf(err) != mgmtapi.ReasonQuorum {
			t.Fatalf("SignEpoch(%s): %v", k.rec[i].id, err)
		}
		if err == nil {
			return view, nil
		}
	}
	return view, err
}

// bump raises the epoch to n with three recovery signatures.
func (k *ksRig) bump(t *testing.T, n uint64) {
	t.Helper()
	if _, err := k.signEpoch(t, n, 0, 1, 2); err != nil {
		t.Fatalf("bump to %d: %v", n, err)
	}
}

// ksBound returns a ksRig with two bound cells and the recovery and mgmt-keys genesis sets.
func ksBound(t *testing.T) *ksRig {
	t.Helper()
	return boundKsRig(t).initKeysets(t)
}

// ksRecoveryOnly returns a ksRig with two bound cells and the recovery set alone, so that an
// automatic rotation is allowed.
func ksRecoveryOnly(t *testing.T) *ksRig {
	t.Helper()
	return recoveryOnly(t, boundKsRig(t))
}

func recoveryOnly(t *testing.T, r *rig) *ksRig {
	t.Helper()
	rec := newRecKeys(t)
	genR := signedBy(t, recSet(rec, ver(1, 1), ""), rec[0])
	if err := r.plane.InitKeysets(t.Context(), map[string][]byte{keyset.ClassRecovery: genR}, popFor(t, genR, rec)); err != nil {
		t.Fatalf("InitKeysets: %v", err)
	}
	return &ksRig{rig: r, rec: rec, genR: genR}
}

func TestRotateKeepsEpoch(t *testing.T) {
	k := ksRecoveryOnly(t)
	k.release()
	before := k.status().Signed
	if _, err := k.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := k.status().Signed; got != next(before) {
		t.Fatalf("signed %v after a rotation, want %v", got, next(before))
	}
	for _, c := range []string{cell1, cell2} {
		if rc := k.verifyRecord(c); rc.Epoch != before.Epoch || rc.Counter != before.Counter+1 {
			t.Fatalf("record of %s at %d.%d", c, rc.Epoch, rc.Counter)
		}
	}
	// After a statement, a rotation keeps the raised epoch and the proof.
	k.release()
	k.bump(t, 2)
	k.release()
	if got := k.status().Signed; got != rev(2, 1) {
		t.Fatalf("signed %v after the statement", got)
	}
	if _, err := k.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := k.status().Signed; got != rev(2, 2) {
		t.Fatalf("signed %v after a rotation at epoch 2", got)
	}
	if rc := k.verifyRecord(cell1); len(rc.EpochProof) == 0 {
		t.Fatal("a record after the rotation lost the statement")
	}
}

func TestSigningKeyChangedKeepsEpoch(t *testing.T) {
	k := ksRecoveryOnly(t)
	k.bump(t, 3)
	k.release()
	signed := k.status().Signed
	if signed != rev(3, 1) {
		t.Fatalf("signed %v", signed)
	}
	_, fresh, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKey(filepath.Join(k.dir, "ed25519.key"), fresh); err != nil {
		t.Fatal(err)
	}
	k.restart(nil)
	if got := k.status().Signed; got != next(signed) {
		t.Fatalf("signed %v after a key change at start, want %v", got, next(signed))
	}
	if k.logs.count("signing_key_changed") == 0 {
		t.Fatal("no signing_key_changed line")
	}
	if e := k.plane.Epoch(); e.Epoch != 3 || len(e.Statement) == 0 {
		t.Fatalf("held statement after the key change: %+v", e)
	}
}

func TestEpochStartsCounterOne(t *testing.T) {
	k := ksBound(t)
	k.release()
	st := k.plane.snap.Load().st
	o, _ := k.newOp(cell1)
	if o.KeyEpoch != 1 {
		t.Fatalf("operation at key epoch %d", o.KeyEpoch)
	}
	k.bump(t, 5)
	if got := k.status().Signed; got != rev(5, 1) {
		t.Fatalf("signed %v, want 5.1", got)
	}
	if k.status().Signed.Compare(st.Last) <= 0 {
		t.Fatal("the revision did not rise")
	}
	s := k.verifySpec()
	if s.Revision != rev(5, 1) || len(s.EpochProof) == 0 {
		t.Fatalf("spec %v with proof %d bytes", s.Revision, len(s.EpochProof))
	}
	view := k.plane.Epoch()
	if view.Epoch != 5 || len(view.Pending) != 0 || !strings.EqualFold(string(view.Statement), string(s.EpochProof)) {
		t.Fatalf("view %+v", view)
	}
	for _, c := range []string{cell1, cell2} {
		rc := k.verifyRecord(c)
		if rc.Epoch != 5 || rc.Counter != 1 || string(rc.EpochProof) != string(view.Statement) {
			t.Fatalf("record %s at %d.%d proof %d bytes", c, rc.Epoch, rc.Counter, len(rc.EpochProof))
		}
	}
	// The open operation was signed again at the new epoch.
	if got := k.opState(o.ID).KeyEpoch; got != 5 {
		t.Fatalf("operation at key epoch %d after the statement", got)
	}
}

func TestSignEpochNeedsThree(t *testing.T) {
	k := ksBound(t)
	k.release()
	before := k.status().Signed
	view, err := k.plane.ProposeEpoch(t.Context(), 2)
	if err != nil || len(view.Pending) == 0 || view.Signed != 0 || view.Epoch != 0 {
		t.Fatalf("propose: %+v, %v", view, err)
	}
	sign := func(i int, env []byte) (mgmtapi.EpochView, error) {
		return k.plane.SignEpoch(t.Context(), k.rec[i].id, epochSigOf(t, env, k.rec[i]))
	}
	// One and two recovery signatures stay pending and answer quorum.
	for n, i := range []int{0, 1} {
		v, err := sign(i, view.Pending)
		if ReasonOf(err) != mgmtapi.ReasonQuorum || v.Signed != n+1 || v.Epoch != 0 || len(v.Pending) == 0 {
			t.Fatalf("signature %d: %+v, %v", n+1, v, err)
		}
		view = v
	}
	// The same key twice adds nothing.
	if v, err := sign(1, view.Pending); ReasonOf(err) != mgmtapi.ReasonQuorum || v.Signed != 2 {
		t.Fatalf("repeated signature: %+v, %v", v, err)
	}
	// A key outside the recovery set and a signature of another key are refused.
	if _, err := k.plane.SignEpoch(t.Context(), "recovery-9", make([]byte, 64)); ReasonOf(err) != mgmtapi.ReasonKeysetInvalid {
		t.Fatalf("unknown id: %v", err)
	}
	if _, err := k.plane.SignEpoch(t.Context(), k.rec[3].id, epochSigOf(t, view.Pending, k.rec[4])); ReasonOf(err) != mgmtapi.ReasonKeysetInvalid {
		t.Fatalf("a signature of another key: %v", err)
	}
	if _, err := k.plane.SignEpoch(t.Context(), approve.KeyIDMgmt, make([]byte, 64)); ReasonOf(err) != mgmtapi.ReasonKeysetInvalid {
		t.Fatalf("the id of mgmtd: %v", err)
	}
	if got := k.status().Signed; got != before || k.plane.Epoch().Epoch != 0 {
		t.Fatalf("the epoch moved with two signatures: %v", got)
	}
	// The third signature adopts. The envelope holds three recovery signatures and none of mgmtd.
	v, err := sign(2, view.Pending)
	if err != nil || v.Epoch != 2 || len(v.Pending) != 0 || len(v.Statement) == 0 {
		t.Fatalf("third signature: %+v, %v", v, err)
	}
	_, sigs, err := record.Signatures(v.Statement, keyset.EpochPayloadType)
	if err != nil || len(sigs) != 3 || slices.ContainsFunc(sigs, func(s record.Signature) bool { return s.KeyID == approve.KeyIDMgmt }) {
		t.Fatalf("signatures %+v, %v", sigs, err)
	}
	if got := k.status().Signed; got != rev(2, 1) {
		t.Fatalf("signed %v", got)
	}
	if _, err := sign(0, view.Pending); ReasonOf(err) != mgmtapi.ReasonKeysetInvalid {
		t.Fatalf("a signature with no pending statement: %v", err)
	}
}

func TestProposeEpochLower(t *testing.T) {
	k := ksBound(t)
	k.release()
	lower := func(n uint64) {
		t.Helper()
		_, err := k.plane.ProposeEpoch(t.Context(), n)
		if r, d := reasonDetail(err); r != mgmtapi.ReasonEpochUnproven || d != keyset.DetailLower {
			t.Fatalf("epoch %d: %v", n, err)
		}
	}
	lower(1)
	// Each report that names a higher epoch raises the floor.
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Epoch: 4})
	lower(4)
	lower(2)
	k.restart(nil)
	k.initHeld(t)
	k.statusWith(cell1, func(s *op.Status) { s.Epoch = 6 })
	lower(6)
	k.statusWith(cell2, func(s *op.Status) {
		s.Bundle = &op.BundleStatus{Version: bundle.Version{Epoch: 8, Counter: 1}, State: "healthy"}
	})
	lower(8)
	if _, err := k.plane.ProposeEpoch(t.Context(), 0); ReasonOf(err) != mgmtapi.ReasonPayloadInvalid {
		t.Fatalf("epoch 0: %v", err)
	}
	if v, err := k.plane.ProposeEpoch(t.Context(), 9); err != nil || len(v.Pending) == 0 {
		t.Fatalf("epoch 9: %+v, %v", v, err)
	}
}

// initHeld puts the genesis sets of the rig back into a plane that restarted from the same state.
func (k *ksRig) initHeld(t *testing.T) {
	t.Helper()
	if _, ok := k.plane.snap.Load().st.heldKeyset(keyset.ClassRecovery); !ok {
		t.Fatal("the restarted plane lost the recovery set")
	}
}

func TestResumeMergesRevoked(t *testing.T) {
	k := ksBound(t)
	k.release()
	// envd holds dev-cell-1 revoked, and the plane does not.
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Revoked: []string{cell1, "dev-cell-9"}})
	if k.verifyRecord(cell1).Revoked {
		t.Fatal("setup: the cell is revoked")
	}
	k.bump(t, 2)
	if !k.verifyRecord(cell1).Revoked || k.verifyRecord(cell2).Revoked {
		t.Fatal("the resume did not merge exactly the revoked cell")
	}
	st := k.plane.snap.Load().st
	if len(st.Revocations) != 1 || st.Revocations[0].Cell != cell1 || st.Revocations[0].Revision != rev(2, 1) ||
		st.LastRevocation != rev(2, 1) || !st.Cells[cell1].Revoked {
		t.Fatalf("mirror %+v, last revocation %v", st.Revocations, st.LastRevocation)
	}
	if k.logs.count("revocation_merged") != 1 {
		t.Fatalf("%d revocation_merged lines", k.logs.count("revocation_merged"))
	}
	// A second statement merges nothing more: the cell is revoked already.
	k.release()
	k.bump(t, 3)
	if n := len(k.plane.snap.Load().st.Revocations); n != 1 {
		t.Fatalf("%d events after a second statement", n)
	}
}

func TestResumeWaitsForKeysets(t *testing.T) {
	k := ksBound(t)
	k.ackAll(map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)})
	// The cells hold mgmt-keys version 2, which the restored state lacks.
	genM := heldOfSet(t, k.genM)
	v2 := signedBy(t, mgmtSet(ver(1, 2), genM.PayloadSHA256, k.pubOfPlane()), k.rec[0], k.rec[1], k.rec[2])
	k.ack(cell1, map[string]bundle.Version{keyset.ClassMgmtKeys: ver(1, 2)})
	k.ack(cell2, map[string]bundle.Version{keyset.ClassMgmtKeys: ver(1, 2)})
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, KeySets: ver(1, 1)})
	behindMark := func() string {
		t.Helper()
		v := k.plane.Behind()
		for _, m := range v.Marks {
			if v.Behind && strings.HasPrefix(m.Name, markKeyset) && m.Reported != m.Held {
				return m.Name
			}
		}
		if v.Behind {
			t.Fatalf("behind with no key set mark: %+v", v)
		}
		return ""
	}
	if behindMark() == "" {
		t.Fatal("not behind with a reported version above the held one")
	}
	k.bump(t, 2)
	if behindMark() == "" {
		t.Fatal("the statement ended the wait for the key sets")
	}
	if err := k.plane.RestoreKeysets(t.Context(), [][]byte{v2}); err != nil {
		t.Fatalf("RestoreKeysets: %v", err)
	}
	if v := k.plane.Behind(); v.Behind {
		t.Fatalf("still behind after the restore: %+v", v)
	}
}

func TestServeEpochForce(t *testing.T) {
	k := ksBound(t)
	k.release()
	// Two recovery signatures: not a statement. The plane serves it anyway.
	view, err := k.plane.ProposeEpoch(t.Context(), 7)
	if err != nil {
		t.Fatal(err)
	}
	two, err := record.AddSignature(view.Pending, keyset.EpochPayloadType, k.rec[0].id, k.rec[0].priv)
	if err != nil {
		t.Fatal(err)
	}
	if two, err = record.AddSignature(two, keyset.EpochPayloadType, k.rec[1].id, k.rec[1].priv); err != nil {
		t.Fatal(err)
	}
	if _, err := keyset.ParseStatement(two, "dev", heldOfSet(t, k.genR)); keyset.Detail(err) != keyset.DetailQuorum {
		t.Fatalf("setup: the statement is valid: %v", err)
	}
	heldBefore := k.plane.Epoch()
	if err := k.plane.ServeEpoch(t.Context(), two); err != nil {
		t.Fatalf("ServeEpoch: %v", err)
	}
	signedBefore := k.status().Signed
	s := k.verifySpec()
	if s.Revision != rev(7, 1) || string(s.EpochProof) != string(two) {
		t.Fatalf("spec %v, proof equal %v", s.Revision, string(s.EpochProof) == string(two))
	}
	if rc := k.verifyRecord(cell1); rc.Epoch != 7 || string(rc.EpochProof) != string(two) {
		t.Fatalf("record at epoch %d", rc.Epoch)
	}
	if after := k.plane.Epoch(); after.Epoch != heldBefore.Epoch || len(after.Statement) != 0 || len(k.plane.snap.Load().st.Epoch) != 0 {
		t.Fatalf("ServeEpoch changed the held statement: %+v", after)
	}
	// The held state stays as it was: the signed revision, the served bundle aside.
	if st := k.status(); st.Signed != signedBefore || st.Served != rev(7, 1) {
		t.Fatalf("status signed %v served %v", st.Signed, st.Served)
	}
	if k.plane.snap.Load().st.Last != signedBefore {
		t.Fatal("ServeEpoch raised the signed revision")
	}
	// An epoch at or below the signed one and a body that is no statement are refused.
	if r, d := reasonDetail(k.plane.ServeEpoch(t.Context(), epochStatement(t, 1, k.rec))); r != mgmtapi.ReasonEpochUnproven || d != keyset.DetailLower {
		t.Fatalf("served epoch 1: %s %s", r, d)
	}
	if err := k.plane.ServeEpoch(t.Context(), []byte(`{"x":1}`)); ReasonOf(err) != mgmtapi.ReasonPayloadInvalid {
		t.Fatalf("garbage: %v", err)
	}
	if err := k.plane.ServeEpoch(t.Context(), nil); ReasonOf(err) != mgmtapi.ReasonPayloadInvalid {
		t.Fatalf("empty: %v", err)
	}
}

func TestEpochCallsRunWhileBehind(t *testing.T) {
	k := ksBound(t)
	k.release()
	// envd applied a revision above the state: the plane is behind, and the quorum is the way out.
	last := k.status().Signed
	k.plane.Report(mgmtapi.StatusReport{Applied: spec.Revision{Epoch: last.Epoch, Counter: last.Counter + 5}})
	if !k.plane.Behind().Behind {
		t.Fatal("setup: not behind")
	}
	k.bump(t, 2)
	if k.plane.Behind().Behind {
		t.Fatalf("still behind after the statement: %+v", k.plane.Behind())
	}
	if got := k.status().Signed; got != rev(2, 1) {
		t.Fatalf("signed %v", got)
	}
}

func TestStateWithEpochPendingLoads(t *testing.T) {
	k := ksBound(t)
	if _, err := k.plane.ProposeEpoch(t.Context(), 2); err != nil {
		t.Fatal(err)
	}
	k.restart(nil)
	if v := k.plane.Epoch(); len(v.Pending) == 0 {
		t.Fatal("the proposal did not survive a restart")
	}
	raw, err := os.ReadFile(filepath.Join(k.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil || len(m["epochPending"]) == 0 {
		t.Fatalf("state fields: %v %v", err, len(m["epochPending"]))
	}
}

// A forced serve changes no mark: the plane stays behind, signs nothing, and the gauges show the
// held values. The next signed revision ends the served bundle.
func TestServeEpochKeepsBehind(t *testing.T) {
	r, reader := boundRig(t, cell1, cell2)
	k := recoveryOnly(t, r)
	k.release()
	last := k.status().Signed
	k.plane.Report(mgmtapi.StatusReport{Applied: spec.Revision{Epoch: last.Epoch, Counter: last.Counter + 5}})
	if !k.plane.Behind().Behind {
		t.Fatal("setup: not behind")
	}
	view, err := k.plane.ProposeEpoch(t.Context(), 7)
	if err != nil {
		t.Fatal(err)
	}
	if err := k.plane.ServeEpoch(t.Context(), view.Pending); err != nil {
		t.Fatal(err)
	}
	if !k.plane.Behind().Behind || !k.status().Behind {
		t.Fatal("a forced serve cleared the behind rule")
	}
	if _, err := k.plane.SignBundle(t.Context(), cell1, cellComps(), 0, false, "", false); ReasonOf(err) != mgmtapi.ReasonStateBehind {
		t.Fatalf("SignBundle after a serve: %v", err)
	}
	if _, _, err := k.plane.CreateOp(t.Context(), cell1, op.KindDemoAppend, []byte(`{"line":"x"}`), 0, true); ReasonOf(err) != mgmtapi.ReasonStateBehind {
		t.Fatalf("CreateOp after a serve: %v", err)
	}
	if gaugeValue(t, reader, "mgmtd.epoch") != 1 || gaugeValue(t, reader, "mgmtd.state.behind") != 1 {
		t.Fatal("the gauges show the served epoch")
	}
	// The next signed revision ends the served bundle.
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed})
	if _, err := k.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	if k.plane.snap.Load().st.EpochForced != nil || k.verifySpec().Revision != next(last) {
		t.Fatal("the served bundle outlived the next revision")
	}
}

// The epoch calls skip the value marks and still need a report from envd and from every bound,
// unrevoked cell, so that the merge sees the revocations and the floor sees the epochs.
func TestEpochNeedsReports(t *testing.T) {
	k := ksRecoveryOnly(t)
	k.release()
	pending, err := k.plane.ProposeEpoch(t.Context(), 2)
	if err != nil {
		t.Fatal(err)
	}
	// The plane restarts, as after a restore: no report arrived yet.
	k.mod = func(c *Config) { c.AssumeReport = false }
	k.restart(nil)
	k.initHeld(t)
	noReport := func(err error) {
		t.Helper()
		if r, d := reasonDetail(err); r != mgmtapi.ReasonStateBehind || d != markFirstReport {
			t.Fatalf("want state_behind %s, got %v", markFirstReport, err)
		}
	}
	_, err = k.plane.ProposeEpoch(t.Context(), 3)
	noReport(err)
	sign := func(i int) error {
		_, err := k.plane.SignEpoch(t.Context(), k.rec[i].id, epochSigOf(t, pending.Pending, k.rec[i]))
		return err
	}
	for _, i := range []int{0, 1} {
		if err := sign(i); ReasonOf(err) != mgmtapi.ReasonQuorum {
			t.Fatalf("signature %d: %v", i, err)
		}
	}
	noReport(sign(2))
	if k.plane.Epoch().Epoch != 0 || k.status().Signed.Epoch != 1 {
		t.Fatal("the epoch moved before the reports")
	}
	// envd reports: still no adoption while a bound cell sent no status.
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Revoked: []string{cell1}})
	noReport(sign(2))
	k.statusWith(cell2, func(s *op.Status) {})
	noReport(sign(2))
	// A cell that envd holds revoked and the plane does not: it is bound, so it needs no status
	// once the plane revokes it, but the plane has not yet.
	k.statusWith(cell1, func(s *op.Status) { s.Epoch = 0 })
	if err := sign(2); err != nil {
		t.Fatalf("adoption after the reports: %v", err)
	}
	if !k.verifyRecord(cell1).Revoked || k.verifyRecord(cell2).Revoked {
		t.Fatal("the merge did not see the reported revocation")
	}
	t.Run("local_revocation_needs_no_report", func(t *testing.T) {
		k := ksRecoveryOnly(t)
		k.release()
		k.mod = func(c *Config) { c.AssumeReport = false }
		k.restart(nil)
		k.initHeld(t)
		entry := k.entry(newOpKey(t), "0123456789abcdef", k.plane.cfg.Intent.Env, cell1, k.recRev(cell1))
		k.report(k.status().Signed, entry)
		k.statusWith(cell2, func(s *op.Status) {})
		if _, err := k.plane.ProposeEpoch(t.Context(), 2); err != nil {
			t.Fatalf("propose epoch with a locally revoked cell that sent no status: %v", err)
		}
	})
}

func TestProposeEpochLowerAfterReports(t *testing.T) {
	k := ksBound(t)
	k.release()
	k.mod = func(c *Config) { c.AssumeReport = false }
	k.restart(nil)
	k.initHeld(t)
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Epoch: 5})
	k.statusWith(cell1, func(s *op.Status) {})
	k.statusWith(cell2, func(s *op.Status) {})
	for _, n := range []uint64{5, 4} {
		if r, d := reasonDetail(func() error { _, err := k.plane.ProposeEpoch(t.Context(), n); return err }()); r != mgmtapi.ReasonEpochUnproven || d != keyset.DetailLower {
			t.Fatalf("epoch %d: %s %s", n, r, d)
		}
	}
	if _, err := k.plane.ProposeEpoch(t.Context(), 6); err != nil {
		t.Fatal(err)
	}
}

// A cell that envd holds revoked and that the restored state does not hold comes back revoked.
func TestResumeKeepsUnheldRevoked(t *testing.T) {
	r, _ := boundRig(t, cell1)
	k := r.initKeysets(t)
	k.release()
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Revoked: []string{cell2}})
	k.bump(t, 2)
	st := k.plane.snap.Load().st
	if len(st.Revocations) != 1 || st.Revocations[0].Cell != cell2 || st.Revocations[0].Kind != mgmtapi.RevocationRevoke {
		t.Fatalf("mirror %+v", st.Revocations)
	}
	k.mustBind(cell2, k.signers[cell2], mgmtapi.StatusBound)
	if !k.verifyRecord(cell2).Revoked {
		t.Fatal("a revoked cell bound again unrevoked")
	}
}
