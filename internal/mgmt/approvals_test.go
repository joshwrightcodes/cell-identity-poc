package mgmt

import (
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// approvalRig returns a rig with a bound cell, a held directory and, with applied true, a cell
// that applied cellComps, so that the class base is that set.
func approvalRig(t *testing.T, applied bool) (*rig, []apprKey) {
	t.Helper()
	r, _ := boundRig(t)
	if applied {
		res := r.signBundle(cell1, cellComps(), true)
		want(t, r.one(r.resultItem(r.bundleResult(res.OpID, op.OutcomeApplied), r.signers[cell1])), mgmtapi.OutcomeAccepted, "", "")
	}
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	return r, keys
}

// platformChange returns cellComps with the digest of a platform component changed.
func platformChange() []bundle.Component {
	cs := cellComps()
	for i := range cs {
		if cs[i].Name == "argocd" {
			cs[i].Digest = digestOf('e')
		}
	}
	return cs
}

// appChange returns cellComps with the digest of the application component changed.
func appChange() []bundle.Component {
	cs := cellComps()
	for i := range cs {
		if cs[i].Name == "apps-sample" {
			cs[i].Digest = digestOf('f')
		}
	}
	return cs
}

func (r *rig) signPending(comps []bundle.Component, author string, raise bool) mgmtapi.BundleSignResult {
	r.t.Helper()
	res, err := r.plane.SignBundle(r.t.Context(), cell1, comps, 0, true, author, raise)
	if err != nil {
		r.t.Fatalf("SignBundle: %v", err)
	}
	return res
}

// approvalOf returns the signature that key makes over the attestation in env.
func approvalOf(t *testing.T, env []byte, k apprKey) []byte {
	t.Helper()
	signed, err := record.AddSignature(env, bundle.PayloadType, k.id, k.priv)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := record.Signatures(signed, bundle.PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	return sigs[len(sigs)-1].Sig
}

func (r *rig) approve(k apprKey, env []byte) (mgmtapi.PendingBundle, error) {
	r.t.Helper()
	return r.plane.ApproveBundle(r.t.Context(), cell1, k.id, approvalOf(r.t, env, k), false)
}

func (r *rig) wantApproved(k apprKey, env []byte) mgmtapi.PendingBundle {
	r.t.Helper()
	v, err := r.approve(k, env)
	if err != nil {
		r.t.Fatalf("approve as %s: %v", k.id, err)
	}
	return v
}

func (r *rig) servedOps() int { return len(r.plane.OpenOps().Ops) }

func statementOf(t *testing.T, r *rig, env []byte) bundle.Statement {
	t.Helper()
	st, _, err := bundle.ParseAttestation(env, []crypto.PublicKey{r.plane.PublicKey()})
	if err != nil {
		t.Fatalf("the attestation does not verify under the signing key: %v", err)
	}
	return st
}

func wantApprovalRefused(t *testing.T, err error, reason, detail string) {
	t.Helper()
	if got, d := reasonDetail(err); got != reason || d != detail {
		t.Fatalf("error %v: reason %q detail %q, want %s %q", err, got, d, reason, detail)
	}
}

func TestSignCellHoldsPending(t *testing.T) {
	r, _ := approvalRig(t, false)
	res := r.signPending(cellComps(), "gate-m10", false)
	if !res.Pending || res.OpID != "" || len(res.Envelope) == 0 || len(res.SigstoreBundle) == 0 {
		t.Fatalf("result %+v", res)
	}
	if r.servedOps() != 0 || len(r.plane.OpenOps().PlaneBundle) != 0 {
		t.Fatal("a pending set has an operation")
	}
	st := statementOf(t, r, res.Envelope)
	if st.Predicate.Author != "gate-m10" || st.Predicate.Floor != (bundle.Version{}) {
		t.Fatalf("predicate %+v", st.Predicate)
	}
	pv, err := r.plane.PendingBundle(cell1)
	if err != nil || pv.Version != res.Version || pv.Author != "gate-m10" || len(pv.Approvals) != 0 || len(pv.Changed) != 3 {
		t.Fatalf("pending view %+v %v", pv, err)
	}
	if _, err := r.plane.BundleView(cell1); err != ErrBundleUnknown {
		t.Fatalf("a pending set shows as a set: %v", err)
	}
	r.restart(nil)
	if _, err := r.plane.PendingBundle(cell1); err != nil {
		t.Fatalf("pending set lost in a restart: %v", err)
	}
}

func TestSignCellNeedsAuthor(t *testing.T) {
	r, _ := approvalRig(t, false)
	for _, author := range []string{"", "Upper", "has space", strings.Repeat("a", 60), "-lead"} {
		_, err := r.plane.SignBundle(t.Context(), cell1, cellComps(), 0, true, author, false)
		wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "author")
	}
	res := r.signPending(cellComps(), "ok", false)
	if res.Version.Counter != 1 {
		t.Fatalf("a refused request moved the counter: %+v", res.Version)
	}
	if _, err := r.plane.SignBundle(t.Context(), cell1, cellComps(), 0, false, "", false); err == nil {
		t.Fatal("an unserved cell set needs an author too")
	}
}

func TestSignDevCpServesAtOnce(t *testing.T) {
	r, _ := approvalRig(t, false)
	res, err := r.plane.SignBundle(t.Context(), cpTarget, cpComps(), 0, true, "gate-m10", true)
	if err != nil || res.Pending || res.OpID == "" {
		t.Fatalf("result %+v %v", res, err)
	}
	if len(r.plane.OpenOps().PlaneBundle) == 0 {
		t.Fatal("the control plane set is not served")
	}
	st := statementOf(t, r, res.Envelope)
	if st.Predicate.Author != "" || st.Predicate.Floor != (bundle.Version{}) {
		t.Fatalf("a control plane statement has %+v", st.Predicate)
	}
	body, _, err := record.Signatures(res.Envelope, bundle.PayloadType)
	if err != nil || strings.Contains(string(body), `"author"`) || strings.Contains(string(body), `"floor"`) {
		t.Fatalf("payload %s", body)
	}
	// A cell with no directory serves at once and writes neither field.
	r2, _ := boundRig(t)
	res, err = r2.plane.SignBundle(t.Context(), cell1, cellComps(), 0, true, "gate-m10", true)
	if err != nil || res.Pending || res.OpID == "" {
		t.Fatalf("no directory: %+v %v", res, err)
	}
	if st := statementOf(t, r2, res.Envelope); st.Predicate.Author != "" || st.Predicate.Floor != (bundle.Version{}) {
		t.Fatalf("a statement with no directory has %+v", st.Predicate)
	}
}

func TestApproveServesWhenPolicyPasses(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	v := r.wantApproved(keys[0], res.Envelope)
	if !v.Served || v.OpID == "" || !slices.Equal(v.Approvals, []string{"approver-a"}) || !slices.Equal(v.Changed, []string{"argocd"}) {
		t.Fatalf("view %+v", v)
	}
	if r.servedOps() != 1 {
		t.Fatalf("%d served ops", r.servedOps())
	}
	if _, err := r.plane.PendingBundle(cell1); err != ErrBundleUnknown {
		t.Fatalf("the served set is still pending: %v", err)
	}
	tb, err := r.plane.BundleView(cell1)
	if err != nil || tb.OpID != v.OpID || tb.Version != res.Version {
		t.Fatalf("shown set %+v %v", tb, err)
	}
	opEnv := r.plane.OpenOps().Ops[0]
	cur, err := decodeOpUnverified(opEnv)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := record.Signatures(cur.Args, bundle.PayloadType)
	if err != nil || len(sigs) != 2 || sigs[1].KeyID != "approver-a" {
		t.Fatalf("signatures %+v %v", sigs, err)
	}
	statementOf(t, r, cur.Args)
}

func TestApproveRefusesSelf(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "approver-a", false)
	_, err := r.approve(keys[0], res.Envelope)
	wantApprovalRefused(t, err, mgmtapi.ReasonApprovalMissing, approve.DetailSelf)
	if pv, _ := r.plane.PendingBundle(cell1); len(pv.Approvals) != 0 {
		t.Fatalf("a refused approval was kept: %+v", pv)
	}
	if v := r.wantApproved(keys[1], res.Envelope); !v.Served {
		t.Fatalf("another approver does not serve: %+v", v)
	}
}

func TestApproveRefusesBadSignatures(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	other := r.signPending(platformChange(), "gate-m10", false)
	_, err := r.plane.ApproveBundle(t.Context(), cell1, "approver-a", approvalOf(t, res.Envelope, keys[0]), false)
	wantApprovalRefused(t, err, mgmtapi.ReasonApprovalMissing, approve.DetailSignature)
	_, err = r.plane.ApproveBundle(t.Context(), cell1, "approver-x", approvalOf(t, other.Envelope, keys[0]), false)
	wantApprovalRefused(t, err, mgmtapi.ReasonApprovalMissing, approve.DetailUnknown)
	_, err = r.plane.ApproveBundle(t.Context(), cell1, "mgmtd", approvalOf(t, other.Envelope, keys[0]), false)
	wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "id")
	_, err = r.plane.ApproveBundle(t.Context(), "dev-cp", "approver-a", make([]byte, 64), false)
	wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "no_pending")
}

func TestApproveWrongRoleDoesNotServe(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	v := r.wantApproved(keys[2], res.Envelope)
	if v.Served || !slices.Equal(v.Approvals, []string{"approver-c"}) || r.servedOps() != 0 {
		t.Fatalf("an app approver served a platform change: %+v", v)
	}
	// The same approval again changes nothing.
	if again := r.wantApproved(keys[2], res.Envelope); again.Served || len(again.Approvals) != 1 {
		t.Fatalf("repeat %+v", again)
	}
	_, err := r.plane.ServeBundle(t.Context(), cell1, false, nil)
	wantApprovalRefused(t, err, mgmtapi.ReasonApprovalMissing, approve.DetailRole)
	if v := r.wantApproved(keys[0], res.Envelope); !v.Served || r.servedOps() != 1 {
		t.Fatalf("a platform approver does not serve: %+v", v)
	}
	// With no applied set the base is empty, and even an app change needs a platform approver.
	r2, keys2 := approvalRig(t, false)
	res2 := r2.signPending(appChange(), "gate-m10", false)
	if v := r2.wantApproved(keys2[2], res2.Envelope); v.Served {
		t.Fatalf("an empty base served on an app approval: %+v", v)
	}
	if v := r2.wantApproved(keys2[0], res2.Envelope); !v.Served {
		t.Fatalf("a platform approver does not serve: %+v", v)
	}
}

func TestApproveAppOnlyAnyRole(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(appChange(), "gate-m10", false)
	if pv, _ := r.plane.PendingBundle(cell1); !slices.Equal(pv.Changed, []string{"apps-sample"}) {
		t.Fatalf("changed %v", pv.Changed)
	}
	if v := r.wantApproved(keys[2], res.Envelope); !v.Served {
		t.Fatalf("an app approver does not serve an app change: %+v", v)
	}
}

// A platform component whose wave or ignoreDifferences changes under the same digest needs a platform
// approver, and the pending view lists it as changed.
func TestApprovePlatformSpecChangeNeedsPlatform(t *testing.T) {
	for name, f := range map[string]func(*bundle.Component){
		"wave": func(c *bundle.Component) { c.Wave++ },
		"ignore": func(c *bundle.Component) {
			c.IgnoreDifferences = json.RawMessage(`[{"group":"","kind":"ConfigMap","name":"x","namespace":"argocd","jsonPointers":["/data"]}]`)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, keys := approvalRig(t, true)
			cs := cellComps()
			for i := range cs {
				if cs[i].Name == "argocd" {
					f(&cs[i])
				}
			}
			res := r.signPending(cs, "gate-m10", false)
			if pv, _ := r.plane.PendingBundle(cell1); !slices.Equal(pv.Changed, []string{"argocd"}) {
				t.Fatalf("changed %v", pv.Changed)
			}
			if v := r.wantApproved(keys[2], res.Envelope); v.Served {
				t.Fatalf("an app approver served a platform spec change: %+v", v)
			}
			if v := r.wantApproved(keys[0], res.Envelope); !v.Served {
				t.Fatalf("a platform approver does not serve: %+v", v)
			}
		})
	}
}

func TestApproveRefusesFourth(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	for _, id := range []string{"x-1", "x-2", "x-3"} {
		v, err := r.plane.ApproveBundle(t.Context(), cell1, id, make([]byte, 64), true)
		if err != nil || v.Served {
			t.Fatalf("no-check %s: %+v %v", id, v, err)
		}
	}
	_, err := r.approve(keys[0], res.Envelope)
	if ReasonOf(err) != mgmtapi.ReasonTooManyApprovals {
		t.Fatalf("fourth approval: %v", err)
	}
	if pv, _ := r.plane.PendingBundle(cell1); len(pv.Approvals) != 3 {
		t.Fatalf("approvals %v", pv.Approvals)
	}
}

func TestApproveNoCheckNeverServes(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "approver-a", false)
	// A self approval, an unknown approver and a bad signature attach.
	for _, c := range []struct {
		id  string
		sig []byte
	}{{"approver-a", approvalOf(t, res.Envelope, keys[0])}, {"approver-z", make([]byte, 64)}} {
		v, err := r.plane.ApproveBundle(t.Context(), cell1, c.id, c.sig, true)
		if err != nil || v.Served || r.servedOps() != 0 {
			t.Fatalf("no-check %s: %+v %v", c.id, v, err)
		}
	}
	// A valid approval of an approver does not serve through no-check either.
	v, err := r.plane.ApproveBundle(t.Context(), cell1, "approver-b", approvalOf(t, res.Envelope, keys[1]), true)
	if err != nil || v.Served || r.servedOps() != 0 || len(v.Approvals) != 3 {
		t.Fatalf("valid no-check: %+v %v", v, err)
	}
	if _, err := r.plane.ServeBundle(t.Context(), cell1, false, nil); err != nil {
		t.Fatalf("the policy serves the valid approval among the attached ones: %v", err)
	}
	// With only invalid approvals attached the policy refuses, and force serves.
	r2, keys2 := approvalRig(t, true)
	res2 := r2.signPending(platformChange(), "approver-a", false)
	if _, err := r2.plane.ApproveBundle(t.Context(), cell1, "approver-a", approvalOf(t, res2.Envelope, keys2[0]), true); err != nil {
		t.Fatal(err)
	}
	_, err = r2.plane.ServeBundle(t.Context(), cell1, false, nil)
	wantApprovalRefused(t, err, mgmtapi.ReasonApprovalMissing, approve.DetailSelf)
	if _, err := r2.plane.ServeBundle(t.Context(), cell1, true, nil); err != nil {
		t.Fatalf("force: %v", err)
	}
}

func TestServeForce(t *testing.T) {
	r, _ := approvalRig(t, true)
	_, err := r.plane.ServeBundle(t.Context(), cell1, true, nil)
	wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "no_pending")
	res := r.signPending(platformChange(), "gate-m10", false)
	_, err = r.plane.ServeBundle(t.Context(), cell1, false, nil)
	wantApprovalRefused(t, err, mgmtapi.ReasonApprovalMissing, approve.DetailNone)
	if r.servedOps() != 0 {
		t.Fatal("a refused serve made an operation")
	}
	out, err := r.plane.ServeBundle(t.Context(), cell1, true, nil)
	if err != nil || out.OpID == "" || out.Pending || r.servedOps() != 1 || out.Version != res.Version {
		t.Fatalf("force: %+v %v", out, err)
	}
	if _, err := r.plane.PendingBundle(cell1); err != ErrBundleUnknown {
		t.Fatal("the forced set is still pending")
	}
}

func TestApproveKeepsPendingWhileOpen(t *testing.T) {
	r, keys := approvalRig(t, true)
	first := r.signPending(platformChange(), "gate-m10", false)
	v := r.wantApproved(keys[0], first.Envelope)
	want(t, r.one(r.resultItem(r.bundleResult(v.OpID, op.OutcomeApplied), r.signers[cell1])), mgmtapi.OutcomeAccepted, "", "")
	second := r.signPending(appChange(), "gate-m10", false)
	// A replay opens an operation after the second set was signed.
	if _, err := r.plane.ServeBundle(t.Context(), cell1, false, v.Envelope); err != nil {
		t.Fatal(err)
	}
	if got := r.wantApproved(keys[0], second.Envelope); got.Served || r.servedOps() != 1 {
		t.Fatalf("a set was served beside an open operation: %+v", got)
	}
	if _, err := r.plane.ServeBundle(t.Context(), cell1, false, nil); ReasonOf(err) != mgmtapi.ReasonBundleOpen {
		t.Fatalf("serve while open: %v", err)
	}
	if pv, err := r.plane.PendingBundle(cell1); err != nil || len(pv.Approvals) != 1 {
		t.Fatalf("the set did not stay pending: %+v %v", pv, err)
	}
	// An open operation also refuses a new set.
	if _, err := r.plane.SignBundle(t.Context(), cell1, appChange(), 0, true, "gate-m10", false); ReasonOf(err) != mgmtapi.ReasonBundleOpen {
		t.Fatalf("sign while open: %v", err)
	}
}

func TestServeEnvelopeReplay(t *testing.T) {
	r, keys := approvalRig(t, true)
	s1 := r.signPending(platformChange(), "gate-m10", false)
	v := r.wantApproved(keys[0], s1.Envelope)
	want(t, r.one(r.resultItem(r.bundleResult(v.OpID, op.OutcomeApplied), r.signers[cell1])), mgmtapi.OutcomeAccepted, "", "")
	s2 := r.signPending(appChange(), "gate-m10", true)
	replay, err := r.plane.ServeBundle(t.Context(), cell1, false, v.Envelope)
	if err != nil || replay.OpID == "" || replay.OpID == v.OpID || replay.Version != s1.Version {
		t.Fatalf("replay %+v %v", replay, err)
	}
	if got := r.bundleOf(cell1); got.Counter != 3 || got.Pending == nil || got.Pending.Version != s2.Version {
		t.Fatalf("state counter %d pending %+v", got.Counter, got.Pending)
	}
	cur, _ := decodeOpUnverified(r.plane.OpenOps().Ops[0])
	if _, sigs, _ := record.Signatures(cur.Args, bundle.PayloadType); len(sigs) != 2 {
		t.Fatalf("the replayed attestation lost its approval: %+v", sigs)
	}
	// An open operation refuses another one.
	if _, err := r.plane.ServeBundle(t.Context(), cell1, false, v.Envelope); ReasonOf(err) != mgmtapi.ReasonBundleOpen {
		t.Fatalf("second replay: %v", err)
	}
	// An attestation under another key, or for another target, is refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	foreign, err := resignAttestation(v.Envelope, other)
	if err != nil {
		t.Fatal(err)
	}
	for name, env := range map[string][]byte{"foreign key": foreign, "garbage": []byte(`{"x":1}`)} {
		if _, err := r.plane.ServeBundle(t.Context(), cell1, false, env); ReasonOf(err) != mgmtapi.ReasonPayloadInvalid {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if _, err := r.plane.ServeBundle(t.Context(), cell1, true, v.Envelope); ReasonOf(err) != mgmtapi.ReasonPayloadInvalid {
		t.Fatalf("force with an envelope: %v", err)
	}
	cp, err := r.plane.SignBundle(t.Context(), cpTarget, cpComps(), 0, false, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.plane.ServeBundle(t.Context(), cell1, false, cp.Envelope); ReasonOf(err) != mgmtapi.ReasonPayloadInvalid {
		t.Fatalf("other target: %v", err)
	}
}

func TestNewSignReplacesPending(t *testing.T) {
	r, keys := approvalRig(t, true)
	first := r.signPending(platformChange(), "gate-m10", false)
	if _, err := r.plane.ApproveBundle(t.Context(), cell1, "approver-c", approvalOf(t, first.Envelope, keys[2]), true); err != nil {
		t.Fatal(err)
	}
	second := r.signPending(platformChange(), "gate-m10", false)
	pv, err := r.plane.PendingBundle(cell1)
	if err != nil || pv.Version != second.Version || pv.Version.Counter != first.Version.Counter+1 || len(pv.Approvals) != 0 {
		t.Fatalf("pending %+v %v", pv, err)
	}
	// An approval of the replaced set does not verify against the new one.
	_, err = r.approve(keys[0], first.Envelope)
	wantApprovalRefused(t, err, mgmtapi.ReasonApprovalMissing, approve.DetailSignature)
}

func TestRaiseFloor(t *testing.T) {
	r, _ := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", true)
	if st := statementOf(t, r, res.Envelope); st.Predicate.Floor != res.Version || res.Version == (bundle.Version{}) {
		t.Fatalf("floor %+v, version %+v", st.Predicate.Floor, res.Version)
	}
	if pv, _ := r.plane.PendingBundle(cell1); pv.Floor != res.Version {
		t.Fatalf("pending floor %+v", pv.Floor)
	}
	next := r.signPending(platformChange(), "gate-m10", false)
	if st := statementOf(t, r, next.Envelope); st.Predicate.Floor != (bundle.Version{}) {
		t.Fatalf("floor with no request: %+v", st.Predicate.Floor)
	}
}

func TestResignKeepsApprovals(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	r.wantApproved(keys[0], res.Envelope)
	if _, err := r.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	cur, err := decodeOpUnverified(r.plane.OpenOps().Ops[0])
	if err != nil {
		t.Fatal(err)
	}
	body, sigs, err := record.Signatures(cur.Args, bundle.PayloadType)
	if err != nil || len(sigs) != 2 {
		t.Fatalf("signatures after the rotation %+v %v", sigs, err)
	}
	if sigs[0].KeyID != "" || sigs[1].KeyID != "approver-a" {
		t.Fatalf("keyids %+v", sigs)
	}
	if !record.VerifySignature(bundle.PayloadType, body, sigs[1], keys[0].pub) {
		t.Fatal("the approval does not verify after the rotation")
	}
	st := statementOf(t, r, cur.Args)
	if st.Predicate.Version != res.Version {
		t.Fatalf("version %+v", st.Predicate.Version)
	}
}

func TestPendingAfterRotationIsStale(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	if _, err := r.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	_, err := r.approve(keys[0], res.Envelope)
	wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "stale")
	if r.servedOps() != 0 {
		t.Fatal("a set that the new key does not sign was served")
	}
	_, err = r.plane.ServeBundle(t.Context(), cell1, true, nil)
	wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "stale")
}

func TestCosignBundleMgmtOnly(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	r.wantApproved(keys[0], res.Envelope)
	cos, err := r.plane.BundleCosign(cell1)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string]json.RawMessage{"cosign": cos.SigstoreBundle, "pending result": res.SigstoreBundle} {
		var sb struct {
			DSSE struct {
				Signatures []struct {
					KeyID string `json:"keyid"`
				} `json:"signatures"`
			} `json:"dsseEnvelope"`
		}
		if err := json.Unmarshal(raw, &sb); err != nil || len(sb.DSSE.Signatures) != 1 || sb.DSSE.Signatures[0].KeyID != "" {
			t.Fatalf("%s bundle %s %v", name, raw, err)
		}
	}
	_, sigs, _ := record.Signatures(cos.Envelope, bundle.PayloadType)
	if len(sigs) != 2 {
		t.Fatalf("the envelope of the answer lost its approval: %d", len(sigs))
	}
	if _, err := sigstoreBundle(cos.Envelope, fingerprint(r.plane.PublicKey())); err != nil {
		t.Fatal(err)
	}
}

func TestServeEnvelopeRefusesDevCp(t *testing.T) {
	r, _ := approvalRig(t, false)
	cp, err := r.plane.SignBundle(t.Context(), cpTarget, cpComps(), 0, false, "", false)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.plane.ServeBundle(t.Context(), cpTarget, false, cp.Envelope)
	wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "target")
	if len(r.plane.OpenOps().PlaneBundle) != 0 {
		t.Fatal("a replay served the control plane")
	}
}

func TestApproveRefusesUnboundCell(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	if err := r.plane.commit(func(t *txn) error {
		delete(t.st.Cells, cell1)
		t.dirty = true
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	_, err := r.approve(keys[0], res.Envelope)
	if ReasonOf(err) != mgmtapi.ReasonNotBound {
		t.Fatalf("approve: %v", err)
	}
	if _, err := r.plane.ServeBundle(t.Context(), cell1, false, nil); ReasonOf(err) != mgmtapi.ReasonNotBound {
		t.Fatalf("serve: %v", err)
	}
}

func TestApproveBadNoCheckDoesNotBlock(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	if _, err := r.plane.ApproveBundle(t.Context(), cell1, "approver-a", make([]byte, 64), true); err != nil {
		t.Fatal(err)
	}
	v := r.wantApproved(keys[0], res.Envelope)
	if !v.Served || len(v.Approvals) != 1 {
		t.Fatalf("a valid approval after a bad one: %+v", v)
	}
	// A signature of the wrong size is refused in both modes.
	r2, _ := approvalRig(t, true)
	r2.signPending(platformChange(), "gate-m10", false)
	for _, noCheck := range []bool{false, true} {
		_, err := r2.plane.ApproveBundle(t.Context(), cell1, "approver-a", make([]byte, 65), noCheck)
		wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "signature")
		_, err = r2.plane.ApproveBundle(t.Context(), cell1, "approver-a", nil, noCheck)
		wantApprovalRefused(t, err, mgmtapi.ReasonPayloadInvalid, "signature")
	}
}

func TestApproveAnswersWaiting(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	if v := r.wantApproved(keys[2], res.Envelope); v.Waiting != approve.DetailRole {
		t.Fatalf("waiting %q", v.Waiting)
	}
	r2, keys2 := approvalRig(t, true)
	first := r2.signPending(platformChange(), "gate-m10", false)
	v := r2.wantApproved(keys2[0], first.Envelope)
	want(t, r2.one(r2.resultItem(r2.bundleResult(v.OpID, op.OutcomeApplied), r2.signers[cell1])), mgmtapi.OutcomeAccepted, "", "")
	second := r2.signPending(appChange(), "gate-m10", false)
	if _, err := r2.plane.ServeBundle(t.Context(), cell1, false, v.Envelope); err != nil {
		t.Fatal(err)
	}
	if got := r2.wantApproved(keys2[0], second.Envelope); got.Served || got.Waiting != mgmtapi.ReasonBundleOpen {
		t.Fatalf("waiting %+v", got)
	}
}

func TestClassBaseIsLastApplied(t *testing.T) {
	r, keys := approvalRig(t, true)
	res := r.signPending(platformChange(), "gate-m10", false)
	v := r.wantApproved(keys[0], res.Envelope)
	want(t, r.one(r.resultItem(r.bundleResult(v.OpID, op.OutcomeRefused), r.signers[cell1])), mgmtapi.OutcomeAccepted, "", "")
	// The refused set is not the base, so an app-only change from the applied set needs any role.
	next := r.signPending(appChange(), "gate-m10", false)
	if got := r.wantApproved(keys[2], next.Envelope); !got.Served {
		t.Fatalf("the base moved to a set that did not apply: %+v", got)
	}
}
