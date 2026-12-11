package mgmt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

type apprKey struct {
	id   string
	role string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newApprKeys(t *testing.T) []apprKey {
	t.Helper()
	var out []apprKey
	for _, a := range []struct{ id, role string }{{"approver-a", approve.RolePlatform}, {"approver-b", approve.RolePlatform}, {"approver-c", approve.RoleApp}} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, apprKey{a.id, a.role, pub, priv})
	}
	return out
}

func dirOf(keys []apprKey, v approve.Version, prev string) approve.Directory {
	d := approve.Directory{Env: "dev", Version: v, PreviousSHA256: prev}
	for _, k := range keys {
		d.Approvers = append(d.Approvers, approve.Approver{ID: k.id, Roles: []string{k.role}, PublicKey: k.pub})
	}
	return d
}

// genesis returns a genesis envelope that every key signed.
func genesis(t *testing.T, keys []apprKey, signers ...apprKey) []byte {
	t.Helper()
	if len(signers) == 0 {
		signers = keys
	}
	env, err := approve.SignDirectory(dirOf(keys, approve.Version{Epoch: 1, Counter: 1}, ""), signers[0].id, signers[0].priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range signers[1:] {
		if env, err = record.AddSignature(env, approve.DirectoryPayloadType, s.id, s.priv); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func heldOf(t *testing.T, env []byte) approve.Held {
	t.Helper()
	h, _, err := approve.ParseDirectory(env)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// next returns the change of the held directory of the rig to version counter+1 with the key of
// extra added to it.
func (r *rig) nextDirectory(t *testing.T, keys []apprKey) approve.Directory {
	t.Helper()
	v, _ := r.plane.Approvers()
	h := heldOf(t, v.Envelope)
	return dirOf(keys, approve.Version{Epoch: h.Directory.Version.Epoch, Counter: h.Directory.Version.Counter + 1}, h.PayloadSHA256)
}

func (r *rig) initApprovers(t *testing.T, keys []apprKey) []byte {
	t.Helper()
	env := genesis(t, keys)
	if err := r.plane.InitApprovers(t.Context(), env); err != nil {
		t.Fatalf("InitApprovers: %v", err)
	}
	view, _ := r.plane.Approvers()
	return view.Envelope
}

func signedAs(t *testing.T, d approve.Directory, k apprKey) []byte {
	t.Helper()
	env, err := approve.SignDirectory(d, k.id, k.priv)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

// chainOf decodes the approvers field of a record: an array of directory envelopes, oldest first.
func chainOf(t *testing.T, raw json.RawMessage) []json.RawMessage {
	t.Helper()
	var chain []json.RawMessage
	if len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, &chain); err != nil {
		t.Fatalf("approvers field %s: %v", raw, err)
	}
	return chain
}

// lastOf returns the newest envelope of the chain of a record.
func lastOf(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	chain := chainOf(t, raw)
	if len(chain) == 0 {
		return nil
	}
	return chain[len(chain)-1]
}

func wantInvalid(t *testing.T, err error, detail string) {
	t.Helper()
	if reason, got := reasonDetail(err); reason != mgmtapi.ReasonApproversInvalid || got != detail {
		t.Fatalf("error %v: reason %q detail %q, want %s %q", err, reason, got, mgmtapi.ReasonApproversInvalid, detail)
	}
}

func TestInitApproversGenesis(t *testing.T) {
	r := boundRigTwo(t)
	before := r.plane.Status().Signed
	keys := newApprKeys(t)
	env := r.initApprovers(t, keys)
	view, ok := r.plane.Approvers()
	if !ok || view.Version != (approve.Version{Epoch: 1, Counter: 1}) || !bytes.Equal(heldPayload(t, view.Envelope), heldPayload(t, env)) || len(view.Approvers) != 3 {
		t.Fatalf("view %+v ok %v", view, ok)
	}
	if view.Approvers[2].ID != "approver-c" || view.Approvers[2].Roles[0] != approve.RoleApp {
		t.Fatalf("approvers %+v", view.Approvers)
	}
	if after := r.plane.Status(); after.Signed.Counter != before.Counter+1 || after.Approvers != view.Version {
		t.Fatalf("status %+v after %+v", after.Signed, before)
	}
	if n := r.logs.count("approvers_adopted"); n != 1 {
		t.Fatalf("approvers_adopted logged %d times", n)
	}
	// A cell takes the genesis from its pin, so the records carry no chain yet.
	for _, c := range []string{cell1, cell2} {
		if rec := r.verifyRecord(c); rec.Approvers != nil {
			t.Fatalf("record of %s carries %s after the genesis", c, rec.Approvers)
		}
	}
	r.restart(nil)
	if v2, ok := r.plane.Approvers(); !ok || !bytes.Equal(heldPayload(t, v2.Envelope), heldPayload(t, env)) {
		t.Fatal("the directory did not survive a restart")
	}
}

func TestInitApproversRefusesUnsigned(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	before := r.plane.Status().Seq
	wantInvalid(t, r.plane.InitApprovers(t.Context(), genesis(t, keys, keys[0], keys[1])), approve.DetailSigners)
	other := dirOf(keys, approve.Version{Epoch: 1, Counter: 1}, "")
	other.Env = "prod"
	env, _ := approve.SignDirectory(other, keys[0].id, keys[0].priv)
	wantInvalid(t, r.plane.InitApprovers(t.Context(), env), approve.DetailEnv)
	wantInvalid(t, r.plane.InitApprovers(t.Context(), []byte("{}")), approve.DetailDecode)
	// A genesis lists at most three approvers, even when each one signed.
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	four := append(newApprKeys(t), apprKey{"approver-d", approve.RoleApp, pub, priv})
	wantInvalid(t, r.plane.InitApprovers(t.Context(), genesis(t, four)), approve.DetailSigners)
	if _, ok := r.plane.Approvers(); ok || r.plane.Status().Seq != before {
		t.Fatal("a refused genesis changed the state")
	}
}

func TestInitApproversExists(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	seq := r.plane.Status().Seq
	err := r.plane.InitApprovers(t.Context(), genesis(t, keys))
	if reason, _ := reasonDetail(err); reason != mgmtapi.ReasonApproversExist {
		t.Fatalf("error %v", err)
	}
	if r.plane.Status().Seq != seq {
		t.Fatal("a refused init changed the state")
	}
}

func TestProposeHoldsPending(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	env := r.initApprovers(t, keys)
	signed := r.plane.Status().Signed
	next := r.nextDirectory(t, keys[:2])
	view, err := r.plane.ProposeApprovers(t.Context(), next, false)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(view.Envelope, env) || view.Version.Counter != 1 || len(view.Pending) == 0 {
		t.Fatalf("view %+v", view)
	}
	_, sigs, err := record.Signatures(view.Pending, approve.DirectoryPayloadType)
	if err != nil || len(sigs) != 1 || sigs[0].KeyID != approve.KeyIDMgmt {
		t.Fatalf("pending signatures %+v %v", sigs, err)
	}
	if h := heldOf(t, view.Pending); h.Directory.Version.Counter != 2 {
		t.Fatalf("pending version %v", h.Directory.Version)
	}
	st := r.plane.Status()
	if st.Signed != signed || st.Approvers.Counter != 1 || st.PendingApprovers.Counter != 2 {
		t.Fatalf("status signed %v approvers %v pending %v", st.Signed, st.Approvers, st.PendingApprovers)
	}
	// A new proposal replaces the pending one.
	again := next
	again.Approvers = keysToApprovers(keys)
	view2, err := r.plane.ProposeApprovers(t.Context(), again, false)
	if err != nil || bytes.Equal(view2.Pending, view.Pending) || heldOf(t, view2.Pending).Directory.Approvers[2].ID != "approver-c" {
		t.Fatalf("second proposal: %v", err)
	}
}

func TestProposeRefusals(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	_, err := r.plane.ProposeApprovers(t.Context(), dirOf(keys, approve.Version{Epoch: 1, Counter: 2}, ""), false)
	wantInvalid(t, err, detailNoDirectory)
	r.initApprovers(t, keys)
	good := r.nextDirectory(t, keys)
	for name, tc := range map[string]struct {
		mod    func(*approve.Directory)
		detail string
	}{
		"skip":     {func(d *approve.Directory) { d.Version.Counter++ }, approve.DetailVersion},
		"epoch":    {func(d *approve.Directory) { d.Version.Epoch++ }, approve.DetailVersion},
		"previous": {func(d *approve.Directory) { d.PreviousSHA256 = strings.Repeat("0", 64) }, approve.DetailPrevious},
		"env":      {func(d *approve.Directory) { d.Env = "prod" }, approve.DetailEnv},
		"one":      {func(d *approve.Directory) { d.Approvers = d.Approvers[:1] }, approve.DetailDecode},
	} {
		d := good
		d.Approvers = append([]approve.Approver(nil), good.Approvers...)
		tc.mod(&d)
		_, err := r.plane.ProposeApprovers(t.Context(), d, false)
		if reason, detail := reasonDetail(err); reason != mgmtapi.ReasonApproversInvalid || detail != tc.detail {
			t.Errorf("%s: %v (%s %s)", name, err, reason, detail)
		}
	}
}

func TestApproveDirectoryNeedsTwo(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	next := r.nextDirectory(t, keys[:2])
	if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
		t.Fatal(err)
	}
	signed := r.plane.Status().Signed
	view, err := r.plane.ApproveDirectory(t.Context(), "approver-a", signedAs(t, next, keys[0]))
	if err != nil {
		t.Fatal(err)
	}
	if view.Version.Counter != 1 || len(view.Pending) == 0 || r.plane.Status().Signed != signed {
		t.Fatalf("adopted after one approver: %+v", view.Version)
	}
	// The same approver again changes nothing.
	if _, err := r.plane.ApproveDirectory(t.Context(), "approver-a", signedAs(t, next, keys[0])); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.plane.Approvers(); v.Version.Counter != 1 {
		t.Fatal("one approver twice adopted the directory")
	}
	view, err = r.plane.ApproveDirectory(t.Context(), "approver-b", signedAs(t, next, keys[1]))
	if err != nil {
		t.Fatal(err)
	}
	if view.Version.Counter != 2 || len(view.Pending) != 0 || len(view.Approvers) != 2 {
		t.Fatalf("view %+v", view)
	}
	if got := r.plane.Status().Signed; got.Counter != signed.Counter+1 {
		t.Fatalf("signed %v after %v", got, signed)
	}
	for _, c := range []string{cell1, cell2} {
		if rec := r.verifyRecord(c); !bytes.Equal(lastOf(t, rec.Approvers), view.Envelope) || len(chainOf(t, rec.Approvers)) != 1 {
			t.Fatalf("record of %s holds %s", c, rec.Approvers)
		}
	}
	if n := r.logs.count("approvers_adopted"); n != 2 {
		t.Fatalf("approvers_adopted logged %d times", n)
	}
}

func TestApproveDirectoryUnknownApprover(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	next := r.nextDirectory(t, keys[:2])
	if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
		t.Fatal(err)
	}
	stranger := apprKey{id: "approver-z", role: approve.RolePlatform}
	stranger.pub, stranger.priv, _ = ed25519.GenerateKey(rand.Reader)
	_, err := r.plane.ApproveDirectory(t.Context(), "approver-z", signedAs(t, next, stranger))
	wantInvalid(t, err, detailUnknown)
	// The held directory decides who approves, not the proposal.
	short := keys[:2]
	r2 := newRig(t)
	r2.initApprovers(t, short)
	n2 := r2.nextDirectory(t, keys)
	if _, err := r2.plane.ProposeApprovers(t.Context(), n2, false); err != nil {
		t.Fatal(err)
	}
	_, err = r2.plane.ApproveDirectory(t.Context(), "approver-c", signedAs(t, n2, keys[2]))
	wantInvalid(t, err, detailUnknown)
	// A signature of another key under the ID, and a signature over another payload.
	_, err = r.plane.ApproveDirectory(t.Context(), "approver-a", signedAs(t, next, keys[1]))
	wantInvalid(t, err, detailSignature)
	other := next
	other.Approvers = append([]approve.Approver(nil), next.Approvers...)
	other.Approvers[0].Roles = []string{approve.RoleApp}
	_, err = r.plane.ApproveDirectory(t.Context(), "approver-a", signedAs(t, other, keys[0]))
	wantInvalid(t, err, detailPayload)
	_, err = r.plane.ApproveDirectory(t.Context(), "approver-a", []byte("{}"))
	wantInvalid(t, err, approve.DetailDecode)
	if v, _ := r.plane.Approvers(); v.Version.Counter != 1 {
		t.Fatal("a refused approval changed the directory")
	}
}

func TestApproveNeedsPending(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	next := r.nextDirectory(t, keys[:2])
	_, err := r.plane.ApproveDirectory(t.Context(), "approver-a", signedAs(t, next, keys[0]))
	wantInvalid(t, err, detailNoPending)
	r2 := newRig(t)
	_, err = r2.plane.ApproveDirectory(t.Context(), "approver-a", signedAs(t, next, keys[0]))
	wantInvalid(t, err, detailNoDirectory)
}

func TestProposeForceAdopts(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	next := r.nextDirectory(t, keys[:2])
	view, err := r.plane.ProposeApprovers(t.Context(), next, true)
	if err != nil {
		t.Fatal(err)
	}
	if view.Version.Counter != 2 || len(view.Pending) != 0 {
		t.Fatalf("view %+v", view)
	}
	// Only the plane signed it, so a cell that holds the old directory refuses it.
	old := genesis(t, keys)
	held := heldOf(t, old)
	_, _, err = approve.Adopt(&held, view.Envelope, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{r.plane.PublicKey()}})
	if approve.RefusalDetail(err) != approve.DetailSigners {
		t.Fatalf("a cell adopts the forced directory: %v", err)
	}
	// The record carries the forced envelope as its last link, so each cell sees it and refuses it.
	rec := r.verifyRecord(cell1)
	chain := chainOf(t, rec.Approvers)
	if len(chain) != 1 || !bytes.Equal(chain[0], view.Envelope) {
		t.Fatalf("the record carries %s after a force", rec.Approvers)
	}
	_, _, err = approve.AdoptChain(&held, [][]byte{chain[0]}, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{r.plane.PublicKey()}})
	if approve.RefusalDetail(err) != approve.DetailSigners {
		t.Fatalf("a cell adopts the chain with the forced link: %v", err)
	}
	if a := r.plane.snap.Load().st.Approvers; a.Prior == nil || a.Prior.Version.Counter != 1 {
		t.Fatalf("prior %+v", a.Prior)
	}
}

func TestRestoreApprovers(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	env := genesis(t, keys)
	if err := r.plane.RestoreApprovers(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if v, ok := r.plane.Approvers(); !ok || !bytes.Equal(heldPayload(t, v.Envelope), heldPayload(t, env)) {
		t.Fatal("restore did not adopt")
	}
	seq := r.plane.Status().Seq
	if err := r.plane.RestoreApprovers(t.Context(), env); err != nil || r.plane.Status().Seq != seq {
		t.Fatalf("the same directory changed the state: %v", err)
	}
	// A higher version needs no chain.
	up := dirOf(keys[:2], approve.Version{Epoch: 1, Counter: 5}, strings.Repeat("a", 64))
	upEnv, _ := approve.SignDirectory(up, "mgmtd", r.plane.key)
	if err := r.plane.RestoreApprovers(t.Context(), upEnv); err != nil {
		t.Fatal(err)
	}
	if got := r.plane.Status().Approvers; got.Counter != 5 {
		t.Fatalf("version %v", got)
	}
	// Below the held version, another payload at it, a foreign env and a malformed body.
	wantInvalid(t, r.plane.RestoreApprovers(t.Context(), env), approve.DetailVersion)
	up.Approvers = keysToApprovers(keys)
	conflict, _ := approve.SignDirectory(up, "mgmtd", r.plane.key)
	wantInvalid(t, r.plane.RestoreApprovers(t.Context(), conflict), approve.DetailConflict)
	foreign := dirOf(keys, approve.Version{Epoch: 1, Counter: 9}, "")
	foreign.Env = "prod"
	fenv, _ := approve.SignDirectory(foreign, "mgmtd", r.plane.key)
	wantInvalid(t, r.plane.RestoreApprovers(t.Context(), fenv), approve.DetailEnv)
	wantInvalid(t, r.plane.RestoreApprovers(t.Context(), []byte("x")), approve.DetailDecode)
}

func keysToApprovers(keys []apprKey) []approve.Approver {
	return dirOf(keys, approve.Version{}, "").Approvers
}

// force changes the held directory to the next version at once.
func (r *rig) force(t *testing.T, keys []apprKey) []byte {
	t.Helper()
	view, err := r.plane.ProposeApprovers(t.Context(), r.nextDirectory(t, keys), true)
	if err != nil {
		t.Fatal(err)
	}
	return view.Envelope
}

// change adopts the next version through a proposal and two approvals, and returns its envelope.
func (r *rig) change(t *testing.T, keys []apprKey) []byte {
	t.Helper()
	next := r.nextDirectory(t, keys)
	if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
		t.Fatal(err)
	}
	var view mgmtapi.ApproversView
	var err error
	for i := range 2 {
		if view, err = r.plane.ApproveDirectory(t.Context(), keys[i].id, signedAs(t, next, keys[i])); err != nil {
			t.Fatal(err)
		}
	}
	return view.Envelope
}

func TestRecordsCarryDirectory(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	v2 := r.change(t, keys[:2])
	v3 := r.change(t, keys[:2])
	check := func(when string, want ...[]byte) {
		t.Helper()
		for _, c := range []string{cell1, cell2} {
			chain := chainOf(t, r.verifyRecord(c).Approvers)
			if len(chain) != len(want) {
				t.Fatalf("%s: record of %s holds %d envelopes, want %d", when, c, len(chain), len(want))
			}
			for i := range want {
				if !bytes.Equal(chain[i], want[i]) {
					t.Fatalf("%s: record of %s, envelope %d differs", when, c, i)
				}
			}
		}
	}
	check("adoption", v2, v3)
	// A revoke signs one cell, and it keeps the chain.
	if _, err := r.plane.Revoke(t.Context(), cell1); err != nil {
		t.Fatal(err)
	}
	check("revoke", v2, v3)
	// A key rotation re-signs every record and keeps the chain.
	if _, err := r.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	// The rotation signs the links again with the new key, so the payloads stay and the bytes change.
	for _, c := range []string{cell1, cell2} {
		chain := chainOf(t, r.verifyRecord(c).Approvers)
		if len(chain) != 2 || !bytes.Equal(heldPayload(t, chain[0]), heldPayload(t, v2)) || !bytes.Equal(heldPayload(t, chain[1]), heldPayload(t, v3)) {
			t.Fatalf("rotation changed the chain of %s", c)
		}
	}
	v2, v3 = lastLinks(t, r)
	r.restart(nil)
	check("restart", v2, v3)
}

func TestRecordChainKeepsLastEight(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	var all [][]byte
	for range 10 {
		all = append(all, r.change(t, keys))
	}
	chain := chainOf(t, r.verifyRecord(cell2).Approvers)
	if len(chain) != directoryChainLen {
		t.Fatalf("chain of %d envelopes", len(chain))
	}
	for i, e := range chain {
		if !bytes.Equal(e, all[len(all)-directoryChainLen+i]) {
			t.Fatalf("envelope %d is not the one of version %d", i, len(all)-directoryChainLen+i+2)
		}
	}
	if v := heldOf(t, chain[0]).Directory.Version; v.Counter != 4 {
		t.Fatalf("oldest version %v", v)
	}
}

func TestRecordChainFitsTheRecordLimit(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	for range 3 {
		r.change(t, keys)
	}
	full := len(r.plane.Records()[cell1])
	old := maxRecordBytes
	t.Cleanup(func() { maxRecordBytes = old })
	// A limit that holds two of the three envelopes drops the oldest.
	one := len(r.plane.snap.Load().st.Approvers.Chain[0])
	maxRecordBytes = full - one/2
	newest := r.change(t, keys)
	chain := chainOf(t, r.verifyRecord(cell1).Approvers)
	if raw := r.plane.Records()[cell1]; len(raw) > maxRecordBytes || len(chain) == 0 || len(chain) >= 4 || !bytes.Equal(chain[len(chain)-1], newest) {
		t.Fatalf("record of %d bytes (limit %d) holds %d envelopes", len(raw), maxRecordBytes, len(chain))
	}
	if r.logs.count("approvers_chain_trimmed") == 0 {
		t.Fatal("dropped links left no log line")
	}
	// A limit below one envelope refuses the change.
	maxRecordBytes = one / 2
	next := r.nextDirectory(t, keys)
	if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
		t.Fatal(err)
	}
	_, err := r.plane.ApproveDirectory(t.Context(), keys[0].id, signedAs(t, next, keys[0]))
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.plane.ApproveDirectory(t.Context(), keys[1].id, signedAs(t, next, keys[1]))
	if reason, detail := reasonDetail(err); reason != mgmtapi.ReasonKeysUntrusted || detail != "record_too_large" {
		t.Fatalf("error %v", err)
	}
}

func TestRecordWithFullDirectory(t *testing.T) {
	r := boundRigTwo(t)
	var keys []apprKey
	for i := range approve.MaxApprovers {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		keys = append(keys, apprKey{fmt.Sprintf("approver-%02d", i), approve.RolePlatform, pub, priv})
	}
	g, err := approve.SignDirectory(dirOf(keys, approve.Version{Epoch: 1, Counter: 1}, ""), approve.KeyIDMgmt, r.plane.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.plane.RestoreApprovers(t.Context(), g); err != nil {
		t.Fatalf("a directory of 16 approvers: %v", err)
	}
	var last []byte
	for range approve.MaxChain {
		last = r.change(t, keys)
	}
	raw := r.plane.Records()[cell1]
	if len(raw) >= maxRecordBytes {
		t.Fatalf("record of %d bytes, limit %d", len(raw), maxRecordBytes)
	}
	rec := r.verifyRecord(cell1)
	if chain := chainOf(t, rec.Approvers); len(chain) != approve.MaxChain || !bytes.Equal(lastOf(t, rec.Approvers), last) {
		t.Fatalf("record holds %d links", len(chain))
	}
	if r.logs.count("approvers_chain_trimmed") != 0 {
		t.Fatal("a record of full directories lost links")
	}
}

func TestNoDirectoryRecordsUnchanged(t *testing.T) {
	r := boundRigTwo(t)
	for _, c := range []string{cell1, cell2} {
		raw := r.plane.Records()[c]
		cell := r.verifyRecord(c)
		if cell.Approvers != nil || bytes.Contains(raw, []byte("approvers")) {
			t.Fatalf("record of %s names approvers", c)
		}
		_, payload, err := record.VerifyWithPayload(raw, []ed25519.PublicKey{r.plane.PublicKey()})
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(payload, []byte("approvers")) {
			t.Fatalf("payload of %s names approvers: %s", c, payload)
		}
		again, err := record.Sign(cell, r.plane.key)
		if err != nil || !bytes.Equal(again, raw) {
			t.Fatalf("the record of %s differs from the M9 encoding: %v", c, err)
		}
	}
	if s := r.plane.Status(); s.Approvers.Counter != 0 || cellStatus(s, cell1).Approvers.Counter != 0 {
		t.Fatalf("status shows approvers %+v", s.Approvers)
	}
	if b, _ := json.Marshal(r.plane.Status()); bytes.Contains(b, []byte("pendingApprovers")) || bytes.Contains(b, []byte(`"approvers"`)) {
		t.Fatal("status holds an approvers key without a directory")
	}
}

func TestStateWithoutApproversLoads(t *testing.T) {
	r := boundRigTwo(t)
	if bytes.Contains(r.stateBytes(), []byte("approvers")) {
		t.Fatal("a state without a directory holds an approvers key")
	}
	r.restart(nil)
	if _, ok := r.plane.Approvers(); ok {
		t.Fatal("a directory appeared")
	}
	r.initApprovers(t, newApprKeys(t))
	if !bytes.Contains(r.stateBytes(), []byte(`"approvers"`)) {
		t.Fatal("the state lacks the directory")
	}
}

func TestStatusShowsCellVersions(t *testing.T) {
	r, _ := boundRig(t, cell1, cell2)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	st := op.Status{Cell: cell1, Pod: "celld-0", PodUID: "pod-uid", Seq: 1, At: r.clk.Now(), Approvers: approve.Version{Epoch: 1, Counter: 1}}
	if out := r.one(r.item(cell1, "status", st, r.signers[cell1], nil)); out.Outcome != mgmtapi.OutcomeAccepted {
		t.Fatalf("outcome %+v", out)
	}
	s := r.plane.Status()
	if got := cellStatus(s, cell1).Approvers; got != (approve.Version{Epoch: 1, Counter: 1}) {
		t.Fatalf("cell1 version %v", got)
	}
	if got := cellStatus(s, cell2).Approvers; got != (approve.Version{}) {
		t.Fatalf("cell2 version %v", got)
	}
	if s.Approvers.Counter != 1 {
		t.Fatalf("plane version %v", s.Approvers)
	}
	// A later status without the field clears it.
	st.Seq, st.Approvers = 2, approve.Version{}
	r.one(r.item(cell1, "status", st, r.signers[cell1], nil))
	if got := cellStatus(r.plane.Status(), cell1).Approvers; got != (approve.Version{}) {
		t.Fatalf("stale version %v", got)
	}
}

func TestApproversVersionGauge(t *testing.T) {
	r, reader := boundRig(t)
	if got := collect(t, reader)["mgmtd.approvers.version/"]; got != 0 {
		t.Fatalf("gauge %d without a directory", got)
	}
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	next := r.nextDirectory(t, keys[:2])
	if _, err := r.plane.ProposeApprovers(t.Context(), next, true); err != nil {
		t.Fatal(err)
	}
	if got := collect(t, reader)["mgmtd.approvers.version/"]; got != 2 {
		t.Fatalf("gauge %d, want 2", got)
	}
}

func TestOnApproversCallback(t *testing.T) {
	var got [][]byte
	r := newRig(t)
	r.mod = func(c *Config) { c.OnApprovers = func(e []byte) { got = append(got, e) } }
	r.restart(nil)
	if len(got) != 0 {
		t.Fatal("the callback ran with no directory")
	}
	keys := newApprKeys(t)
	env := r.initApprovers(t, keys)
	if len(got) != 1 || !bytes.Equal(got[0], env) {
		t.Fatalf("callbacks %d", len(got))
	}
	r.restart(nil)
	if len(got) != 2 || !bytes.Equal(got[1], env) {
		t.Fatalf("no callback after a restart: %d", len(got))
	}
}

func TestKeyRotationDropsPendingProposal(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	next := r.nextDirectory(t, keys[:2])
	if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
		t.Fatal(err)
	}
	if _, err := r.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.plane.Approvers(); len(v.Pending) != 0 || v.Version.Counter != 1 {
		t.Fatalf("view %+v", v)
	}
	// A new proposal then adopts with the new key.
	if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
		t.Fatal(err)
	}
	for i := range 2 {
		if _, err := r.plane.ApproveDirectory(t.Context(), keys[i].id, signedAs(t, next, keys[i])); err != nil {
			t.Fatal(err)
		}
	}
	if v, _ := r.plane.Approvers(); v.Version.Counter != 2 {
		t.Fatalf("version %v", v.Version)
	}
}

func TestAdminApproversRoutes(t *testing.T) {
	r := boundRigTwo(t)
	h := NewAdminHandler(r.plane, nil)
	rec := adminDo(h, "GET", "/approvers", "")
	if rec.Code != 404 || decodeMap(t, rec)["reason"] != ReasonNoDirectory {
		t.Fatalf("get with no directory: %d %s", rec.Code, rec.Body)
	}
	keys := newApprKeys(t)
	env := genesis(t, keys)
	if rec := adminDo(h, "POST", "/approvers/init", string(genesis(t, keys, keys[0]))); rec.Code != 422 || decodeMap(t, rec)["reason"] != mgmtapi.ReasonApproversInvalid {
		t.Fatalf("init unsigned: %d %s", rec.Code, rec.Body)
	}
	rec = adminDo(h, "POST", "/approvers/init", string(env))
	if rec.Code != 200 {
		t.Fatalf("init: %d %s", rec.Code, rec.Body)
	}
	var view mgmtapi.ApproversView
	if err := record.DecodeStrict(bytes.TrimSpace(rec.Body.Bytes()), &view); err != nil || view.Version.Counter != 1 || len(view.Approvers) != 3 {
		t.Fatalf("view %+v %v", view, err)
	}
	if rec := adminDo(h, "POST", "/approvers/init", string(env)); rec.Code != 409 || decodeMap(t, rec)["reason"] != mgmtapi.ReasonApproversExist {
		t.Fatalf("init twice: %d %s", rec.Code, rec.Body)
	}
	next := r.nextDirectory(t, keys[:2])
	body, _ := json.Marshal(next)
	if rec := adminDo(h, "POST", "/approvers/propose", string(body)+" x"); rec.Code != 400 {
		t.Fatalf("propose trailing data: %d", rec.Code)
	}
	if rec := adminDo(h, "POST", "/approvers/propose?force=2", string(body)); rec.Code != 400 {
		t.Fatalf("propose force=2: %d", rec.Code)
	}
	if rec := adminDo(h, "POST", "/approvers/propose?other=1", string(body)); rec.Code != 400 {
		t.Fatalf("propose other query: %d", rec.Code)
	}
	if rec := adminDo(h, "POST", "/approvers/propose", string(body)); rec.Code != 200 {
		t.Fatalf("propose: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "POST", "/approvers/approve/approver-a", string(signedAs(t, next, keys[0]))); rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "POST", "/approvers/approve/approver-z", string(signedAs(t, next, keys[1]))); rec.Code != 422 || decodeMap(t, rec)["reason"] != mgmtapi.ReasonApproversInvalid {
		t.Fatalf("approve unknown: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "POST", "/approvers/approve/approver-b", string(signedAs(t, next, keys[1]))); rec.Code != 200 {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "GET", "/approvers", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"counter":2`) {
		t.Fatalf("get: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "POST", "/approvers/restore", string(env)); rec.Code != 422 {
		t.Fatalf("restore below: %d %s", rec.Code, rec.Body)
	}
	if rec := adminDo(h, "POST", "/approvers/restore", strings.Repeat("x", maxApproversBody+1)); rec.Code != 400 || decodeMap(t, rec)["reason"] != "body_too_large" {
		t.Fatalf("restore large: %d", rec.Code)
	}
}

func boundRigTwo(t *testing.T) *rig {
	t.Helper()
	r, _ := boundRig(t, cell1, cell2)
	return r
}

func TestInitApproversRefusesMgmtdKey(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	keys[0].priv = r.plane.key
	keys[0].pub = r.plane.key.Public().(ed25519.PublicKey)
	wantInvalid(t, r.plane.InitApprovers(t.Context(), genesis(t, keys)), approve.DetailSigners)
	wantInvalid(t, r.plane.RestoreApprovers(t.Context(), genesis(t, keys)), approve.DetailSigners)
	if _, ok := r.plane.Approvers(); ok {
		t.Fatal("a directory with the plane key was adopted")
	}
	// A change that lists the plane key or the staged key, forced or not.
	good := newApprKeys(t)
	r.initApprovers(t, good)
	staged, err := r.plane.StageKey(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for name, pub := range map[string]ed25519.PublicKey{"signing": keys[0].pub, "staged": staged} {
		bad := append([]apprKey(nil), good...)
		bad[2].pub = pub
		for _, force := range []bool{false, true} {
			_, err := r.plane.ProposeApprovers(t.Context(), r.nextDirectory(t, bad), force)
			if reason, detail := reasonDetail(err); reason != mgmtapi.ReasonApproversInvalid || detail != approve.DetailSigners {
				t.Errorf("%s key, force %v: %v", name, force, err)
			}
		}
		dir := dirOf(bad, approve.Version{Epoch: 1, Counter: 9}, "")
		env, _ := approve.SignDirectory(dir, approve.KeyIDMgmt, r.plane.key)
		wantInvalid(t, r.plane.RestoreApprovers(t.Context(), env), approve.DetailSigners)
	}
}

func TestRestoreUndoesForce(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	good := r.change(t, keys[:2])
	before := chainOf(t, r.verifyRecord(cell1).Approvers)
	stranger := apprKey{id: "approver-z", role: approve.RolePlatform}
	stranger.pub, stranger.priv, _ = ed25519.GenerateKey(rand.Reader)
	forced := r.force(t, []apprKey{keys[0], keys[1], stranger})
	if v := r.plane.Status().Approvers; v.Counter != 3 {
		t.Fatalf("held %v", v)
	}
	// While the force stands, the record chain is the chain before it plus the forced envelope. A cell
	// that holds the approved directory refuses it, and a cell behind it refuses the whole chain.
	genesisHeld := heldOf(t, genesis(t, keys))
	approvedHeld := heldOf(t, good)
	chain := chainOf(t, r.verifyRecord(cell2).Approvers)
	if len(chain) != len(before)+1 || !bytes.Equal(chain[len(chain)-1], forced) {
		t.Fatalf("chain after force: %d links", len(chain))
	}
	var links [][]byte
	for _, l := range chain {
		links = append(links, l)
	}
	for name, h := range map[string]approve.Held{"approved": approvedHeld, "genesis": genesisHeld} {
		_, _, err := approve.AdoptChain(&h, links, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{r.plane.PublicKey()}})
		if approve.RefusalDetail(err) != approve.DetailSigners {
			t.Fatalf("a cell at the %s directory takes the forced chain: %v", name, err)
		}
	}
	if err := r.plane.RestoreApprovers(t.Context(), good); err != nil {
		t.Fatalf("restore of the pre-force directory: %v", err)
	}
	v, _ := r.plane.Approvers()
	if v.Version.Counter != 2 || bytes.Equal(v.Envelope, forced) || !bytes.Equal(v.Envelope, good) {
		t.Fatalf("view %+v", v.Version)
	}
	if a := r.plane.snap.Load().st.Approvers; a.Prior != nil {
		t.Fatal("prior stays after the restore")
	}
	for _, c := range []string{cell1, cell2} {
		if got := chainOf(t, r.verifyRecord(c).Approvers); len(got) != len(before) {
			t.Fatalf("record of %s holds %d links", c, len(got))
		}
	}
	// The chain no longer carries the forced link, and a cell at the genesis follows it again.
	var after [][]byte
	for _, l := range chainOf(t, r.verifyRecord(cell1).Approvers) {
		after = append(after, l)
	}
	if got, _, err := approve.AdoptChain(&genesisHeld, after, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{r.plane.PublicKey()}}); err != nil || got.Directory.Version.Counter != 2 {
		t.Fatalf("a cell cannot follow the chain after the restore: %v", err)
	}
	// A following approved change adopts and extends the chain.
	next := r.change(t, keys[:2])
	if got := chainOf(t, r.verifyRecord(cell1).Approvers); len(got) != 2 || !bytes.Equal(got[1], next) {
		t.Fatalf("chain after the next change: %d links", len(got))
	}
	// Nothing to undo now: a lower directory is refused again.
	wantInvalid(t, r.plane.RestoreApprovers(t.Context(), good), approve.DetailVersion)
}

func TestProposeRefusedWhileForced(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	r.force(t, keys[:2])
	for _, force := range []bool{false, true} {
		_, err := r.plane.ProposeApprovers(t.Context(), r.nextDirectory(t, keys), force)
		wantInvalid(t, err, detailForced)
	}
	a := r.plane.snap.Load().st.Approvers
	if a.Prior == nil || a.Prior.Version.Counter != 1 || len(a.Pending) != 0 {
		t.Fatalf("state %+v", a)
	}
	// The restore of the prior directory clears the force, and proposals work again.
	if err := r.plane.RestoreApprovers(t.Context(), a.Prior.Envelope); err != nil {
		t.Fatal(err)
	}
	r.change(t, keys[:2])
}

func TestOnApproversPinsTheApprovedDirectory(t *testing.T) {
	var got [][]byte
	r := boundRigTwo(t)
	r.mod = func(c *Config) { c.OnApprovers = func(e []byte) { got = append(got, e) } }
	r.restart(nil)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	good := r.change(t, keys[:2])
	n := len(got)
	if n == 0 || !bytes.Equal(got[n-1], good) {
		t.Fatal("the callback missed the approved directory")
	}
	forced := r.force(t, keys)
	if len(got) != n+1 || !bytes.Equal(got[n], good) || bytes.Equal(got[n], forced) {
		t.Fatalf("a force reached the pin source: %d callbacks", len(got))
	}
	if v, _ := r.plane.Approvers(); !bytes.Equal(v.Envelope, forced) {
		t.Fatal("GET /approvers lost the held directory")
	}
	if err := r.plane.RestoreApprovers(t.Context(), good); err != nil {
		t.Fatal(err)
	}
	if len(got) != n+2 || !bytes.Equal(got[n+1], good) {
		t.Fatalf("callbacks after the restore: %d", len(got))
	}
	// A restart during a force hands out the approved directory too.
	r.force(t, keys)
	r.restart(nil)
	if last := got[len(got)-1]; !bytes.Equal(last, good) {
		t.Fatal("a restart during a force pins the forced directory")
	}
}

func TestChainAfterRotation(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	g := r.initApprovers(t, keys)
	r.change(t, keys[:2])
	r.change(t, keys)
	r.force(t, keys)
	oldPub := r.plane.PublicKey()
	if _, err := r.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	newPub := r.plane.PublicKey()
	var links [][]byte
	for _, l := range chainOf(t, r.verifyRecord(cell1).Approvers) {
		links = append(links, l)
	}
	held := heldOf(t, g)
	// The last link is the forced one, which a cell refuses; the links before it are approved.
	forcedLink := links[len(links)-1]
	links = links[:len(links)-1]
	if _, _, err := approve.AdoptChain(&held, [][]byte{forcedLink}, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{newPub}}); err == nil {
		t.Fatal("a cell takes the forced link")
	}
	got, _, err := approve.AdoptChain(&held, links, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{newPub}})
	if err != nil || got.Directory.Version.Counter != 3 {
		t.Fatalf("a lagging cell with only the new key: %v", err)
	}
	if _, _, err := approve.AdoptChain(&held, links, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{oldPub}}); err == nil {
		t.Fatal("the old key still verifies the chain")
	}
	// The approver signatures stay, and the held envelope and the prior directory carry the new key.
	a := r.plane.snap.Load().st.Approvers
	for name, env := range map[string][]byte{"held": a.Envelope, "prior": a.Prior.Envelope} {
		_, sigs, err := record.Signatures(env, approve.DirectoryPayloadType)
		if err != nil {
			t.Fatal(err)
		}
		mg := 0
		for _, s := range sigs {
			if s.KeyID == approve.KeyIDMgmt {
				mg++
				if !record.VerifySignature(approve.DirectoryPayloadType, heldPayload(t, env), s, newPub) {
					t.Errorf("%s: the mgmtd signature is not the new key", name)
				}
			}
		}
		if mg != 1 || name == "prior" && len(sigs) < 3 {
			t.Errorf("%s: %d mgmtd signatures among %d", name, mg, len(sigs))
		}
	}
	// A restore of the prior directory after the rotation still undoes the force.
	if err := r.plane.RestoreApprovers(t.Context(), a.Prior.Envelope); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.plane.Approvers(); v.Version.Counter != 3 || r.plane.snap.Load().st.Approvers.Prior != nil {
		t.Fatalf("version %v", v.Version)
	}
}

func lastLinks(t *testing.T, r *rig) ([]byte, []byte) {
	t.Helper()
	chain := chainOf(t, r.verifyRecord(cell1).Approvers)
	return chain[0], chain[1]
}

func heldPayload(t *testing.T, env []byte) []byte {
	t.Helper()
	body, _, err := record.Signatures(env, approve.DirectoryPayloadType)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func TestStatusShowsAdoptedAt(t *testing.T) {
	r := boundRigTwo(t)
	if !r.plane.Status().ApproversAdoptedAt.IsZero() {
		t.Fatal("adoptedAt with no directory")
	}
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	first := r.plane.Status().ApproversAdoptedAt
	if first.IsZero() || !first.Equal(r.clk.Now()) {
		t.Fatalf("adoptedAt %v, now %v", first, r.clk.Now())
	}
	r.clk.Advance(time.Hour)
	r.change(t, keys[:2])
	if got := r.plane.Status().ApproversAdoptedAt; !got.Equal(first.Add(time.Hour)) {
		t.Fatalf("adoptedAt %v after the change", got)
	}
	// A proposal that waits does not move it.
	r.clk.Advance(time.Hour)
	if _, err := r.plane.ProposeApprovers(t.Context(), r.nextDirectory(t, keys), false); err != nil {
		t.Fatal(err)
	}
	if got := r.plane.Status().ApproversAdoptedAt; !got.Equal(first.Add(time.Hour)) {
		t.Fatalf("adoptedAt %v moved by a proposal", got)
	}
	r.restart(nil)
	if got := r.plane.Status().ApproversAdoptedAt; !got.Equal(first.Add(time.Hour)) {
		t.Fatalf("adoptedAt %v after a restart", got)
	}
}

func TestRestoreOffChainStartsAChain(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	r.change(t, keys[:2])
	// The next version with another previous digest cannot extend the chain of the cells.
	off := dirOf(keys[:2], approve.Version{Epoch: 1, Counter: 3}, strings.Repeat("e", 64))
	env, err := approve.SignDirectory(off, approve.KeyIDMgmt, r.plane.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.plane.RestoreApprovers(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	if chain := chainOf(t, r.verifyRecord(cell1).Approvers); len(chain) != 1 {
		t.Fatalf("an off-chain directory extended the chain to %d links", len(chain))
	}
}

func TestAdoptedLogsHowItAdopted(t *testing.T) {
	r := boundRigTwo(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	r.force(t, keys[:2])
	if err := r.plane.RestoreApprovers(t.Context(), genesis(t, keys)); err != nil {
		t.Fatal(err)
	}
	logs := r.logs.buf.String()
	for _, want := range []string{`"forced":true,"restored":false`, `"forced":false,"restored":true`, `"forced":false,"restored":false`} {
		if !strings.Contains(logs, want) {
			t.Errorf("no approvers_adopted line with %s", want)
		}
	}
}

// mgmtSigned reports whether the envelope has one signature of mgmtd that verifies under pub, and
// whether every other signature is still there.
func mgmtSigned(t *testing.T, env []byte, pub ed25519.PublicKey) bool {
	t.Helper()
	body, sigs, err := record.Signatures(env, approve.DirectoryPayloadType)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, s := range sigs {
		if s.KeyID == approve.KeyIDMgmt && record.VerifySignature(approve.DirectoryPayloadType, body, s, pub) {
			n++
		}
	}
	return n == 1
}

func TestGenesisCarriesMgmtSignature(t *testing.T) {
	r := boundRigTwo(t)
	var got [][]byte
	r.mod = func(c *Config) { c.OnApprovers = func(e []byte) { got = append(got, e) } }
	r.restart(nil)
	keys := newApprKeys(t)
	in := genesis(t, keys)
	if err := r.plane.InitApprovers(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	view, _ := r.plane.Approvers()
	if !mgmtSigned(t, view.Envelope, r.plane.PublicKey()) {
		t.Fatal("the held genesis has no signature of mgmtd")
	}
	if len(got) != 1 || !bytes.Equal(got[0], view.Envelope) {
		t.Fatal("the pin source did not get the signed genesis")
	}
	_, sigs, _ := record.Signatures(view.Envelope, approve.DirectoryPayloadType)
	if len(sigs) != 4 {
		t.Fatalf("%d signatures, want the 3 approvers and mgmtd", len(sigs))
	}
	// Cells take it as a pin and follow the chain from it.
	pin, err := approve.TrustPin(view.Envelope, "dev")
	if err != nil {
		t.Fatal(err)
	}
	r.change(t, keys[:2])
	var links [][]byte
	for _, l := range chainOf(t, r.verifyRecord(cell1).Approvers) {
		links = append(links, l)
	}
	if h, _, err := approve.AdoptChain(&pin, links, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{r.plane.PublicKey()}}); err != nil || h.Directory.Version.Counter != 2 {
		t.Fatalf("a cell cannot follow the chain from the signed genesis: %v", err)
	}
	// A restore of an envelope with no signature of mgmtd gets one too.
	r2 := newRig(t)
	if err := r2.plane.RestoreApprovers(t.Context(), in); err != nil {
		t.Fatal(err)
	}
	if v, _ := r2.plane.Approvers(); !mgmtSigned(t, v.Envelope, r2.plane.PublicKey()) {
		t.Fatal("a restored genesis has no signature of mgmtd")
	}
}

func TestRotationRepublishesTheDirectory(t *testing.T) {
	var got [][]byte
	r := boundRigTwo(t)
	r.mod = func(c *Config) { c.OnApprovers = func(e []byte) { got = append(got, e) } }
	r.restart(nil)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	r.change(t, keys[:2])
	oldPub := r.plane.PublicKey()
	n := len(got)
	if _, err := r.plane.RotateKey(t.Context()); err != nil {
		t.Fatal(err)
	}
	newPub := r.plane.PublicKey()
	if len(got) != n+1 {
		t.Fatalf("%d callbacks after the rotation, want %d", len(got), n+1)
	}
	last := got[len(got)-1]
	if !mgmtSigned(t, last, newPub) || mgmtSigned(t, last, oldPub) {
		t.Fatal("the republished directory is not signed by the new key")
	}
	if v, _ := r.plane.Approvers(); !bytes.Equal(v.Envelope, last) {
		t.Fatal("the republished directory is not the held one")
	}
	// An emergency rotation republishes too.
	if _, err := r.plane.RotateKeyEmergency(t.Context()); err != nil {
		t.Fatal(err)
	}
	if len(got) != n+2 || !mgmtSigned(t, got[len(got)-1], r.plane.PublicKey()) {
		t.Fatal("an emergency rotation did not republish")
	}
}

// TestRestoreDropsPending: the held directory again drops the pending proposal that an interrupted change leaves, and keeps the held directory.
func TestRestoreDropsPending(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	held, _ := r.plane.Approvers()
	next := r.nextDirectory(t, keys[:2])
	if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
		t.Fatal(err)
	}
	if v, _ := r.plane.Approvers(); len(v.Pending) == 0 {
		t.Fatal("no pending proposal")
	}
	if err := r.plane.RestoreApprovers(t.Context(), held.Envelope); err != nil {
		t.Fatal(err)
	}
	v, ok := r.plane.Approvers()
	if !ok || len(v.Pending) != 0 || v.Version.Counter != 1 {
		t.Fatalf("view %+v: want the held directory at counter 1 and no pending proposal", v)
	}
	if r.plane.Status().PendingApprovers.Counter != 0 {
		t.Fatalf("status still shows the pending version %v", r.plane.Status().PendingApprovers)
	}
}

func TestRestoreAfterResetReplacesStaleMgmtSignature(t *testing.T) {
	// The first plane signs a directory change. A reset-state then gives the next plane a new key,
	// and a restore from the cache brings the envelope with the old signature of mgmtd.
	old := boundRigTwo(t)
	keys := newApprKeys(t)
	old.initApprovers(t, keys)
	env := old.change(t, keys[:2])
	oldPub := old.plane.PublicKey()
	if !mgmtSigned(t, env, oldPub) {
		t.Fatal("setup: the envelope is not signed by the first key")
	}
	fresh := newRig(t)
	if err := fresh.plane.RestoreApprovers(t.Context(), env); err != nil {
		t.Fatal(err)
	}
	v, _ := fresh.plane.Approvers()
	newPub := fresh.plane.PublicKey()
	if !mgmtSigned(t, v.Envelope, newPub) || mgmtSigned(t, v.Envelope, oldPub) {
		t.Fatal("the restored directory keeps a signature of the old key")
	}
	body, sigs, _ := record.Signatures(v.Envelope, approve.DirectoryPayloadType)
	if !bytes.Equal(body, heldPayload(t, env)) || len(sigs) != 3 {
		t.Fatalf("%d signatures after the restore", len(sigs))
	}
	for _, id := range []string{"approver-a", "approver-b"} {
		if !slices.ContainsFunc(sigs, func(s record.Signature) bool { return s.KeyID == id }) {
			t.Fatalf("the signature of %s is gone", id)
		}
	}
	// A restore of the same envelope again changes nothing, and the pin source got the new signature.
	seq := fresh.plane.Status().Seq
	if err := fresh.plane.RestoreApprovers(t.Context(), env); err != nil || fresh.plane.Status().Seq != seq {
		t.Fatalf("second restore: %v", err)
	}
}

func TestRestoreRefusesWhenNoSignatureSlotIsFree(t *testing.T) {
	r := newRig(t)
	keys := newApprKeys(t)
	env := genesis(t, keys)
	// A fourth signature of an approver fills the envelope, and none is from mgmtd.
	full, err := record.AddSignature(env, approve.DirectoryPayloadType, keys[0].id, keys[0].priv)
	if err != nil {
		t.Fatal(err)
	}
	wantInvalid(t, r.plane.RestoreApprovers(t.Context(), full), detailNoSlot)
	if _, ok := r.plane.Approvers(); ok {
		t.Fatal("a directory with no slot was adopted")
	}
}
