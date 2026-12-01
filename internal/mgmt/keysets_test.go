package mgmt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

type recKey struct {
	id   string
	pub  ed25519.PublicKey
	priv ed25519.PrivateKey
}

func newRecKeys(t testing.TB) []recKey {
	t.Helper()
	var out []recKey
	for i := 1; i <= 5; i++ {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, recKey{"recovery-" + string(rune('0'+i)), pub, priv})
	}
	return out
}

func keyEntry(id string, pub ed25519.PublicKey) keyset.Key {
	return keyset.Key{ID: id, Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(pub)}
}

func ver(e, c uint64) keyset.Version { return keyset.Version{Epoch: e, Counter: c} }

func recSet(keys []recKey, v keyset.Version, prev string) keyset.Set {
	s := keyset.Set{Class: keyset.ClassRecovery, Env: "dev", Version: v, PreviousSHA256: prev}
	for _, k := range keys {
		s.Keys = append(s.Keys, keyEntry(k.id, k.pub))
	}
	return s
}

func mgmtSet(v keyset.Version, prev string, pubs ...ed25519.PublicKey) keyset.Set {
	s := keyset.Set{Class: keyset.ClassMgmtKeys, Env: "dev", Version: v, PreviousSHA256: prev}
	for _, p := range pubs {
		s.Keys = append(s.Keys, keyEntry(keyset.MgmtKeyID(p), p))
	}
	slices.SortFunc(s.Keys, func(a, b keyset.Key) int { return strings.Compare(a.ID, b.ID) })
	return s
}

// newRoot returns a self-signed CA of the trust domain of env dev, with a key of the given kind.
func newRoot(t testing.TB, bits int) keyset.Key {
	t.Helper()
	var pub, priv any
	if bits == 0 {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	} else {
		k, err := rsa.GenerateKey(rand.Reader, bits)
		if err != nil {
			t.Fatal(err)
		}
		pub, priv = &k.PublicKey, k
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<60))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "root", Organization: []string{"poc"}},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs: []*url.URL{{Scheme: "spiffe", Host: "dev.env.poc.internal"}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(der)
	return keyset.Key{ID: hex.EncodeToString(sum[:])[:16], Kind: keyset.KindX509, Data: base64.StdEncoding.EncodeToString(der)}
}

func rootSet(v keyset.Version, prev string, roots ...keyset.Key) keyset.Set {
	s := keyset.Set{Class: keyset.ClassEnvRoots, Env: "dev", Version: v, PreviousSHA256: prev}
	s.Keys = slices.Clone(roots)
	slices.SortFunc(s.Keys, func(a, b keyset.Key) int { return strings.Compare(a.ID, b.ID) })
	return s
}

// signedBy returns the envelope of s that the keys sign, the first one through keyset.Sign.
func signedBy(t testing.TB, s keyset.Set, signers ...recKey) []byte {
	t.Helper()
	env, err := keyset.Sign(s, signers[0].id, signers[0].priv)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range signers[1:] {
		if env, err = record.AddSignature(env, keyset.PayloadType, k.id, k.priv); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func heldOfSet(t testing.TB, env []byte) keyset.Held {
	t.Helper()
	h, _, err := keyset.Parse(env)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// popFor returns one single-signature proof of possession for each key.
func popFor(t testing.TB, env []byte, keys []recKey) [][]byte {
	t.Helper()
	body, _, err := record.Signatures(env, keyset.PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	var out [][]byte
	for _, k := range keys {
		p, err := record.SignEnvelopeAs(keyset.PayloadType, k.id, body, k.priv)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

// sigOf returns the raw signature of the key over the payload of env.
func sigOf(t testing.TB, env []byte, id string, priv ed25519.PrivateKey) []byte {
	t.Helper()
	body, _, err := record.Signatures(env, keyset.PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	one, err := record.SignEnvelopeAs(keyset.PayloadType, id, body, priv)
	if err != nil {
		t.Fatal(err)
	}
	_, sigs, err := record.Signatures(one, keyset.PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	return sigs[0].Sig
}

func wantKeyset(t testing.TB, err error, reason, detail string) {
	t.Helper()
	if r, d := reasonDetail(err); r != reason || d != detail {
		t.Fatalf("error %v: reason %q detail %q, want %q %q", err, r, d, reason, detail)
	}
}

// ksRig is a rig whose plane holds the genesis sets of the recovery and mgmt-keys classes.
type ksRig struct {
	*rig
	rec  []recKey
	genR []byte
	genM []byte
}

func (r *rig) pubOfPlane() ed25519.PublicKey { return r.plane.key.Public().(ed25519.PublicKey) }

func (r *rig) initKeysets(t *testing.T, extra ...keyset.Key) *ksRig {
	t.Helper()
	rec := newRecKeys(t)
	genR := signedBy(t, recSet(rec, ver(1, 1), ""), rec[0])
	genM := signedBy(t, mgmtSet(ver(1, 1), "", r.pubOfPlane()), rec[0], rec[1], rec[2])
	gen := map[string][]byte{keyset.ClassRecovery: genR, keyset.ClassMgmtKeys: genM}
	if len(extra) > 0 {
		gen[keyset.ClassEnvRoots] = signedBy(t, rootSet(ver(1, 1), "", extra...), rec[0], rec[1], rec[2])
	}
	if err := r.plane.InitKeysets(t.Context(), gen, popFor(t, genR, rec)); err != nil {
		t.Fatalf("InitKeysets: %v", err)
	}
	return &ksRig{rig: r, rec: rec, genR: genR, genM: genM}
}

var ksStatusSeq atomic.Uint64

// ack reports the key set versions of a cell.
func (r *rig) ack(cell string, sets map[string]bundle.Version) {
	r.t.Helper()
	st := op.Status{Cell: cell, Pod: "celld-0", PodUID: "pod-uid", Seq: 1000 + ksStatusSeq.Add(1), At: r.clk.Now(), KeySets: sets}
	if out := r.one(r.item(cell, "status", st, r.signers[cell], nil)); out.Outcome != mgmtapi.OutcomeAccepted {
		r.t.Fatalf("status of %s: %+v", cell, out)
	}
}

// ackEnvd reports the recovery version of envd, with the last signed revision as applied.
func (r *rig) ackEnvd(v bundle.Version) {
	r.plane.Report(mgmtapi.StatusReport{Applied: r.plane.snap.Load().st.Last, KeySets: v})
}

func (r *rig) ackAll(sets map[string]bundle.Version) {
	r.t.Helper()
	for _, c := range []string{cell1, cell2} {
		r.ack(c, sets)
	}
	r.ackEnvd(sets[keyset.ClassRecovery])
}

// resign signs every record again in a new revision.
func (r *rig) resign() {
	r.t.Helper()
	err := r.plane.commit(func(t *txn) error { return t.signAllKeysets() })
	if err != nil {
		r.t.Fatal(err)
	}
}

// chainOfClass returns the versions of the key set envelopes of one class that a record carries.
func (r *rig) chainOfClass(cell, class string) []keyset.Version {
	r.t.Helper()
	var out []keyset.Version
	for _, e := range r.verifyRecord(cell).KeySets {
		h, _, err := keyset.Parse(e)
		if err != nil {
			r.t.Fatalf("record %s carries a key set that does not parse: %v", cell, err)
		}
		if h.Set.Class == class {
			out = append(out, h.Set.Version)
		}
	}
	return out
}

func versions(counters ...uint64) []keyset.Version {
	var out []keyset.Version
	for _, c := range counters {
		out = append(out, ver(1, c))
	}
	return out
}

func boundKsRig(t *testing.T) *rig {
	t.Helper()
	return boundRigTwo(t)
}

func TestInitKeysetsNeedsPop(t *testing.T) {
	r := boundKsRig(t)
	rec := newRecKeys(t)
	genR := signedBy(t, recSet(rec, ver(1, 1), ""), rec[0])
	genM := signedBy(t, mgmtSet(ver(1, 1), "", r.pubOfPlane()), rec[0], rec[1], rec[2])
	before := r.plane.Status()
	other := newRecKeys(t)
	wrong := popFor(t, genR, other)
	for name, c := range map[string]struct {
		gen    map[string][]byte
		pop    [][]byte
		reason string
		detail string
	}{
		"no_pop":         {map[string][]byte{keyset.ClassRecovery: genR}, nil, mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners},
		"four_proofs":    {map[string][]byte{keyset.ClassRecovery: genR}, popFor(t, genR, rec[:4]), mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners},
		"other_keys":     {map[string][]byte{keyset.ClassRecovery: genR}, wrong, mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners},
		"no_recovery":    {map[string][]byte{keyset.ClassMgmtKeys: genM}, popFor(t, genR, rec), mgmtapi.ReasonKeysetInvalid, keyset.DetailClass},
		"unknown_class":  {map[string][]byte{keyset.ClassRecovery: genR, "other": genM}, popFor(t, genR, rec), mgmtapi.ReasonKeysetInvalid, keyset.DetailClass},
		"class_mismatch": {map[string][]byte{keyset.ClassRecovery: genR, keyset.ClassEnvRoots: genM}, popFor(t, genR, rec), mgmtapi.ReasonKeysetInvalid, keyset.DetailClass},
		"mgmt_two_sigs": {map[string][]byte{keyset.ClassRecovery: genR, keyset.ClassMgmtKeys: signedBy(t, mgmtSet(ver(1, 1), "", r.pubOfPlane()), rec[0], rec[1])},
			popFor(t, genR, rec), mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners},
	} {
		t.Run(name, func(t *testing.T) {
			wantKeyset(t, r.plane.InitKeysets(t.Context(), c.gen, c.pop), c.reason, c.detail)
		})
	}
	if v := r.plane.Keysets(); len(v.Classes) != 0 || r.plane.Status().Seq != before.Seq {
		t.Fatalf("a refused genesis changed the state: %+v", v)
	}
	if err := r.plane.InitKeysets(t.Context(), map[string][]byte{keyset.ClassRecovery: genR, keyset.ClassMgmtKeys: genM}, popFor(t, genR, rec)); err != nil {
		t.Fatal(err)
	}
	v := r.plane.Keysets()
	if len(v.Classes) != 2 || v.Classes[keyset.ClassRecovery].Version != ver(1, 1) || len(v.Classes[keyset.ClassRecovery].Keys) != 5 {
		t.Fatalf("view %+v", v)
	}
	if after := r.plane.Status(); after.Signed.Counter != before.Signed.Counter+1 || after.KeySets[keyset.ClassMgmtKeys] != ver(1, 1) {
		t.Fatalf("status %+v", after)
	}
	if n := r.logs.count("keyset_adopted"); n != 2 {
		t.Fatalf("keyset_adopted logged %d times", n)
	}
	// Every record carries the genesis sets, because no cell acknowledged them yet.
	for _, c := range []string{cell1, cell2} {
		if got := r.chainOfClass(c, keyset.ClassRecovery); !slices.Equal(got, versions(1)) {
			t.Fatalf("record of %s: recovery chain %v", c, got)
		}
	}
}

func TestInitKeysetsExists(t *testing.T) {
	r := boundKsRig(t)
	k := r.initKeysets(t)
	seq := r.plane.Status().Seq
	err := r.plane.InitKeysets(t.Context(), map[string][]byte{keyset.ClassRecovery: k.genR}, popFor(t, k.genR, k.rec))
	wantKeyset(t, err, mgmtapi.ReasonConflict, detailKeysetsExist)
	if r.plane.Status().Seq != seq {
		t.Fatal("a refused init changed the state")
	}
}

func TestProposePlannedHoldsPending(t *testing.T) {
	r := boundKsRig(t)
	k := r.initKeysets(t)
	r.ackAll(map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)})
	before, recs := r.plane.Status(), r.plane.Records()
	genM := heldOfSet(t, k.genM)
	_, next, _ := ed25519.GenerateKey(rand.Reader)
	set := mgmtSet(ver(1, 2), genM.PayloadSHA256, r.pubOfPlane(), next.Public().(ed25519.PublicKey))
	view, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Planned, false)
	if err != nil {
		t.Fatalf("ProposeKeyset: %v", err)
	}
	pend := view.Pending[keyset.ClassMgmtKeys]
	body, sigs, err := record.Signatures(pend, keyset.PayloadType)
	if err != nil || len(sigs) != 1 || sigs[0].KeyID != approve.KeyIDMgmt || !record.VerifySignature(keyset.PayloadType, body, sigs[0], r.pubOfPlane()) {
		t.Fatalf("pending %s: %v", pend, err)
	}
	if view.Classes[keyset.ClassMgmtKeys].Version != ver(1, 1) {
		t.Fatalf("held version %v", view.Classes[keyset.ClassMgmtKeys].Version)
	}
	after := r.plane.Status()
	if after.Seq != before.Seq+1 || after.Signed != before.Signed {
		t.Fatalf("status %+v after %+v", after.Signed, before.Signed)
	}
	for c, e := range r.plane.Records() {
		if !bytes.Equal(e, recs[c]) {
			t.Fatalf("a proposal changed the record of %s", c)
		}
	}
	// A new proposal replaces the pending one.
	set2 := mgmtSet(ver(1, 2), genM.PayloadSHA256, r.pubOfPlane())
	set2.Keys[0].ID = keyset.MgmtKeyID(r.pubOfPlane())
	view2, err := r.plane.ProposeKeyset(t.Context(), set2, keyset.Planned, false)
	if err != nil || bytes.Equal(view2.Pending[keyset.ClassMgmtKeys], pend) {
		t.Fatalf("second proposal: %v", err)
	}
	// Refusals leave the pending set as it is: a skipped version, a wrong digest, a class that the
	// plane does not hold, and an emergency change in the planned mode.
	_, err = r.plane.ProposeKeyset(t.Context(), mgmtSet(ver(1, 3), genM.PayloadSHA256, r.pubOfPlane()), keyset.Planned, false)
	wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailVersion)
	_, err = r.plane.ProposeKeyset(t.Context(), mgmtSet(ver(1, 2), strings.Repeat("a", 64), r.pubOfPlane()), keyset.Planned, false)
	wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailPrevious)
	if r.plane.Keysets().Pending[keyset.ClassMgmtKeys] == nil {
		t.Fatal("a refused proposal dropped the pending set")
	}
	_, err = r.plane.ProposeKeyset(t.Context(), rootSet(ver(1, 2), strings.Repeat("a", 64), newRoot(t, 0)), keyset.Planned, false)
	wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, detailNoSet)
	_, err = r.plane.ProposeKeyset(t.Context(), set, keyset.Planned, true)
	wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
}

// approversRig holds the three approvers of the M10 tests in the held directory.
func (k *ksRig) approvers(t *testing.T) []apprKey {
	t.Helper()
	keys := newApprKeys(t)
	k.initApprovers(t, keys)
	return keys
}

func TestSignKeysetAdoptsAtRule(t *testing.T) {
	acked := map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)}

	t.Run("planned_mgmt_keys", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		appr := k.approvers(t)
		r.ackAll(acked)
		_, next, _ := ed25519.GenerateKey(rand.Reader)
		set := mgmtSet(ver(1, 2), heldOfSet(t, k.genM).PayloadSHA256, r.pubOfPlane(), next.Public().(ed25519.PublicKey))
		view, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Planned, false)
		if err != nil {
			t.Fatal(err)
		}
		pend := view.Pending[keyset.ClassMgmtKeys]
		signed := r.plane.Status().Signed
		// One platform approver is not enough, and an app approver does not count as platform.
		view, err = r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[0].id, sigOf(t, pend, appr[0].id, appr[0].priv))
		if err != nil || view.Classes[keyset.ClassMgmtKeys].Version != ver(1, 1) || view.Pending[keyset.ClassMgmtKeys] == nil {
			t.Fatalf("one approval: %+v, %v", view, err)
		}
		// A repeated signature changes nothing.
		seq := r.plane.Status().Seq
		if _, err = r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[0].id, sigOf(t, pend, appr[0].id, appr[0].priv)); err != nil || r.plane.Status().Seq != seq {
			t.Fatalf("repeat: %v", err)
		}
		view, err = r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[2].id, sigOf(t, pend, appr[2].id, appr[2].priv))
		if err != nil || view.Classes[keyset.ClassMgmtKeys].Version != ver(1, 1) {
			t.Fatalf("app approver: %+v, %v", view, err)
		}
		view, err = r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[1].id, sigOf(t, pend, appr[1].id, appr[1].priv))
		if err != nil {
			t.Fatal(err)
		}
		if kv := view.Classes[keyset.ClassMgmtKeys]; kv.Version != ver(1, 2) || len(kv.Keys) != 2 || view.Pending[keyset.ClassMgmtKeys] != nil {
			t.Fatalf("after two platform approvals: %+v", view)
		}
		if got := r.plane.Status().Signed; got.Counter != signed.Counter+1 {
			t.Fatalf("signed %v after %v", got, signed)
		}
		for _, c := range []string{cell1, cell2} {
			if got := r.chainOfClass(c, keyset.ClassMgmtKeys); !slices.Equal(got, versions(2)) {
				t.Fatalf("record of %s: mgmt-keys chain %v", c, got)
			}
		}
		if n := r.logs.count("keyset_adopted"); n != 3 {
			t.Fatalf("keyset_adopted logged %d times", n)
		}
	})

	t.Run("quorum_mgmt_keys", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		r.ackAll(acked)
		_, next, _ := ed25519.GenerateKey(rand.Reader)
		set := mgmtSet(ver(1, 2), heldOfSet(t, k.genM).PayloadSHA256, next.Public().(ed25519.PublicKey))
		view, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Quorum, false)
		if err != nil {
			t.Fatal(err)
		}
		pend := view.Pending[keyset.ClassMgmtKeys]
		for i, rk := range k.rec[:3] {
			view, err = r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, rk.id, sigOf(t, pend, rk.id, rk.priv))
			if err != nil {
				t.Fatal(err)
			}
			if want := ver(1, uint64(1+i/2)); view.Classes[keyset.ClassMgmtKeys].Version != want {
				t.Fatalf("after %d signatures: version %v", i+1, view.Classes[keyset.ClassMgmtKeys].Version)
			}
		}
	})

	t.Run("recovery_replaces_one_key", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		r.ackAll(acked)
		fresh := newRecKeys(t)[4]
		fresh.id = "recovery-5"
		set := recSet(append(slices.Clone(k.rec[:4]), fresh), ver(1, 2), heldOfSet(t, k.genR).PayloadSHA256)
		view, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Planned, false)
		if err != nil {
			t.Fatal(err)
		}
		pend := view.Pending[keyset.ClassRecovery]
		// Three other holders and the new key: the fourth signature fills every slot.
		for _, s := range []recKey{k.rec[0], k.rec[1], k.rec[2], fresh} {
			view, err = r.plane.SignKeyset(t.Context(), keyset.ClassRecovery, s.id, sigOf(t, pend, s.id, s.priv))
			if err != nil {
				t.Fatalf("%s: %v", s.id, err)
			}
		}
		if view.Classes[keyset.ClassRecovery].Version != ver(1, 2) {
			t.Fatalf("recovery version %v", view.Classes[keyset.ClassRecovery].Version)
		}
		held, _ := r.plane.snap.Load().st.heldKeyset(keyset.ClassRecovery)
		_, sigs, _ := record.Signatures(held.Envelope, keyset.PayloadType)
		for _, s := range sigs {
			if s.KeyID == approve.KeyIDMgmt {
				t.Fatal("the adopted recovery set carries a signature of mgmtd")
			}
		}
	})

	t.Run("recovery_without_new_key_waits", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		r.ackAll(acked)
		fresh := newRecKeys(t)[4]
		fresh.id = "recovery-5"
		set := recSet(append(slices.Clone(k.rec[:4]), fresh), ver(1, 2), heldOfSet(t, k.genR).PayloadSHA256)
		view, _ := r.plane.ProposeKeyset(t.Context(), set, keyset.Planned, false)
		pend := view.Pending[keyset.ClassRecovery]
		for _, s := range k.rec[:4] {
			view, _ = r.plane.SignKeyset(t.Context(), keyset.ClassRecovery, s.id, sigOf(t, pend, s.id, s.priv))
		}
		if view.Classes[keyset.ClassRecovery].Version != ver(1, 1) || view.Pending[keyset.ClassRecovery] == nil {
			t.Fatalf("a recovery change without the new key was adopted: %+v", view.Classes)
		}
	})

	t.Run("quorum_env_roots", func(t *testing.T) {
		r := boundKsRig(t)
		root := newRoot(t, 0)
		k := r.initKeysets(t, root)
		r.ackAll(map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1), keyset.ClassEnvRoots: ver(1, 1)})
		two := rootSet(ver(1, 2), heldOfSet(t, signedBy(t, rootSet(ver(1, 1), "", root), k.rec[0])).PayloadSHA256, root, newRoot(t, 0))
		view, err := r.plane.ProposeKeyset(t.Context(), two, keyset.Planned, false)
		if err != nil {
			t.Fatal(err)
		}
		pend := view.Pending[keyset.ClassEnvRoots]
		for _, s := range k.rec[2:5] {
			view, err = r.plane.SignKeyset(t.Context(), keyset.ClassEnvRoots, s.id, sigOf(t, pend, s.id, s.priv))
			if err != nil {
				t.Fatal(err)
			}
		}
		if kv := view.Classes[keyset.ClassEnvRoots]; kv.Version != ver(1, 2) || len(kv.Keys) != 2 {
			t.Fatalf("env-roots %+v", kv)
		}
	})
}

func TestSignKeysetUnknownSigner(t *testing.T) {
	r := boundKsRig(t)
	k := r.initKeysets(t)
	appr := k.approvers(t)
	r.ackAll(map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)})
	_, next, _ := ed25519.GenerateKey(rand.Reader)
	set := mgmtSet(ver(1, 2), heldOfSet(t, k.genM).PayloadSHA256, r.pubOfPlane(), next.Public().(ed25519.PublicKey))
	view, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Planned, false)
	if err != nil {
		t.Fatal(err)
	}
	pend := view.Pending[keyset.ClassMgmtKeys]
	stranger := newApprKeys(t)[0]
	seq := r.plane.Status().Seq
	good := sigOf(t, pend, appr[0].id, appr[0].priv)
	for name, c := range map[string]struct {
		id  string
		sig []byte
	}{
		"mgmtd":                         {approve.KeyIDMgmt, sigOf(t, pend, approve.KeyIDMgmt, r.plane.key)},
		"unknown_approver":              {"approver-z", sigOf(t, pend, "approver-z", stranger.priv)},
		"wrong_key":                     {appr[0].id, sigOf(t, pend, appr[0].id, stranger.priv)},
		"another_payload":               {appr[0].id, sigOf(t, signedBy(t, recSet(k.rec, ver(1, 9), ""), k.rec[0]), appr[0].id, appr[0].priv)},
		"approver_id_of_a_recovery_key": {"recovery-1", sigOf(t, pend, "recovery-1", stranger.priv)},
		"recovery_beyond_five":          {"recovery-9", sigOf(t, pend, "recovery-9", stranger.priv)},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, c.id, c.sig)
			wantKeyset(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
		})
	}
	// An approver does not sign a recovery change.
	if _, err := r.plane.SignKeyset(t.Context(), keyset.ClassRecovery, appr[0].id, good); err == nil || ReasonOf(err) != mgmtapi.ReasonKeysetInvalid {
		t.Fatalf("approver on the recovery class: %v", err)
	}
	if _, err := r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, appr[0].id, good[:10]); ReasonOf(err) != mgmtapi.ReasonPayloadInvalid {
		t.Fatalf("short signature: %v", err)
	}
	if _, err := r.plane.SignKeyset(t.Context(), "nope", appr[0].id, good); ReasonOf(err) != mgmtapi.ReasonKeysetInvalid {
		t.Fatalf("unknown class: %v", err)
	}
	if _, err := r.plane.SignKeyset(t.Context(), keyset.ClassEnvRoots, "recovery-1", good); ReasonOf(err) != mgmtapi.ReasonKeysetInvalid {
		t.Fatalf("class with no set: %v", err)
	}
	if r.plane.Status().Seq != seq || r.plane.Keysets().Pending[keyset.ClassMgmtKeys] == nil {
		t.Fatal("a refused signature changed the state")
	}
}

func TestChangeGateWaitsForAck(t *testing.T) {
	held := map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)}
	next := func(t *testing.T, k *ksRig) keyset.Set {
		_, n, _ := ed25519.GenerateKey(rand.Reader)
		return mgmtSet(ver(1, 2), heldOfSet(t, k.genM).PayloadSHA256, k.pubOfPlane(), n.Public().(ed25519.PublicKey))
	}
	t.Run("one_cell_below", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		r.ack(cell1, held)
		r.ackEnvd(ver(1, 1))
		_, err := r.plane.ProposeKeyset(t.Context(), next(t, k), keyset.Quorum, false)
		wantKeyset(t, err, mgmtapi.ReasonNotAcknowledged, cell2)
		if status, _ := refusalStatus(500, map[string]any{}, err); status != 409 {
			t.Fatalf("status %d", status)
		}
		r.ack(cell2, held)
		if _, err := r.plane.ProposeKeyset(t.Context(), next(t, k), keyset.Quorum, false); err != nil {
			t.Fatalf("after the last acknowledgement: %v", err)
		}
	})
	t.Run("revoked_cell_ignored", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		r.ack(cell1, held)
		r.ackEnvd(ver(1, 1))
		if _, err := r.plane.Revoke(t.Context(), cell2); err != nil {
			t.Fatal(err)
		}
		if !r.plane.snap.Load().st.Cells[cell2].Revoked {
			t.Fatal("the cell is not revoked")
		}
		if _, err := r.plane.ProposeKeyset(t.Context(), next(t, k), keyset.Quorum, false); err != nil {
			t.Fatalf("a revoked cell holds the gate: %v", err)
		}
	})
	t.Run("retired_cell_ignored", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		r.ack(cell1, held)
		r.ackEnvd(ver(1, 1))
		err := r.plane.commit(func(t *txn) error {
			t.st.Retired[cell2] = t.st.Cells[cell2].Record
			delete(t.st.Cells, cell2)
			t.dirty = true
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := r.plane.ProposeKeyset(t.Context(), next(t, k), keyset.Quorum, false); err != nil {
			t.Fatalf("a retired cell holds the gate: %v", err)
		}
	})
	t.Run("emergency_skips", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		set := next(t, k)
		_, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Quorum, false)
		if ReasonOf(err) != mgmtapi.ReasonNotAcknowledged {
			t.Fatalf("no acknowledgement: %v", err)
		}
		if _, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Quorum, true); err != nil {
			t.Fatalf("emergency: %v", err)
		}
	})
}

func TestAckSetRecoveryIncludesEnvd(t *testing.T) {
	r := boundKsRig(t)
	k := r.initKeysets(t)
	held := map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)}
	r.ack(cell1, held)
	r.ack(cell2, held)
	fresh := newRecKeys(t)[4]
	fresh.id = "recovery-5"
	rset := recSet(append(slices.Clone(k.rec[:4]), fresh), ver(1, 2), heldOfSet(t, k.genR).PayloadSHA256)
	_, err := r.plane.ProposeKeyset(t.Context(), rset, keyset.Planned, false)
	wantKeyset(t, err, mgmtapi.ReasonNotAcknowledged, ackEnvd)
	view := r.plane.Keysets()
	if kv := view.Classes[keyset.ClassRecovery]; !slices.Equal(kv.Unacked, []string{ackEnvd}) || !slices.Equal(kv.Acked, []string{cell1, cell2}) {
		t.Fatalf("recovery acks %+v", kv)
	}
	// The mgmt-keys class has no envd member.
	if kv := view.Classes[keyset.ClassMgmtKeys]; len(kv.Unacked) != 0 {
		t.Fatalf("mgmt-keys acks %+v", kv)
	}
	r.ackEnvd(ver(1, 1))
	if _, err := r.plane.ProposeKeyset(t.Context(), rset, keyset.Planned, false); err != nil {
		t.Fatalf("after envd acknowledged: %v", err)
	}
}

// restoreChain restores the first n versions of a mgmt-keys chain, each one the next of the last.
func restoreChain(t *testing.T, r *rig, n int) [][]byte {
	t.Helper()
	var envs [][]byte
	prev := ""
	for i := 1; i <= n; i++ {
		_, k, _ := ed25519.GenerateKey(rand.Reader)
		set := mgmtSet(ver(1, uint64(i)), prev, r.pubOfPlane(), k.Public().(ed25519.PublicKey))
		env, err := keyset.Sign(set, "mgmtd", r.plane.key)
		if err != nil {
			t.Fatal(err)
		}
		envs = append(envs, env)
		prev = heldOfSet(t, env).PayloadSHA256
	}
	if err := r.plane.RestoreKeysets(t.Context(), envs); err != nil {
		t.Fatalf("RestoreKeysets: %v", err)
	}
	return envs
}

func TestRecordsCarryUnackedChain(t *testing.T) {
	mk := func(c uint64) map[string]bundle.Version {
		return map[string]bundle.Version{keyset.ClassMgmtKeys: ver(1, c)}
	}
	t.Run("all_acked_latest_only", func(t *testing.T) {
		r := boundKsRig(t)
		restoreChain(t, r, 3)
		r.ack(cell1, mk(3))
		r.ack(cell2, mk(3))
		r.resign()
		for _, c := range []string{cell1, cell2} {
			if got := r.chainOfClass(c, keyset.ClassMgmtKeys); !slices.Equal(got, versions(3)) {
				t.Fatalf("record of %s: chain %v", c, got)
			}
		}
	})
	t.Run("one_cell_behind", func(t *testing.T) {
		r := boundKsRig(t)
		restoreChain(t, r, 3)
		r.ack(cell1, mk(3))
		r.ack(cell2, mk(1))
		r.resign()
		for _, c := range []string{cell1, cell2} {
			if got := r.chainOfClass(c, keyset.ClassMgmtKeys); !slices.Equal(got, versions(2, 3)) {
				t.Fatalf("record of %s: chain %v", c, got)
			}
		}
	})
	t.Run("emergency_chain", func(t *testing.T) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		r.ack(cell1, map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)})
		_, n, _ := ed25519.GenerateKey(rand.Reader)
		set := mgmtSet(ver(1, 2), heldOfSet(t, k.genM).PayloadSHA256, n.Public().(ed25519.PublicKey))
		view, err := r.plane.ProposeKeyset(t.Context(), set, keyset.Quorum, true)
		if err != nil {
			t.Fatal(err)
		}
		pend := view.Pending[keyset.ClassMgmtKeys]
		for _, s := range k.rec[:3] {
			if _, err = r.plane.SignKeyset(t.Context(), keyset.ClassMgmtKeys, s.id, sigOf(t, pend, s.id, s.priv)); err != nil {
				t.Fatal(err)
			}
		}
		// cell2 never acknowledged the genesis, so every record carries both sets.
		for _, c := range []string{cell1, cell2} {
			if got := r.chainOfClass(c, keyset.ClassMgmtKeys); !slices.Equal(got, versions(1, 2)) {
				t.Fatalf("record of %s: chain %v", c, got)
			}
		}
	})
	t.Run("revoked_cell_ignored", func(t *testing.T) {
		r := boundKsRig(t)
		restoreChain(t, r, 3)
		r.ack(cell1, mk(2))
		r.plane.Report(mgmtapi.StatusReport{Applied: r.plane.snap.Load().st.Last})
		if _, err := r.plane.Revoke(t.Context(), cell2); err != nil {
			t.Fatal(err)
		}
		r.resign()
		if got := r.chainOfClass(cell1, keyset.ClassMgmtKeys); !slices.Equal(got, versions(3)) {
			t.Fatalf("chain %v, want only the set that cell1 lacks", got)
		}
	})
	t.Run("cap_four", func(t *testing.T) {
		r := boundKsRig(t)
		restoreChain(t, r, 6)
		r.resign()
		if got := r.chainOfClass(cell1, keyset.ClassMgmtKeys); !slices.Equal(got, versions(3, 4, 5, 6)) {
			t.Fatalf("chain %v, want the newest %d", got, keyset.MaxChain)
		}
	})
}

// liveSizedDirectory moves the held directory through eight versions, so that every record carries
// eight links.
func (r *rig) liveSizedDirectory(t *testing.T) {
	t.Helper()
	keys := newApprKeys(t)
	r.initApprovers(t, keys)
	for range 8 {
		d := r.nextDirectory(t, keys)
		if _, err := r.plane.ProposeApprovers(t.Context(), d, false); err != nil {
			t.Fatal(err)
		}
		for _, k := range keys[:2] {
			env, err := approve.SignDirectory(d, k.id, k.priv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := r.plane.ApproveDirectory(t.Context(), k.id, env); err != nil {
				t.Fatal(err)
			}
		}
	}
	if v, _ := r.plane.Approvers(); v.Version.Counter != 9 {
		t.Fatalf("directory version %v", v.Version)
	}
}

func TestRecordSizeWithFullChains(t *testing.T) {
	for name, bits := range map[string]int{"ecdsa_roots": 0, "rsa4096_roots": 4096} {
		t.Run(name, func(t *testing.T) {
			r := boundKsRig(t)
			r.liveSizedDirectory(t)
			rec := newRecKeys(t)
			chains := map[string][][]byte{}
			prev := map[string]string{}
			roots := []keyset.Key{newRoot(t, bits), newRoot(t, bits)}
			for v := uint64(1); v <= 4; v++ {
				var sets []keyset.Set
				_, k2, _ := ed25519.GenerateKey(rand.Reader)
				sets = append(sets,
					recSet(rec, ver(1, v), prev[keyset.ClassRecovery]),
					mgmtSet(ver(1, v), prev[keyset.ClassMgmtKeys], r.pubOfPlane(), k2.Public().(ed25519.PublicKey)),
					rootSet(ver(1, v), prev[keyset.ClassEnvRoots], roots...))
				for _, s := range sets {
					// Four signatures: the most that an envelope holds.
					env := signedBy(t, s, rec[0], rec[1], rec[2], rec[3])
					chains[s.Class] = append(chains[s.Class], env)
					prev[s.Class] = heldOfSet(t, env).PayloadSHA256
				}
			}
			err := r.plane.commit(func(tx *txn) error {
				tx.st.KeySets = map[string]*KeysetState{}
				for class, envs := range chains {
					ks := &KeysetState{}
					for _, e := range envs {
						ks.Envelopes = append(ks.Envelopes, e)
					}
					tx.st.KeySets[class] = ks
				}
				return tx.signAllKeysets()
			})
			if err != nil {
				t.Fatalf("sign with full chains: %v", err)
			}
			for _, c := range []string{cell1, cell2} {
				raw := r.plane.Records()[c]
				rc := r.verifyRecord(c)
				t.Logf("record of %s: %d bytes, %d key sets, %d directory links, limit %d", c, len(raw), len(rc.KeySets), len(chainOf(t, rc.Approvers)), maxRecordBytes)
				if len(rc.KeySets) != 12 || len(raw) > maxRecordBytes || bits == 0 && len(chainOf(t, rc.Approvers)) != 8 {
					t.Fatalf("record of %s: %d bytes, %d key sets, %d links", c, len(raw), len(rc.KeySets), len(chainOf(t, rc.Approvers)))
				}
			}
			// Roots of 4096 bits fill the record, so the directory chain gives way. The key set chains
			// stay whole.
			if n := r.logs.count("approvers_chain_trimmed"); (n != 0) != (bits != 0) {
				t.Fatalf("the directory chain was trimmed %d times with roots of %d bits", n, bits)
			}
		})
	}
}

func TestRecordTooLargeKeepsRefusal(t *testing.T) {
	r := boundKsRig(t)
	old := maxRecordBytes
	maxRecordBytes = 1 << 10
	t.Cleanup(func() { maxRecordBytes = old })
	rec := newRecKeys(t)
	env := signedBy(t, recSet(rec, ver(1, 1), ""), rec[0])
	err := r.plane.commit(func(tx *txn) error {
		tx.st.KeySets = map[string]*KeysetState{keyset.ClassRecovery: {Envelopes: []json.RawMessage{env}}}
		return tx.signAllKeysets()
	})
	wantKeyset(t, err, mgmtapi.ReasonKeysUntrusted, "record_too_large")
}

func TestRecordsWithoutKeysetsUnchanged(t *testing.T) {
	r := boundKsRig(t)
	for _, c := range []string{cell1, cell2} {
		rc := r.verifyRecord(c)
		cs := r.plane.snap.Load().st.Cells[c]
		want, err := record.Sign(record.Cell{
			Name: c, Env: "dev", Issuer: cs.Issuer, JWKS: cs.JWKS, Subjects: cs.Subjects,
			Epoch: rc.Epoch, Counter: rc.Counter,
		}, r.plane.key)
		if err != nil {
			t.Fatal(err)
		}
		if got := r.plane.Records()[c]; !bytes.Equal(got, want) {
			t.Fatalf("record of %s differs from the M10 bytes", c)
		}
		if rc.KeySets != nil || rc.EpochProof != nil {
			t.Fatalf("record of %s: %+v", c, rc)
		}
	}
}

func TestRestoreKeysetsAtOrAbove(t *testing.T) {
	r := boundKsRig(t)
	envs := restoreChain(t, r, 2)
	signed := r.plane.Status().Signed
	if got := r.plane.Keysets().Classes[keyset.ClassMgmtKeys].Version; got != ver(1, 2) {
		t.Fatalf("version %v", got)
	}
	if got := r.chainOfClass(cell1, keyset.ClassMgmtKeys); !slices.Equal(got, versions(1, 2)) {
		t.Fatalf("chain %v", got)
	}
	seq := r.plane.Status().Seq
	// The held envelope again changes nothing.
	if err := r.plane.RestoreKeysets(t.Context(), [][]byte{envs[1]}); err != nil || r.plane.Status().Seq != seq {
		t.Fatalf("same envelope: %v", err)
	}
	// Below the held version, another payload at the held version, another env, and junk.
	wantKeyset(t, r.plane.RestoreKeysets(t.Context(), [][]byte{envs[0]}), mgmtapi.ReasonKeysetInvalid, keyset.DetailVersion)
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	other, _ := keyset.Sign(mgmtSet(ver(1, 2), "", k.Public().(ed25519.PublicKey)), "mgmtd", r.plane.key)
	wantKeyset(t, r.plane.RestoreKeysets(t.Context(), [][]byte{other}), mgmtapi.ReasonKeysetInvalid, keyset.DetailConflict)
	foreign := mgmtSet(ver(1, 3), "", k.Public().(ed25519.PublicKey))
	foreign.Env = "prod"
	fe, _ := keyset.Sign(foreign, "mgmtd", r.plane.key)
	wantKeyset(t, r.plane.RestoreKeysets(t.Context(), [][]byte{fe}), mgmtapi.ReasonKeysetInvalid, keyset.DetailEnv)
	wantKeyset(t, r.plane.RestoreKeysets(t.Context(), [][]byte{[]byte("{}")}), mgmtapi.ReasonKeysetInvalid, keyset.DetailDecode)
	if r.plane.Status().Seq != seq {
		t.Fatal("a refused restore changed the state")
	}
	// A set above the held version, with a gap, starts a chain of its own.
	skip, _ := keyset.Sign(mgmtSet(ver(1, 5), strings.Repeat("b", 64), k.Public().(ed25519.PublicKey)), "mgmtd", r.plane.key)
	if err := r.plane.RestoreKeysets(t.Context(), [][]byte{skip}); err != nil {
		t.Fatal(err)
	}
	if got := r.chainOfClass(cell1, keyset.ClassMgmtKeys); !slices.Equal(got, versions(5)) {
		t.Fatalf("chain after a gap %v", got)
	}
	if got := r.plane.Status().Signed; got.Counter != signed.Counter+1 {
		t.Fatalf("signed %v after %v", got, signed)
	}
	if n := r.logs.count("keyset_adopted"); n != 3 {
		t.Fatalf("keyset_adopted logged %d times", n)
	}
}

func TestServeKeysetForce(t *testing.T) {
	r := boundKsRig(t)
	k := r.initKeysets(t)
	if got := r.chainOfClass(cell1, keyset.ClassRecovery); !slices.Equal(got, versions(1)) {
		t.Fatalf("chain %v", got)
	}
	evil := newRecKeys(t)
	forged := signedBy(t, recSet(evil, ver(1, 2), heldOfSet(t, k.genR).PayloadSHA256), evil[0])
	if err := r.plane.ServeKeyset(t.Context(), keyset.ClassRecovery, forged); err != nil {
		t.Fatal(err)
	}
	if got := r.chainOfClass(cell1, keyset.ClassRecovery); !slices.Equal(got, versions(1, 2)) {
		t.Fatalf("chain with the forged set %v", got)
	}
	if got := r.plane.Keysets().Classes[keyset.ClassRecovery].Version; got != ver(1, 1) {
		t.Fatalf("the forged set became the held set: %v", got)
	}
	// A restore of the held set ends the forced envelope.
	if err := r.plane.RestoreKeysets(t.Context(), [][]byte{k.genR}); err != nil {
		t.Fatal(err)
	}
	if got := r.chainOfClass(cell1, keyset.ClassRecovery); !slices.Equal(got, versions(1)) {
		t.Fatalf("chain after the restore %v", got)
	}
	wantKeyset(t, r.plane.ServeKeyset(t.Context(), "nope", forged), mgmtapi.ReasonKeysetInvalid, keyset.DetailClass)
	wantKeyset(t, r.plane.ServeKeyset(t.Context(), keyset.ClassRecovery, []byte("not json")), mgmtapi.ReasonKeysetInvalid, keyset.DetailDecode)
	// A class that the plane does not hold takes the envelope too, and it never becomes a held set.
	if err := r.plane.ServeKeyset(t.Context(), keyset.ClassEnvRoots, forged); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.plane.snap.Load().st.heldKeyset(keyset.ClassEnvRoots); ok {
		t.Fatal("a served envelope became a held set")
	}
}

func TestOnKeysetsCallback(t *testing.T) {
	var got []map[string][]byte
	r := newRig(t)
	r.mod = func(c *Config) { c.OnKeysets = func(e map[string][]byte) { got = append(got, e) } }
	r.restart(nil)
	if len(got) != 0 {
		t.Fatalf("callback ran with no key set: %d", len(got))
	}
	k := r.initKeysets(t)
	if len(got) != 1 || !bytes.Equal(got[0][keyset.ClassRecovery], k.genR) || len(got[0]) != 2 {
		t.Fatalf("callback after the init: %v", got)
	}
	r.restart(nil)
	if len(got) != 2 {
		t.Fatalf("callback after a restart: %d", len(got))
	}
}

func TestStateWithoutKeysetsLoads(t *testing.T) {
	r := boundKsRig(t)
	if bytes.Contains(r.stateBytes(), []byte("keySets")) {
		t.Fatal("a state without key sets holds a keySets key")
	}
	r.restart(nil)
	if v := r.plane.Keysets(); len(v.Classes) != 0 || v.Epoch != 0 {
		t.Fatalf("view %+v", v)
	}
	if s := r.plane.Status(); s.KeySets != nil {
		t.Fatalf("status %+v", s.KeySets)
	}
	if b, _ := json.Marshal(r.plane.Status()); bytes.Contains(b, []byte("keySets")) || bytes.Contains(b, []byte("envdKeySets")) {
		t.Fatalf("status holds a key set key: %s", b)
	}
	r.initKeysets(t)
	if !bytes.Contains(r.stateBytes(), []byte(`"keySets"`)) {
		t.Fatal("the state lacks the key sets")
	}
	view := r.plane.Keysets()
	r.restart(nil)
	if got := r.plane.Keysets(); !bytes.Equal([]byte(marshal(t, got)), []byte(marshal(t, view))) {
		t.Fatal("the key sets did not survive a restart")
	}
}

// byClass reads the gauge name of the reader by its class attribute.
func byClass(t *testing.T, reader *sdkmetric.ManualReader, name string) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			g, ok := m.Data.(metricdata.Gauge[int64])
			if !ok || m.Name != name {
				continue
			}
			for _, p := range g.DataPoints {
				v, _ := p.Attributes.Value(attribute.Key("class"))
				out[v.AsString()] = p.Value
			}
		}
	}
	return out
}

func TestKeysetMetrics(t *testing.T) {
	r, reader := boundRig(t, cell1, cell2)
	if got := byClass(t, reader, "mgmtd.keysets.version"); len(got) != 0 {
		t.Fatalf("gauge %v without a key set", got)
	}
	k := r.initKeysets(t)
	v, u := byClass(t, reader, "mgmtd.keysets.version"), byClass(t, reader, "mgmtd.keysets.unacked")
	if v[keyset.ClassRecovery] != 1 || v[keyset.ClassMgmtKeys] != 1 || u[keyset.ClassRecovery] != 3 || u[keyset.ClassMgmtKeys] != 2 {
		t.Fatalf("version %v unacked %v", v, u)
	}
	r.ack(cell1, map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)})
	if u = byClass(t, reader, "mgmtd.keysets.unacked"); u[keyset.ClassRecovery] != 2 || u[keyset.ClassMgmtKeys] != 1 {
		t.Fatalf("unacked after one cell %v", u)
	}
	r.ack(cell2, map[string]bundle.Version{keyset.ClassRecovery: ver(1, 1), keyset.ClassMgmtKeys: ver(1, 1)})
	r.ackEnvd(ver(1, 1))
	if u = byClass(t, reader, "mgmtd.keysets.unacked"); u[keyset.ClassRecovery] != 0 || u[keyset.ClassMgmtKeys] != 0 {
		t.Fatalf("unacked after all %v", u)
	}
	_, n, _ := ed25519.GenerateKey(rand.Reader)
	set := mgmtSet(ver(1, 2), heldOfSet(t, k.genM).PayloadSHA256, n.Public().(ed25519.PublicKey))
	env, err := keyset.Sign(set, approve.KeyIDMgmt, r.plane.key)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.plane.RestoreKeysets(t.Context(), [][]byte{env}); err != nil {
		t.Fatal(err)
	}
	if v = byClass(t, reader, "mgmtd.keysets.version"); v[keyset.ClassMgmtKeys] != 2 {
		t.Fatalf("version after the change %v", v)
	}
	if u = byClass(t, reader, "mgmtd.keysets.unacked"); u[keyset.ClassMgmtKeys] != 2 {
		t.Fatalf("unacked after the change %v", u)
	}
}

func TestDirectoryQuorumThroughPlane(t *testing.T) {
	setup := func(t *testing.T) (*ksRig, []apprKey) {
		r := boundKsRig(t)
		k := r.initKeysets(t)
		return k, k.approvers(t)
	}
	t.Run("quorum", func(t *testing.T) {
		k, appr := setup(t)
		// A new platform approver needs a platform approver of the held directory, unless the
		// quorum signs.
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		next := k.nextDirectory(t, appr)
		next.Approvers = append(next.Approvers, approve.Approver{ID: "approver-d", Roles: []string{approve.RolePlatform}, PublicKey: pub})
		next.Approvers = next.Approvers[:3]
		next.Approvers[2] = approve.Approver{ID: "approver-d", Roles: []string{approve.RolePlatform}, PublicKey: pub}
		if _, err := k.plane.ProposeApprovers(t.Context(), next, false); err != nil {
			t.Fatal(err)
		}
		// An approver of the held directory counts once, and an unknown recovery ID is refused.
		env, _ := approve.SignDirectory(next, "recovery-9", k.rec[0].priv)
		_, err := k.plane.ApproveDirectory(t.Context(), "recovery-9", env)
		wantInvalid(t, err, detailUnknown)
		for i, rk := range k.rec[:3] {
			env, err := approve.SignDirectory(next, rk.id, rk.priv)
			if err != nil {
				t.Fatal(err)
			}
			view, err := k.plane.ApproveDirectory(t.Context(), rk.id, env)
			if err != nil {
				t.Fatalf("%s: %v", rk.id, err)
			}
			if got, want := view.Version.Counter, uint64(1+i/2); got != want {
				t.Fatalf("after %d recovery signatures: version %d", i+1, got)
			}
		}
		if v, _ := k.plane.Approvers(); len(v.Approvers) != 3 || v.Approvers[2].ID != "approver-d" {
			t.Fatalf("directory %+v", v.Approvers)
		}
	})
	t.Run("quorum_needs_three_distinct", func(t *testing.T) {
		k, appr := setup(t)
		next := k.nextDirectory(t, appr[:2])
		if _, err := k.plane.ProposeApprovers(t.Context(), next, false); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			env, _ := approve.SignDirectory(next, "recovery-1", k.rec[0].priv)
			if _, err := k.plane.ApproveDirectory(t.Context(), "recovery-1", env); err != nil {
				t.Fatal(err)
			}
		}
		if v, _ := k.plane.Approvers(); v.Version.Counter != 1 || v.Pending == nil {
			t.Fatalf("one recovery key adopted a directory: %+v", v.Version)
		}
	})
	t.Run("removal_by_two", func(t *testing.T) {
		k, appr := setup(t)
		next := k.nextDirectory(t, appr[:2])
		if _, err := k.plane.ProposeApprovers(t.Context(), next, false); err != nil {
			t.Fatal(err)
		}
		for _, a := range appr[:2] {
			env, _ := approve.SignDirectory(next, a.id, a.priv)
			if _, err := k.plane.ApproveDirectory(t.Context(), a.id, env); err != nil {
				t.Fatal(err)
			}
		}
		if v, _ := k.plane.Approvers(); v.Version.Counter != 2 || len(v.Approvers) != 2 {
			t.Fatalf("directory %+v", v)
		}
	})
	t.Run("no_recovery_keys_held", func(t *testing.T) {
		r := boundKsRig(t)
		appr := newApprKeys(t)
		r.initApprovers(t, appr)
		next := r.nextDirectory(t, appr[:2])
		if _, err := r.plane.ProposeApprovers(t.Context(), next, false); err != nil {
			t.Fatal(err)
		}
		rec := newRecKeys(t)
		env, _ := approve.SignDirectory(next, rec[0].id, rec[0].priv)
		_, err := r.plane.ApproveDirectory(t.Context(), rec[0].id, env)
		wantInvalid(t, err, detailUnknown)
	})
}
