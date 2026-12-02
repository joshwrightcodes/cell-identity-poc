package envd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"k8s.io/client-go/kubernetes/fake"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// recFx holds the five recovery keys of a test and a sixth key that replaces the fifth.
type recFx struct {
	t    *testing.T
	keys [5]ed25519.PrivateKey
	more ed25519.PrivateKey
}

type recSigner struct {
	id  string
	key ed25519.PrivateKey
}

func newRecFx(t *testing.T) *recFx {
	t.Helper()
	r := &recFx{t: t}
	for i := range r.keys {
		_, r.keys[i], _ = ed25519.GenerateKey(rand.Reader)
	}
	_, r.more, _ = ed25519.GenerateKey(rand.Reader)
	return r
}

func (r *recFx) by(i int) recSigner { return recSigner{"recovery-" + strconv.Itoa(i+1), r.keys[i]} }

// replaced is the signer of the sixth key under the ID of the fifth.
func (r *recFx) replaced() recSigner { return recSigner{"recovery-5", r.more} }

func (r *recFx) set(v keyset.Version, prev string, swapFifth bool) keyset.Set {
	s := keyset.Set{Class: keyset.ClassRecovery, Env: testEnv, Version: v, PreviousSHA256: prev}
	for i, k := range r.keys {
		if i == 4 && swapFifth {
			k = r.more
		}
		s.Keys = append(s.Keys, keyset.Key{ID: "recovery-" + strconv.Itoa(i+1), Kind: keyset.KindEd25519,
			Data: base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))})
	}
	return s
}

func sign(t *testing.T, payloadType string, body []byte, by ...recSigner) []byte {
	t.Helper()
	env, err := record.SignEnvelopeAs(payloadType, by[0].id, body, by[0].key)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range by[1:] {
		if env, err = record.AddSignature(env, payloadType, s.id, s.key); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func (r *recFx) env(s keyset.Set, by ...recSigner) []byte {
	r.t.Helper()
	body, err := json.Marshal(s)
	if err != nil {
		r.t.Fatal(err)
	}
	return sign(r.t, keyset.PayloadType, body, by...)
}

func (r *recFx) genesis() []byte {
	return r.env(r.set(keyset.Version{Epoch: 1, Counter: 1}, "", false), r.by(0))
}

func (r *recFx) held(env []byte) *keyset.Held {
	r.t.Helper()
	h, _, err := keyset.Parse(env)
	if err != nil {
		r.t.Fatal(err)
	}
	return &h
}

// next is the version 1.2 set that replaces the fifth key, signed as the rule needs.
func (r *recFx) next(g *keyset.Held) []byte {
	return r.env(r.set(keyset.Version{Epoch: 1, Counter: 2}, g.PayloadSHA256, true), r.by(0), r.by(1), r.by(2), r.replaced())
}

// nextAt is the version 1.2 set that replaces the key at slot with the sixth key, signed by by and
// the new key.
func (r *recFx) nextAt(g *keyset.Held, slot int, by ...recSigner) []byte {
	s := r.set(keyset.Version{Epoch: 1, Counter: 2}, g.PayloadSHA256, false)
	s.Keys[slot].Data = base64.StdEncoding.EncodeToString(r.more.Public().(ed25519.PublicKey))
	return r.env(s, append(by, recSigner{s.Keys[slot].ID, r.more})...)
}

func (r *recFx) statement(env string, epoch uint64, by ...recSigner) []byte {
	body, err := json.Marshal(keyset.Statement{Env: env, Epoch: epoch, IssuedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)})
	if err != nil {
		r.t.Fatal(err)
	}
	return sign(r.t, keyset.EpochPayloadType, body, by...)
}

// bundleKS is a bundle of cells a and b at revision rev, where a carries the key sets, and the spec
// carries the epoch proof.
func (f *fx) bundleKS(rv spec.Revision, proof []byte, sets ...[]byte) mgmtapi.SpecBundle {
	f.t.Helper()
	a := f.cell("a", rv, false)
	for _, s := range sets {
		a.KeySets = append(a.KeySets, s)
	}
	items := []item{f.item(a), f.item(f.cell("b", rv, false))}
	s := spec.Spec{Env: testEnv, Revision: rv, EpochProof: proof}
	for _, it := range items {
		s.Cells = append(s.Cells, it.entry)
	}
	raw, err := spec.Sign(s, f.priv)
	if err != nil {
		f.t.Fatal(err)
	}
	b := mgmtapi.SpecBundle{Spec: raw, Records: map[string]json.RawMessage{}}
	for _, it := range items {
		b.Records[it.name] = it.env
	}
	return b
}

// heldAtGenesis accepts a first spec at (1,2) with the pin as the only recovery set.
func heldAtGenesis(t *testing.T, f *fx, r *recFx) (*State, *keyset.Held) {
	t.Helper()
	pin := r.held(r.genesis())
	st, _, err := Accept(Empty(), f.bundleKS(rev(1, 2), nil, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin))
	if err != nil || st.Recovery == nil || st.Epoch != 0 {
		t.Fatalf("genesis accept: %+v, %v", st, err)
	}
	return st, pin
}

func wantKeyRefusal(t *testing.T, err error, reason, detail string) {
	t.Helper()
	var refused *Refused
	if !errors.As(err, &refused) || refused.Reason != reason || refused.KeyDetail != detail {
		t.Fatalf("error = %v, want %s %s", err, reason, detail)
	}
}

func TestEnvdEpochNeedsStatement(t *testing.T) {
	f, r := newFx(t), newRecFx(t)
	cur, pin := heldAtGenesis(t, f, r)
	other := newRecFx(t)
	three := []recSigner{r.by(0), r.by(1), r.by(2)}
	rows := []struct {
		name   string
		proof  []byte
		detail string
	}{
		{"missing", nil, keyset.DetailMissing},
		{"quorum", r.statement(testEnv, 2, r.by(0), r.by(1)), keyset.DetailQuorum},
		{"foreign_keys", other.statement(testEnv, 2, other.by(0), other.by(1), other.by(2)), keyset.DetailQuorum},
		{"env", r.statement("prod", 2, three...), keyset.DetailEnv},
		{"lower", r.statement(testEnv, 1, three...), keyset.DetailLower},
		{"valid", r.statement(testEnv, 2, three...), ""},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			before := snapshot(cur)
			got, changed, err := Accept(cur, f.bundleKS(rev(2, 1), row.proof, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin))
			if row.detail != "" {
				wantKeyRefusal(t, err, mgmtapi.ReasonEpochUnproven, row.detail)
				if !reflectEqual(snapshot(cur), before) {
					t.Error("a refused spec changed the state")
				}
				return
			}
			if err != nil || !changed || got.Epoch != 2 || got.Revision != rev(2, 1) || !slices.Equal(got.Statement, row.proof) {
				t.Fatalf("got %+v changed=%v err=%v", got, changed, err)
			}
		})
	}
	t.Run("same_epoch_needs_none", func(t *testing.T) {
		got, _, err := Accept(cur, f.bundleKS(rev(1, 3), nil, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin))
		if err != nil || got.Epoch != 0 {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("no_recovery_keeps_old_rule", func(t *testing.T) {
		first, _, err := Accept(Empty(), f.bundleKS(rev(1, 2), nil), testEnv, f.keys())
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := Accept(first, f.bundleKS(rev(2, 1), nil), testEnv, f.keys()); err != nil {
			t.Fatalf("a state with no recovery set refused an epoch rise: %v", err)
		}
	})
}

func TestEnvdAdoptsRecoveryBeforeProof(t *testing.T) {
	f, r := newFx(t), newRecFx(t)
	cur, pin := heldAtGenesis(t, f, r)
	next := r.next(pin)
	// The new fifth key and two old keys sign the statement: it verifies only under the new set.
	proof := r.statement(testEnv, 2, r.by(0), r.by(1), r.replaced())
	got, _, err := Accept(cur, f.bundleKS(rev(2, 1), proof, pin.Envelope, next), testEnv, f.keys(), WithRecoveryPin(pin))
	if err != nil {
		t.Fatal(err)
	}
	if got.Recovery.Set.Version != (keyset.Version{Epoch: 1, Counter: 2}) || got.Epoch != 2 {
		t.Fatalf("recovery %v epoch %d", got.Recovery.Set.Version, got.Epoch)
	}
	t.Run("proof_needs_the_new_set", func(t *testing.T) {
		_, _, err := Accept(cur, f.bundleKS(rev(2, 1), proof, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin))
		wantKeyRefusal(t, err, mgmtapi.ReasonEpochUnproven, keyset.DetailQuorum)
	})
	t.Run("set_by_mgmtd_alone", func(t *testing.T) {
		bad := r.env(r.set(keyset.Version{Epoch: 1, Counter: 2}, pin.PayloadSHA256, true), r.replaced())
		_, _, err := Accept(cur, f.bundleKS(rev(1, 3), nil, pin.Envelope, bad), testEnv, f.keys(), WithRecoveryPin(pin))
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
	})
	t.Run("lower_version_in_chain_is_skipped", func(t *testing.T) {
		again, _, err := Accept(got, f.bundleKS(rev(2, 2), nil, pin.Envelope, next), testEnv, f.keys(), WithRecoveryPin(pin))
		if err != nil || again.Recovery.Set.Version.Counter != 2 {
			t.Fatalf("got %+v, %v", again, err)
		}
	})
}

func TestEnvdRecoveryPinGenesisOnly(t *testing.T) {
	f, r := newFx(t), newRecFx(t)
	pin := r.held(r.genesis())
	rogue := newRecFx(t)
	rogueGenesis := rogue.genesis()
	t.Run("rogue_genesis_refused", func(t *testing.T) {
		_, _, err := Accept(Empty(), f.bundleKS(rev(1, 2), nil, rogueGenesis), testEnv, f.keys(), WithRecoveryPin(pin))
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailConflict)
	})
	t.Run("no_pin_no_genesis", func(t *testing.T) {
		got, _, err := Accept(Empty(), f.bundleKS(rev(1, 2), nil, rogueGenesis), testEnv, f.keys())
		if err != nil || got.Recovery != nil {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("held_genesis_must_equal_pin", func(t *testing.T) {
		cur, _ := heldAtGenesis(t, f, r)
		otherPin := rogue.held(rogueGenesis)
		_, _, err := Accept(cur, f.bundleKS(rev(1, 3), nil, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(otherPin))
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailConflict)
	})
	t.Run("held_set_ignores_another_pin", func(t *testing.T) {
		cur, _ := heldAtGenesis(t, f, r)
		cur, _, err := Accept(cur, f.bundleKS(rev(1, 3), nil, r.next(pin)), testEnv, f.keys(), WithRecoveryPin(pin))
		if err != nil || cur.Recovery.Set.Version.Counter != 2 {
			t.Fatalf("got %+v, %v", cur, err)
		}
		otherPin := rogue.held(rogueGenesis)
		got, _, err := Accept(cur, f.bundleKS(rev(1, 4), nil, r.next(pin)), testEnv, f.keys(), WithRecoveryPin(otherPin))
		if err != nil || got.Recovery.Set.Version.Counter != 2 {
			t.Fatalf("got %+v, %v", got, err)
		}
	})
	t.Run("pin_rules", func(t *testing.T) {
		if _, err := ParseRecoveryPin(r.genesis(), testEnv); err != nil {
			t.Fatal(err)
		}
		if _, err := ParseRecoveryPin(r.next(pin), testEnv); err == nil {
			t.Error("a version 1.2 set passed as a pin")
		}
		if _, err := ParseRecoveryPin(r.genesis(), "prod"); err == nil {
			t.Error("a pin of another env passed")
		}
		if _, err := ParseRecoveryPin([]byte("{"), testEnv); err == nil {
			t.Error("garbage passed as a pin")
		}
	})
}

func TestEnvdKeepsMarkOnNewKey(t *testing.T) {
	old, fresh := newFx(t), newFx(t)
	r := newRecFx(t)
	cur, pin := heldAtGenesis(t, old, r)
	three := []recSigner{r.by(0), r.by(1), r.by(2)}
	proof := r.statement(testEnv, 2, three...)
	cur, _, err := Accept(cur, old.bundleKS(rev(2, 5), proof, pin.Envelope), testEnv, old.keys(), WithRecoveryPin(pin))
	if err != nil {
		t.Fatal(err)
	}
	c := fake.NewClientset()
	if err := NewConfigMapStore(c, testNS, testName, testEnv, old.keys(), newLog(io.Discard)).Save(t.Context(), cur); err != nil {
		t.Fatal(err)
	}
	var logs syncBuffer
	moved := NewConfigMapStore(c, testNS, testName, testEnv, fresh.keys(), newLog(&logs))
	kept, err := moved.Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if kept.Revision != rev(2, 5) || kept.Recovery == nil || kept.Epoch != 2 || len(kept.SpecEnvelope) != 0 {
		t.Fatalf("kept state %+v", kept)
	}
	if logs.count("state_reset") != 0 || logs.count("state_key_changed") != 1 {
		t.Errorf("logs: state_reset %d, state_key_changed %d", logs.count("state_reset"), logs.count("state_key_changed"))
	}
	for _, row := range []struct {
		name   string
		rv     spec.Revision
		reason string
	}{{"below", rev(2, 4), mgmtapi.ReasonRevisionOld}, {"lower_epoch", rev(1, 9), mgmtapi.ReasonRevisionOld}} {
		t.Run(row.name, func(t *testing.T) {
			_, _, err := Accept(kept, fresh.bundleKS(row.rv, nil, pin.Envelope), testEnv, fresh.keys(), WithRecoveryPin(pin))
			var refused *Refused
			if !errors.As(err, &refused) || refused.Reason != row.reason {
				t.Fatalf("error = %v, want %s", err, row.reason)
			}
		})
	}
	t.Run("above_replaces_the_store", func(t *testing.T) {
		got, _, err := Accept(kept, fresh.bundleKS(rev(2, 6), nil, pin.Envelope), testEnv, fresh.keys(), WithRecoveryPin(pin))
		if err != nil || got.Revision != rev(2, 6) {
			t.Fatalf("got %+v, %v", got, err)
		}
		if err := moved.Save(t.Context(), got); err != nil {
			t.Fatal(err)
		}
		if back, err := moved.Load(t.Context()); err != nil || back.Revision != rev(2, 6) || back.Recovery == nil || back.Epoch != 2 {
			t.Fatalf("after save: %+v, %v", back, err)
		}
	})
	t.Run("epoch_up_after_key_change_needs_statement", func(t *testing.T) {
		_, _, err := Accept(kept, fresh.bundleKS(rev(3, 1), nil, pin.Envelope), testEnv, fresh.keys(), WithRecoveryPin(pin))
		wantKeyRefusal(t, err, mgmtapi.ReasonEpochUnproven, keyset.DetailMissing)
	})
}

func TestEnvdStoresKeysAtomically(t *testing.T) {
	f, r := newFx(t), newRecFx(t)
	cur, _ := heldAtGenesis(t, f, r)
	c := fake.NewClientset()
	s := NewConfigMapStore(c, testNS, testName, testEnv, f.keys(), newLog(io.Discard))
	if err := s.Save(t.Context(), cur); err != nil {
		t.Fatal(err)
	}
	cm := liveConfigMap(t, c)
	if cm.Data[KeysetsKey] != string(cur.Recovery.Envelope) || cm.Data[SpecKey] == "" {
		t.Fatalf("keys %q", cm.Data[KeysetsKey])
	}
	if _, clean, err := s.Peek(t.Context()); err != nil || !clean {
		t.Fatalf("Peek clean=%v err=%v", clean, err)
	}
}

func keysHarness(t *testing.T, r *recFx, build func(f *fx, pin *keyset.Held) mgmtapi.SpecBundle) *harness {
	t.Helper()
	return newHarnessWith(t, 2, func(f *fx) (mgmtapi.SpecBundle, *State) {
		return build(f, r.held(r.genesis())), nil
	}, func(c *PullerConfig) { c.RecoveryPin = r.held(r.genesis()) })
}

func TestEnvdReportsKeysets(t *testing.T) {
	r := newRecFx(t)
	h := keysHarness(t, r, func(f *fx, pin *keyset.Held) mgmtapi.SpecBundle { return f.bundleKS(rev(1, 2), nil, pin.Envelope) })
	runRounds(t, h.p, h.clk)
	reps := h.up.got()
	if len(reps) == 0 {
		t.Fatal("no report")
	}
	for _, rep := range reps {
		if rep.KeySets != (keyset.Version{Epoch: 1, Counter: 1}) || rep.Epoch != 0 {
			t.Errorf("at genesis: keySets %v epoch %d", rep.KeySets, rep.Epoch)
		}
	}
	// A spec at epoch 2 with a statement and the next recovery set.
	pin := r.held(r.genesis())
	proof := r.statement(testEnv, 2, r.by(0), r.by(1), r.replaced())
	h.up.set(h.f.bundleKS(rev(2, 1), proof, pin.Envelope, r.next(pin)))
	h.clk.sleeps, h.clk.stop = nil, 2
	runRounds(t, h.p, h.clk)
	reps = h.up.got()
	last := reps[len(reps)-1]
	if last.KeySets != (keyset.Version{Epoch: 1, Counter: 2}) || last.Epoch != 2 || last.Applied != rev(2, 1) {
		t.Errorf("after the statement: %+v", last)
	}
}

func TestEnvdReportsRevoked(t *testing.T) {
	r := newRecFx(t)
	h := keysHarness(t, r, func(f *fx, pin *keyset.Held) mgmtapi.SpecBundle {
		a, b, c := f.cell("a", rev(1, 2), false), f.cell("b", rev(1, 2), true), f.cell("c", rev(1, 2), true)
		items := []item{f.item(a), f.item(b), f.item(c)}
		return f.bundle(rev(1, 2), items, nil)
	})
	runRounds(t, h.p, h.clk)
	reps := h.up.got()
	if len(reps) == 0 {
		t.Fatal("no report")
	}
	if got := reps[len(reps)-1].Revoked; !slices.Equal(got, []string{"b", "c"}) {
		t.Errorf("revoked %v", got)
	}
}

func TestEnvdEpochRefusedMetric(t *testing.T) {
	r := newRecFx(t)
	h := newHarnessWith(t, 4, func(f *fx) (mgmtapi.SpecBundle, *State) {
		st, _ := heldAtGenesis(t, f, r)
		return f.bundleKS(rev(2, 1), nil, r.genesis()), st
	}, func(c *PullerConfig) { c.RecoveryPin = r.held(r.genesis()) })
	runRounds(t, h.p, h.clk)
	sum, ok := h.metric(t, "envd.epoch.refused").(metricdata.Sum[int64])
	if !ok || len(sum.DataPoints) != 1 {
		t.Fatalf("metric %+v", h.metric(t, "envd.epoch.refused"))
	}
	dp := sum.DataPoints[0]
	if v, _ := dp.Attributes.Value("detail"); v.AsString() != keyset.DetailMissing || dp.Value != 4 {
		t.Errorf("detail %q value %d", v.AsString(), dp.Value)
	}
	reps := h.up.got()
	if last := reps[len(reps)-1]; last.LastRefusal == nil || last.LastRefusal.Reason != mgmtapi.ReasonEpochUnproven || last.Applied != rev(1, 2) {
		t.Errorf("report %+v", last)
	}
	if h.store.state.Revision != rev(1, 2) {
		t.Errorf("the refused spec changed the store: %v", h.store.state.Revision)
	}
}

// snapshot returns a deep copy of st, so that a later change to its maps shows.
func snapshot(st *State) State {
	c := *st
	c.Records = maps.Clone(st.Records)
	c.Cells = maps.Clone(st.Cells)
	c.Marks = maps.Clone(st.Marks)
	c.Steps = maps.Clone(st.Steps)
	c.Statement = slices.Clone(st.Statement)
	for k, v := range c.Records {
		c.Records[k] = slices.Clone(v)
	}
	return c
}

// rotatedStatementSigner holds a state at epoch 2 whose statement recovery-1, 2 and 3 signed, then
// rotates recovery-5 for recovery-1's slot: the new set holds the statement no more.
func rotatedStatementSigner(t *testing.T) (*fx, *recFx, *State, *keyset.Held) {
	t.Helper()
	f, r := newFx(t), newRecFx(t)
	cur, pin := heldAtGenesis(t, f, r)
	proof := r.statement(testEnv, 2, r.by(0), r.by(1), r.by(2))
	cur, _, err := Accept(cur, f.bundleKS(rev(2, 1), proof, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin))
	if err != nil || cur.Epoch != 2 || len(cur.Statement) == 0 {
		t.Fatalf("epoch 2: %+v, %v", cur, err)
	}
	// The change replaces the first key. Signers: keys 2, 3, 4 and the new key.
	next := r.nextAt(pin, 0, r.by(1), r.by(2), r.by(3))
	cur, _, err = Accept(cur, f.bundleKS(rev(2, 2), nil, pin.Envelope, next), testEnv, f.keys(), WithRecoveryPin(pin))
	if err != nil {
		t.Fatalf("rotation: %v", err)
	}
	return f, r, cur, pin
}

func TestEnvdKeepsEpochFloorOnSignerRotation(t *testing.T) {
	f, r, cur, pin := rotatedStatementSigner(t)
	if cur.Epoch != 2 || len(cur.Statement) != 0 || cur.Recovery.Set.Version.Counter != 2 {
		t.Fatalf("after the rotation: epoch %d statement %d bytes", cur.Epoch, len(cur.Statement))
	}
	c := fake.NewClientset()
	s := NewConfigMapStore(c, testNS, testName, testEnv, f.keys(), newLog(io.Discard))
	if err := s.Save(t.Context(), cur); err != nil {
		t.Fatal(err)
	}
	if _, clean, err := s.Peek(t.Context()); err != nil || !clean {
		t.Fatalf("Peek clean=%v err=%v: the store would drift every round", clean, err)
	}
	back, err := s.Load(t.Context())
	if err != nil || back.Epoch != 2 || len(back.Statement) != 0 {
		t.Fatalf("reload: %+v, %v", back, err)
	}
	t.Run("epoch_3_needs_a_new_statement", func(t *testing.T) {
		_, _, err := Accept(back, f.bundleKS(rev(3, 1), nil, pin.Envelope, r.nextAt(pin, 0, r.by(1), r.by(2), r.by(3))), testEnv, f.keys(), WithRecoveryPin(pin))
		wantKeyRefusal(t, err, mgmtapi.ReasonEpochUnproven, keyset.DetailMissing)
	})
	t.Run("reported_epoch_survives_a_restart", func(t *testing.T) {
		h := newHarnessWith(t, 1, func(f *fx) (mgmtapi.SpecBundle, *State) { return f.bundleKS(rev(2, 2), nil), back }, nil)
		runRounds(t, h.p, h.clk)
		reps := h.up.got()
		if len(reps) == 0 || reps[len(reps)-1].Epoch != 2 {
			t.Fatalf("reports %+v", reps)
		}
	})
}

func TestEnvdFloorIgnoresZeroedAnnotations(t *testing.T) {
	_, f, r := func() (int, *fx, *recFx) { return 0, newFx(t), newRecFx(t) }()
	cur, pin := heldAtGenesis(t, f, r)
	proof := r.statement(testEnv, 2, r.by(0), r.by(1), r.by(2))
	cur, _, err := Accept(cur, f.bundleKS(rev(2, 1), proof, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin))
	if err != nil {
		t.Fatal(err)
	}
	zeroed := Empty()
	zeroed.Recovery, zeroed.Statement, zeroed.Epoch = cur.Recovery, cur.Statement, cur.Epoch
	_, _, err = Accept(zeroed, f.bundleKS(rev(3, 1), nil, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin))
	wantKeyRefusal(t, err, mgmtapi.ReasonEpochUnproven, keyset.DetailMissing)
	if _, _, err := Accept(zeroed, f.bundleKS(rev(2, 1), nil, pin.Envelope), testEnv, f.keys(), WithRecoveryPin(pin)); err != nil {
		t.Fatalf("a spec at the floor needs no proof: %v", err)
	}
}

func TestEnvdReportsPinBeforeFirstAccept(t *testing.T) {
	r := newRecFx(t)
	h := newHarnessWith(t, 1, func(f *fx) (mgmtapi.SpecBundle, *State) { return f.bundleKS(rev(1, 2), nil), nil },
		func(c *PullerConfig) { c.RecoveryPin = r.held(r.genesis()) })
	h.up.failGet.Store(true)
	runRounds(t, h.p, h.clk)
	reps := h.up.got()
	if len(reps) == 0 || reps[0].KeySets != (keyset.Version{Epoch: 1, Counter: 1}) {
		t.Fatalf("reports %+v", reps)
	}
}
