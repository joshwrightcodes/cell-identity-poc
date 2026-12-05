package hostsvc

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
)

func signSpecAt(t *testing.T, priv ed25519.PrivateKey, env string, epoch, counter uint64, cellCounter uint64) []byte {
	t.Helper()
	sp := spec.Spec{Env: env, Revision: spec.Revision{Epoch: epoch, Counter: counter}}
	if cellCounter > 0 {
		sp.Cells = []spec.Entry{{Name: "dev-cell-1", Revision: spec.Revision{Epoch: epoch, Counter: cellCounter}, RecordSHA256: strings.Repeat("0", 64)}}
	}
	out, err := spec.Sign(sp, priv)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func putDetail(t *testing.T, s *SpecStore, env []byte) string {
	t.Helper()
	_, err := s.Put(env)
	if err == nil {
		return ""
	}
	return detailOfCheck(t, err)
}

func TestSpecStore(t *testing.T) {
	t.Run("accepts_and_keeps_highest", func(t *testing.T) {
		e := newStepEnv(t)
		if putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 5, 0)) != "" {
			t.Fatal("first spec refused")
		}
		if putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 6, 0)) != "" {
			t.Fatal("higher spec refused")
		}
		if sp, ok := e.spec.Current(); !ok || sp.Revision.Counter != 6 {
			t.Fatalf("Current = %v %v, want counter 6", sp.Revision, ok)
		}
	})
	t.Run("older_spec_refused", func(t *testing.T) {
		e := newStepEnv(t)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 5, 0))
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 4, 0)); got != step.DetailRevisionOld {
			t.Errorf("detail = %q, want revision_old", got)
		}
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 0+1, 1, 0)); got != step.DetailRevisionOld {
			t.Errorf("lower counter, same epoch: %q", got)
		}
		if sp, _ := e.spec.Current(); sp.Revision.Counter != 5 {
			t.Errorf("revision moved back to %v", sp.Revision)
		}
	})
	t.Run("higher_epoch_beats_counter", func(t *testing.T) {
		e := newStepEnv(t)
		r := newRecoveryFx(t)
		e.openWithRecovery(r)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 50, 0))
		proof := r.statement("dev", 2, r.by(0), r.by(1), r.by(2))
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, proof)); got != "" {
			t.Errorf("a higher epoch with a low counter and a quorum statement: %q", got)
		}
	})
	t.Run("other_env", func(t *testing.T) {
		e := newStepEnv(t)
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "prod", 1, 1, 0)); got != step.DetailEnvMismatch {
			t.Errorf("detail = %q, want env_mismatch", got)
		}
		if _, ok := e.spec.Current(); ok {
			t.Error("a spec of another env was kept")
		}
	})
	t.Run("unsigned", func(t *testing.T) {
		e := newStepEnv(t)
		_, rogue := newKey(t)
		if got := putDetail(t, e.spec, signSpecAt(t, rogue, "dev", 1, 1, 0)); got != step.DetailSignatureInvalid {
			t.Errorf("rogue key: %q, want signature_invalid", got)
		}
		if got := putDetail(t, e.spec, stripSignatures(t, signSpecAt(t, e.priv, "dev", 1, 1, 0))); got != step.DetailSignatureInvalid {
			t.Errorf("no signature: %q, want signature_invalid", got)
		}
		if got := putDetail(t, e.spec, []byte("{")); got != step.DetailPayloadInvalid {
			t.Errorf("garbage: %q, want payload_invalid", got)
		}
		if _, ok := e.spec.Current(); ok {
			t.Error("a bad spec was kept")
		}
	})
	t.Run("survives_reopen", func(t *testing.T) {
		e := newStepEnv(t)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 7, 0))
		s2, err := OpenSpecStore(e.dir, e.getKeys, "dev")
		if err != nil {
			t.Fatal(err)
		}
		if sp, ok := s2.Current(); !ok || sp.Revision.Counter != 7 {
			t.Fatalf("after reopen: %v %v", sp.Revision, ok)
		}
		if got := putDetail(t, s2, signSpecAt(t, e.priv, "dev", 1, 6, 0)); got != step.DetailRevisionOld {
			t.Errorf("an older spec after reopen: %q, want revision_old", got)
		}
		fi, err := os.Stat(filepath.Join(e.dir, "spec.json"))
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("spec.json: %v mode %v", err, fi)
		}
	})
	t.Run("resets_on_key_change", func(t *testing.T) {
		e := newStepEnv(t)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 3, 9, 0))
		newPub, newPriv := newKey(t)
		// While the old key is still trusted, a lower revision from a second key is refused.
		e.setKeys(e.pub, newPub)
		if got := putDetail(t, e.spec, signSpecAt(t, newPriv, "dev", 1, 1, 0)); got != step.DetailRevisionOld {
			t.Errorf("old key still trusted: %q, want revision_old", got)
		}
		// After the old key leaves, a lower revision under the new key resets the mark.
		e.setKeys(newPub)
		if got := putDetail(t, e.spec, signSpecAt(t, newPriv, "dev", 1, 1, 0)); got != "" {
			t.Errorf("after the key changed: %q, want accepted", got)
		}
		if sp, _ := e.spec.Current(); sp.Revision != (spec.Revision{Epoch: 1, Counter: 1}) {
			t.Errorf("Current = %v after reset", sp.Revision)
		}
		if got := putDetail(t, e.spec, signSpecAt(t, newPriv, "dev", 1, 0+1, 0)); got != "" {
			t.Errorf("same spec again after reset: %q", got)
		}
	})
	t.Run("stored_spec_of_replaced_key_is_ignored_on_open", func(t *testing.T) {
		e := newStepEnv(t)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 3, 9, 0))
		newPub, _ := newKey(t)
		e.setKeys(newPub)
		s2, err := OpenSpecStore(e.dir, e.getKeys, "dev")
		if err != nil {
			t.Fatal(err)
		}
		if _, ok := s2.Current(); ok {
			t.Error("a spec that no trusted key verifies was loaded")
		}
	})
	t.Run("same_spec_again", func(t *testing.T) {
		e := newStepEnv(t)
		env := signSpecAt(t, e.priv, "dev", 1, 5, 0)
		ch := e.spec.Subscribe()
		if _, err := e.spec.Put(env); err != nil {
			t.Fatal(err)
		}
		<-ch
		path := filepath.Join(e.dir, "spec.json")
		before, _ := os.Stat(path)
		time.Sleep(20 * time.Millisecond)
		// The same revision and payload under a fresh signature is the same spec.
		again := signSpecAt(t, e.priv, "dev", 1, 5, 0)
		if _, err := e.spec.Put(again); err != nil {
			t.Fatalf("same spec again: %v", err)
		}
		after, _ := os.Stat(path)
		if !after.ModTime().Equal(before.ModTime()) {
			t.Error("spec.json was written again")
		}
		select {
		case <-ch:
		default:
			t.Error("the same spec sent no Subscribe event: a repeated push must show that nothing is newer")
		}
	})
	t.Run("same_revision_other_bytes", func(t *testing.T) {
		e := newStepEnv(t)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 5, 0))
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 5, 3)); got != step.DetailRevisionOld {
			t.Errorf("detail = %q, want revision_old", got)
		}
	})
	t.Run("subscribe_latest_wins", func(t *testing.T) {
		e := newStepEnv(t)
		ch := e.spec.Subscribe()
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 1, 0))
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 2, 0))
		if sp := <-ch; sp.Revision.Counter != 2 {
			t.Errorf("event revision = %v, want the latest", sp.Revision)
		}
	})
}

type recoveryFx struct {
	t    *testing.T
	keys [5]ed25519.PrivateKey
	more ed25519.PrivateKey
}

type recoverySigner struct {
	id  string
	key ed25519.PrivateKey
}

func newRecoveryFx(t *testing.T) *recoveryFx {
	t.Helper()
	r := &recoveryFx{t: t}
	for i := range r.keys {
		_, r.keys[i], _ = ed25519.GenerateKey(rand.Reader)
	}
	_, r.more, _ = ed25519.GenerateKey(rand.Reader)
	return r
}

func (r *recoveryFx) by(i int) recoverySigner {
	return recoverySigner{"recovery-" + strconv.Itoa(i+1), r.keys[i]}
}

func (r *recoveryFx) replaced() recoverySigner { return recoverySigner{"recovery-5", r.more} }

func (r *recoveryFx) set(v keyset.Version, prev string, swapFifth bool) keyset.Set {
	s := keyset.Set{Class: keyset.ClassRecovery, Env: "dev", Version: v, PreviousSHA256: prev}
	for i, k := range r.keys {
		if i == 4 && swapFifth {
			k = r.more
		}
		s.Keys = append(s.Keys, keyset.Key{ID: "recovery-" + strconv.Itoa(i+1), Kind: keyset.KindEd25519,
			Data: base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))})
	}
	return s
}

func (r *recoveryFx) sign(payloadType string, body []byte, by ...recoverySigner) []byte {
	r.t.Helper()
	env, err := record.SignEnvelopeAs(payloadType, by[0].id, body, by[0].key)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, s := range by[1:] {
		if env, err = record.AddSignature(env, payloadType, s.id, s.key); err != nil {
			r.t.Fatal(err)
		}
	}
	return env
}

func (r *recoveryFx) envelope(s keyset.Set, by ...recoverySigner) []byte {
	r.t.Helper()
	body, err := json.Marshal(s)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.sign(keyset.PayloadType, body, by...)
}

func (r *recoveryFx) genesis() []byte {
	return r.envelope(r.set(keyset.Version{Epoch: 1, Counter: 1}, "", false), r.by(0))
}

// next is the version 1.2 set that replaces the fifth key.
func (r *recoveryFx) next(genesis []byte) []byte {
	h, _, err := keyset.Parse(genesis)
	if err != nil {
		r.t.Fatal(err)
	}
	return r.envelope(r.set(keyset.Version{Epoch: 1, Counter: 2}, h.PayloadSHA256, true), r.by(0), r.by(1), r.by(2), r.replaced())
}

func (r *recoveryFx) statement(env string, epoch uint64, by ...recoverySigner) []byte {
	body, err := json.Marshal(keyset.Statement{Env: env, Epoch: epoch, IssuedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)})
	if err != nil {
		r.t.Fatal(err)
	}
	return r.sign(keyset.EpochPayloadType, body, by...)
}

// writeDir writes the pin, and the chain when it is not nil, to a new recovery directory.
func (r *recoveryFx) writeDir(genesis []byte, chain ...[]byte) string {
	r.t.Helper()
	dir := r.t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, RecoveryPinFile), genesis, 0o644); err != nil {
		r.t.Fatal(err)
	}
	if len(chain) > 0 {
		var list []json.RawMessage
		for _, c := range chain {
			list = append(list, c)
		}
		raw, _ := json.Marshal(list)
		if err := os.WriteFile(filepath.Join(dir, RecoveryChainFile), raw, 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	return dir
}

func signSpecProof(t *testing.T, priv ed25519.PrivateKey, epoch, counter uint64, proof []byte) []byte {
	t.Helper()
	out, err := spec.Sign(spec.Spec{Env: "dev", Revision: spec.Revision{Epoch: epoch, Counter: counter}, EpochProof: proof}, priv)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// writeCurrent writes the current pin into dir.
func (r *recoveryFx) writeCurrent(dir string, current []byte) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(dir, RecoveryCurrentFile), current, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func openIn(t *testing.T, e *stepEnv, dir string) *SpecStore {
	t.Helper()
	s, err := OpenSpecStore(e.dir, e.getKeys, "dev", WithRecovery(RecoveryFromDir(dir)))
	if err != nil {
		t.Fatal(err)
	}
	s.SetLogger(discardLog())
	return s
}

// openWithRecovery replaces the store of the fixture with one that holds the genesis of r.
func (e *stepEnv) openWithRecovery(r *recoveryFx, chain ...[]byte) {
	e.t.Helper()
	dir := r.writeDir(r.genesis(), chain...)
	s, err := OpenSpecStore(e.dir, e.getKeys, "dev", WithRecovery(RecoveryFromDir(dir)))
	if err != nil {
		e.t.Fatal(err)
	}
	s.SetLogger(discardLog())
	e.spec = s
}

func TestSpecStoreEpochNeedsStatement(t *testing.T) {
	r := newRecoveryFx(t)
	other := newRecoveryFx(t)
	three := []recoverySigner{r.by(0), r.by(1), r.by(2)}
	rows := []struct {
		name   string
		proof  []byte
		refuse bool
	}{
		{"missing", nil, true},
		{"two_signatures", r.statement("dev", 2, r.by(0), r.by(1)), true},
		{"foreign_keys", other.statement("dev", 2, other.by(0), other.by(1), other.by(2)), true},
		{"env", r.statement("prod", 2, three...), true},
		{"lower", r.statement("dev", 1, three...), true},
		{"quorum", r.statement("dev", 2, three...), false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			e := newStepEnv(t)
			e.openWithRecovery(r)
			if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 5, 0)); got != "" {
				t.Fatalf("first spec: %q", got)
			}
			got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, row.proof))
			cur, _ := e.spec.Current()
			if row.refuse {
				if got != step.DetailEpochUnproven || cur.Revision != (spec.Revision{Epoch: 1, Counter: 5}) {
					t.Fatalf("detail %q, current %v, want epoch_unproven and 1.5", got, cur.Revision)
				}
				return
			}
			if got != "" || cur.Revision.Epoch != 2 {
				t.Fatalf("detail %q, current %v, want an accepted 2.1", got, cur.Revision)
			}
		})
	}
	t.Run("same_epoch_needs_none", func(t *testing.T) {
		e := newStepEnv(t)
		e.openWithRecovery(r)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 5, 0))
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 6, 0)); got != "" {
			t.Fatalf("same epoch: %q", got)
		}
	})
	t.Run("empty_store_needs_proof_above_genesis", func(t *testing.T) {
		e := newStepEnv(t)
		e.openWithRecovery(r)
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 3, 1, r.statement("dev", 3, r.by(0), r.by(1)))); got != step.DetailEpochUnproven {
			t.Fatalf("a forced epoch on an empty store: %q", got)
		}
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, three...))); got != "" {
			t.Fatalf("a proven epoch on an empty store: %q", got)
		}
	})
	t.Run("statement_of_newer_set_needs_chain", func(t *testing.T) {
		replaced := r.statement("dev", 2, r.by(0), r.by(1), r.replaced())
		e := newStepEnv(t)
		e.openWithRecovery(r)
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, replaced)); got != step.DetailEpochUnproven {
			t.Fatalf("without the chain: %q", got)
		}
		e = newStepEnv(t)
		e.openWithRecovery(r, r.genesis(), r.next(r.genesis()))
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, replaced)); got != "" {
			t.Fatalf("with the chain: %q", got)
		}
	})
	t.Run("bad_pin_fails_closed", func(t *testing.T) {
		e := newStepEnv(t)
		dir := r.writeDir([]byte("{"))
		s, err := OpenSpecStore(e.dir, e.getKeys, "dev", WithRecovery(RecoveryFromDir(dir)))
		if err != nil {
			t.Fatal(err)
		}
		s.SetLogger(discardLog())
		if got := putDetail(t, s, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, three...))); got != step.DetailEpochUnproven {
			t.Fatalf("a pin that does not parse: %q", got)
		}
	})
	t.Run("no_recovery_keeps_old_rule", func(t *testing.T) {
		e := newStepEnv(t)
		e.spec.Put(signSpecAt(t, e.priv, "dev", 1, 5, 0))
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 2, 1, 0)); got != "" {
			t.Fatalf("a store with no recovery set refused an epoch rise: %q", got)
		}
	})
	t.Run("reopen_keeps_floor", func(t *testing.T) {
		e := newStepEnv(t)
		e.openWithRecovery(r)
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 3, 1, r.statement("dev", 3, three...))); got != "" {
			t.Fatalf("proven epoch 3: %q", got)
		}
		s2 := openIn(t, e, r.writeDir(r.genesis()))
		if cur, ok := s2.Current(); !ok || cur.Revision != (spec.Revision{Epoch: 3, Counter: 1}) {
			t.Fatalf("after reopen: %v %v, want 3.1", cur.Revision, ok)
		}
		if got := putDetail(t, s2, signSpecProof(t, e.priv, 2, 9, r.statement("dev", 2, three...))); got != step.DetailRevisionOld {
			t.Fatalf("a lower proven epoch after reopen: %q, want revision_old", got)
		}
		if got := putDetail(t, s2, signSpecProof(t, e.priv, 4, 1, r.statement("dev", 4, r.by(0), r.by(1)))); got != step.DetailEpochUnproven {
			t.Fatalf("a forced epoch after reopen: %q", got)
		}
	})
	t.Run("chain_with_a_gap_keeps_the_held_set", func(t *testing.T) {
		gap := r.envelope(r.set(keyset.Version{Epoch: 1, Counter: 3}, strings.Repeat("0", 64), true), r.by(0), r.by(1), r.by(2), r.replaced())
		e := newStepEnv(t)
		e.openWithRecovery(r, r.genesis(), gap)
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, r.by(0), r.by(1), r.replaced()))); got != step.DetailEpochUnproven {
			t.Fatalf("a key of a set behind a gap: %q", got)
		}
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, three...))); got != "" {
			t.Fatalf("the held set after a gap: %q", got)
		}
	})
	t.Run("forged_link_before_the_real_link", func(t *testing.T) {
		forged := other.envelope(other.set(keyset.Version{Epoch: 1, Counter: 2}, hostGenesisSHA(t, r), true), other.by(0), other.by(1), other.by(2), other.replaced())
		e := newStepEnv(t)
		e.openWithRecovery(r, r.genesis(), forged, r.next(r.genesis()))
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, other.statement("dev", 2, other.by(0), other.by(1), other.by(2)))); got != step.DetailEpochUnproven {
			t.Fatalf("a statement of the forged set: %q", got)
		}
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, r.by(0), r.by(1), r.replaced()))); got != "" {
			t.Fatalf("the real link after a forged one: %q", got)
		}
	})
	t.Run("current_pin_retires_the_old_key", func(t *testing.T) {
		dir := r.writeDir(r.genesis())
		r.writeCurrent(dir, r.next(r.genesis()))
		e := newStepEnv(t)
		e.spec = openIn(t, e, dir)
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, r.by(0), r.by(1), r.by(4)))); got != step.DetailEpochUnproven {
			t.Fatalf("a retired key: %q", got)
		}
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, r.by(0), r.by(1), r.replaced()))); got != "" {
			t.Fatalf("the current key: %q", got)
		}
	})
	t.Run("current_pin_with_no_signature_sets_no_floor", func(t *testing.T) {
		unsigned := r.envelope(r.set(keyset.Version{Epoch: 9, Counter: 1}, hostGenesisSHA(t, r), false), recoverySigner{"recovery-1", other.keys[0]})
		dir := r.writeDir(r.genesis())
		r.writeCurrent(dir, unsigned)
		e := newStepEnv(t)
		e.spec = openIn(t, e, dir)
		for _, epoch := range []uint64{3, 9} {
			if got := putDetail(t, e.spec, signSpecProof(t, e.priv, epoch, 1, nil)); got != step.DetailEpochUnproven {
				t.Fatalf("epoch %d with no statement under an unsigned current pin: %q", epoch, got)
			}
		}
		if got := putDetail(t, e.spec, signSpecProof(t, e.priv, 2, 1, r.statement("dev", 2, three...))); got != "" {
			t.Fatalf("a proven epoch 2: %q", got)
		}
	})
	t.Run("broken_pin_refuses_only_a_rise", func(t *testing.T) {
		e := newStepEnv(t)
		e.spec = openIn(t, e, r.writeDir([]byte("{")))
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 5, 0)); got != "" {
			t.Fatalf("a spec at the base epoch: %q", got)
		}
		if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 1, 5, 0)); got != "" {
			t.Fatalf("a repush of the stored spec: %q", got)
		}
	})
	t.Run("reopen_drops_unproven_epoch", func(t *testing.T) {
		e := newStepEnv(t)
		forced := signSpecProof(t, e.priv, 3, 1, r.statement("dev", 3, r.by(0), r.by(1)))
		if got := putDetail(t, e.spec, forced); got != "" {
			t.Fatalf("the old rule refused the forced spec: %q", got)
		}
		dir := r.writeDir(r.genesis())
		s2, err := OpenSpecStore(e.dir, e.getKeys, "dev", WithRecovery(RecoveryFromDir(dir)))
		if err != nil {
			t.Fatal(err)
		}
		s2.SetLogger(discardLog())
		if cur, ok := s2.Current(); ok {
			t.Fatalf("the store kept the unproven epoch %v", cur.Revision)
		}
		good := signSpecProof(t, e.priv, 2, 2, r.statement("dev", 2, three...))
		if got := putDetail(t, s2, good); got != "" {
			t.Fatalf("a proven spec below the forced epoch: %q", got)
		}
		s3, err := OpenSpecStore(e.dir, e.getKeys, "dev", WithRecovery(RecoveryFromDir(dir)))
		if err != nil {
			t.Fatal(err)
		}
		if cur, ok := s3.Current(); !ok || cur.Revision != (spec.Revision{Epoch: 2, Counter: 2}) {
			t.Fatalf("a proven stored epoch after reopen: %v %v", cur.Revision, ok)
		}
	})
}

func TestSpecStoreReset(t *testing.T) {
	e := newStepEnv(t)
	e.spec.Put(signSpecAt(t, e.priv, "dev", 3, 1, 0))
	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	moved, err := e.spec.Reset(now)
	if err != nil || moved != "spec.json.20261206T100000Z" {
		t.Fatalf("Reset = %q, %v", moved, err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, moved)); err != nil {
		t.Errorf("the moved file is gone: %v", err)
	}
	if _, err := os.Stat(filepath.Join(e.dir, "spec.json")); !os.IsNotExist(err) {
		t.Errorf("spec.json stays: %v", err)
	}
	if _, ok := e.spec.Current(); ok {
		t.Error("the store keeps the spec")
	}
	if got := putDetail(t, e.spec, signSpecAt(t, e.priv, "dev", 2, 2, 0)); got != "" {
		t.Errorf("a lower revision after the reset: %q", got)
	}
	if moved, err := e.spec.Reset(now.Add(time.Second)); err != nil || moved != "spec.json.20261206T100001Z" {
		t.Errorf("Reset after a new Put = %q, %v", moved, err)
	}
	if moved, err := e.spec.Reset(now.Add(2 * time.Second)); err != nil || moved != "" {
		t.Errorf("Reset of an empty store = %q, %v", moved, err)
	}
}

func hostGenesisSHA(t *testing.T, r *recoveryFx) string {
	t.Helper()
	h, _, err := keyset.Parse(r.genesis())
	if err != nil {
		t.Fatal(err)
	}
	return h.PayloadSHA256
}
