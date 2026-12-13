package envd

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

// currentFx is a recovery history whose link 1.2 never reaches envd: the genesis, 1.2 (a), and the current set 1.3 (c).
type currentFx struct {
	f      *fx
	r      *recFx
	pin    *keyset.Held
	a      *keyset.Held
	c      *keyset.Held
	three  []recSigner
	proof  []byte
	opts   []AcceptOption
	bundle mgmtapi.SpecBundle
}

// follow is the set that replaces the key at slot of prev with a new key, at version v, signed by the first three keys and the new key.
func (r *recFx) follow(prev *keyset.Held, v keyset.Version, slot int) []byte {
	r.t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := r.set(v, prev.PayloadSHA256, false)
	s.Keys = append([]keyset.Key(nil), prev.Set.Keys...)
	s.Keys[slot].Data = base64.StdEncoding.EncodeToString(pub)
	return r.env(s, r.by(0), r.by(1), r.by(2), recSigner{s.Keys[slot].ID, priv})
}

func newCurrentFx(t *testing.T) *currentFx { return newCurrentFxWith(t, newFx(t)) }

func newCurrentFxWith(t *testing.T, f *fx) *currentFx {
	t.Helper()
	r := newRecFx(t)
	pin := r.held(r.genesis())
	a := r.held(r.follow(pin, keyset.Version{Epoch: 1, Counter: 2}, 4))
	c := r.held(r.follow(a, keyset.Version{Epoch: 1, Counter: 3}, 3))
	three := []recSigner{r.by(0), r.by(1), r.by(2)}
	x := &currentFx{f: f, r: r, pin: pin, a: a, c: c, three: three, proof: r.statement(testEnv, 9, three...)}
	x.bundle = f.bundleKS(rev(9, 2), x.proof, pin.Envelope, c.Envelope)
	return x
}

func (x *currentFx) accept(cur *State, b mgmtapi.SpecBundle, current *keyset.Held) (*State, error) {
	st, _, err := Accept(cur, b, testEnv, x.f.keys(), WithRecoveryPin(x.pin), WithCurrentRecovery(current))
	return st, err
}

func TestEnvdCurrentRecoverySet(t *testing.T) {
	x := newCurrentFx(t)
	genesisStore := func(t *testing.T) *State {
		st, _ := heldAtGenesis(t, x.f, x.r)
		return st
	}
	adopted := func(t *testing.T, st *State, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		if st.Recovery.PayloadSHA256 != x.c.PayloadSHA256 || st.Revision != rev(9, 2) || st.Epoch != 9 || len(st.Statement) == 0 {
			t.Fatalf("recovery %v revision %v epoch %d statement %d bytes", st.Recovery.Set.Version, st.Revision, st.Epoch, len(st.Statement))
		}
	}
	t.Run("broken chain without a current pin is refused", func(t *testing.T) {
		_, err := x.accept(Empty(), x.bundle, nil)
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailPrevious)
	})
	t.Run("empty store adopts the spec of the plane", func(t *testing.T) {
		st, err := x.accept(Empty(), x.bundle, x.c)
		adopted(t, st, err)
	})
	t.Run("store at the genesis with a broken chain recovers", func(t *testing.T) {
		_, err := x.accept(genesisStore(t), x.bundle, nil)
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailPrevious)
		st, err := x.accept(genesisStore(t), x.bundle, x.c)
		adopted(t, st, err)
	})
	t.Run("a current set with two signatures is ignored", func(t *testing.T) {
		two := x.r.held(x.r.env(x.c.Set, x.r.by(0), x.r.by(1)))
		_, err := x.accept(Empty(), x.bundle, two)
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailPrevious)
	})
	t.Run("a current set signed by other keys is ignored", func(t *testing.T) {
		other := newRecFx(t)
		forged := other.held(other.env(x.c.Set, other.by(0), other.by(1), other.by(2)))
		_, err := x.accept(Empty(), x.bundle, forged)
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailPrevious)
	})
	t.Run("a current set at the genesis version never replaces the pin", func(t *testing.T) {
		rogue := newRecFx(t)
		cur := rogue.held(rogue.genesis())
		cur = rogue.held(rogue.env(cur.Set, rogue.by(0), rogue.by(1), rogue.by(2)))
		st, err := x.accept(Empty(), x.f.bundleKS(rev(1, 2), nil), cur)
		if err != nil || st.Recovery.PayloadSHA256 != x.pin.PayloadSHA256 {
			t.Fatalf("state %+v, err %v", st, err)
		}
	})
	t.Run("a held set above the current set wins", func(t *testing.T) {
		store, err := x.accept(Empty(), x.f.bundleKS(rev(9, 1), x.proof, x.pin.Envelope, x.a.Envelope, x.c.Envelope), nil)
		if err != nil || store.Recovery.PayloadSHA256 != x.c.PayloadSHA256 {
			t.Fatalf("store %+v, err %v", store, err)
		}
		fork := x.r.follow(x.a, keyset.Version{Epoch: 1, Counter: 3}, 3)
		_, err = x.accept(store, x.f.bundleKS(rev(9, 2), x.proof, fork), x.a)
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailConflict)
	})
	t.Run("a held set at the current version is kept", func(t *testing.T) {
		store, err := x.accept(Empty(), x.bundle, x.c)
		adopted(t, store, err)
		got, err := x.accept(store, x.f.bundleKS(rev(9, 3), x.proof, x.pin.Envelope, x.c.Envelope), x.c)
		if err != nil || got.Recovery.PayloadSHA256 != x.c.PayloadSHA256 {
			t.Fatalf("got %+v, err %v", got, err)
		}
	})
	t.Run("the first spec above the epoch of the current set is taken on trust", func(t *testing.T) {
		st, err := x.accept(Empty(), x.f.bundleKS(rev(9, 2), nil, x.pin.Envelope, x.c.Envelope), x.c)
		if err != nil || st.Recovery.PayloadSHA256 != x.c.PayloadSHA256 || st.Epoch != 0 {
			t.Fatalf("state %+v, err %v", st, err)
		}
	})
	t.Run("a rotated statement signer does not block an empty store", func(t *testing.T) {
		rot := x.r.follow(x.pin, keyset.Version{Epoch: 1, Counter: 2}, 0)
		cur := x.r.held(x.r.env(x.r.held(rot).Set, x.r.by(1), x.r.by(2), x.r.by(3)))
		old := x.r.statement(testEnv, 9, x.three...)
		for name, proof := range map[string][]byte{"no proof": nil, "old statement": old} {
			st, err := x.accept(Empty(), x.f.bundleKS(rev(9, 3), proof, x.pin.Envelope, cur.Envelope), cur)
			if err != nil || st.Recovery.PayloadSHA256 != cur.PayloadSHA256 || st.Revision != rev(9, 3) {
				t.Fatalf("%s: state %+v, err %v", name, st, err)
			}
		}
	})
	t.Run("a held set with a lower current set and no pin is not replaced", func(t *testing.T) {
		_, _, err := Accept(genesisStore(t), x.bundle, testEnv, x.f.keys(), WithCurrentRecovery(x.c))
		wantKeyRefusal(t, err, mgmtapi.ReasonKeysetInvalid, keyset.DetailPrevious)
	})
	t.Run("the fallback refuses a spec below the epoch of the current set", func(t *testing.T) {
		d := x.r.held(x.r.follow(x.c, keyset.Version{Epoch: 2, Counter: 1}, 2))
		_, err := x.accept(genesisStore(t), x.f.bundleKS(rev(1, 5), nil, x.pin.Envelope, d.Envelope), d)
		wantKeyRefusal(t, err, mgmtapi.ReasonEpochUnproven, keyset.DetailLower)
	})
	t.Run("a refused spec reports no start from the current set", func(t *testing.T) {
		cur := Empty()
		cur.Marks["a"] = rev(10, 1)
		calls := 0
		_, _, err := Accept(cur, x.bundle, testEnv, x.f.keys(), WithRecoveryPin(x.pin), WithCurrentRecovery(x.c),
			func(o *acceptOpts) { o.usedCurrent = func(*keyset.Held, bool) { calls++ } })
		var refused *Refused
		if !errors.As(err, &refused) || refused.Reason != mgmtapi.ReasonRecordOld || calls != 0 {
			t.Fatalf("err %v, %d reports, want record_old and none", err, calls)
		}
	})
	t.Run("the start from the current set is reported", func(t *testing.T) {
		var got []bool
		for _, cur := range []*State{Empty(), genesisStore(t)} {
			_, _, err := Accept(cur, x.bundle, testEnv, x.f.keys(), WithRecoveryPin(x.pin), WithCurrentRecovery(x.c),
				func(o *acceptOpts) {
					o.usedCurrent = func(_ *keyset.Held, fallback bool) { got = append(got, fallback) }
				})
			if err != nil {
				t.Fatal(err)
			}
		}
		if len(got) != 2 || got[0] || !got[1] {
			t.Errorf("reports %v, want start then fallback", got)
		}
	})
	t.Run("a spec below the epoch of the current set is refused", func(t *testing.T) {
		d := x.r.held(x.r.follow(x.c, keyset.Version{Epoch: 2, Counter: 1}, 2))
		_, err := x.accept(Empty(), x.f.bundleKS(rev(1, 5), nil, x.pin.Envelope), d)
		wantKeyRefusal(t, err, mgmtapi.ReasonEpochUnproven, keyset.DetailLower)
	})
	t.Run("a current set without the genesis pin is ignored", func(t *testing.T) {
		st, _, err := Accept(Empty(), x.f.bundleKS(rev(1, 2), nil, x.pin.Envelope), testEnv, x.f.keys(), WithCurrentRecovery(x.c))
		if err != nil || st.Recovery != nil {
			t.Fatalf("state %+v, err %v", st, err)
		}
	})
}

func TestParseCurrentRecovery(t *testing.T) {
	x := newCurrentFx(t)
	if _, err := ParseCurrentRecovery(x.c.Envelope, testEnv); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseCurrentRecovery(x.c.Envelope, "prod"); err == nil {
		t.Error("a set of another env passed")
	}
	low := x.r.env(x.r.set(keyset.Version{Epoch: 0, Counter: 1}, "", false), x.r.by(0), x.r.by(1), x.r.by(2))
	if _, err := ParseCurrentRecovery(low, testEnv); err == nil {
		t.Error("a set below version 1.1 passed")
	}
	if _, err := ParseCurrentRecovery([]byte("{"), testEnv); err == nil {
		t.Error("garbage passed")
	}
}
