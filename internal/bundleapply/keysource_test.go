package bundleapply

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"sync"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

// fakeSource is a KeySource that a test changes between applies.
type fakeSource struct {
	mu    sync.Mutex
	keys  []ed25519.PublicKey
	epoch uint64
}

func (f *fakeSource) MgmtKeys(context.Context) ([]ed25519.PublicKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys, nil
}

func (f *fakeSource) Epoch(context.Context) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.epoch, nil
}

func (f *fakeSource) set(epoch uint64, keys ...ed25519.PublicKey) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.epoch, f.keys = epoch, keys
}

func (e *env) withSource(src KeySource) {
	e.t.Helper()
	cfg := e.cfg
	cfg.KeySource = src
	e.a = e.applier(cfg)
}

// setAt builds and signs a set at version v with key.
func (e *env) setAt(v bundle.Version, key ed25519.PrivateKey, specs []spec) built {
	e.t.Helper()
	b := e.build(tTarget, v, specs)
	b.att = e.sign(b, tEnv, tTarget, b.root.Digest, key)
	return b
}

func TestBundleMarkKeptWhenKeyLeaves(t *testing.T) {
	e := newEnv(t)
	src := &fakeSource{keys: []ed25519.PublicKey{e.pub}}
	e.withSource(src)
	wantOutcome(t, e.apply("op1", e.set(9, std("v1"))), op.OutcomeApplied, "", "")

	oldPriv := e.priv
	newPub, newPriv, _ := ed25519.GenerateKey(rand.Reader)
	src.set(0, newPub)

	low := e.setAt(bundle.Version{Epoch: 1, Counter: 1}, newPriv, std("v2"))
	wantOutcome(t, e.apply("op2", low), op.OutcomeRefused, op.ReasonVersionOld, "")
	if st := e.state(); st.Version.Counter != 9 {
		t.Fatalf("the mark is %+v after the key left, want counter 9", st.Version)
	}

	old := e.setAt(bundle.Version{Epoch: 1, Counter: 10}, oldPriv, std("v3"))
	wantOutcome(t, e.apply("op3", old), op.OutcomeRefused, op.ReasonSignatureInvalid, "")

	next := e.setAt(bundle.Version{Epoch: 1, Counter: 10}, newPriv, std("v4"))
	wantOutcome(t, e.apply("op4", next), op.OutcomeApplied, "", "")
}

func TestBundleHigherEpochNeedsStatement(t *testing.T) {
	e := newEnv(t)
	src := &fakeSource{keys: []ed25519.PublicKey{e.pub}}
	e.withSource(src)
	wantOutcome(t, e.apply("op1", e.set(9, std("v1"))), op.OutcomeApplied, "", "")

	up := e.setAt(bundle.Version{Epoch: 2, Counter: 1}, e.priv, std("v2"))
	wantOutcome(t, e.apply("op2", up), op.OutcomeRefused, op.ReasonVersionOld, "epoch")
	if st := e.state(); st.Version != (bundle.Version{Epoch: 1, Counter: 9}) {
		t.Fatalf("the mark moved to %+v", st.Version)
	}
	if st := e.state(); st.Result == nil || st.Result.Detail != "epoch" {
		t.Fatalf("result = %+v", st.Result)
	}
}

func TestBundleEpochWithStatementApplies(t *testing.T) {
	e := newEnv(t)
	src := &fakeSource{keys: []ed25519.PublicKey{e.pub}}
	e.withSource(src)
	wantOutcome(t, e.apply("op1", e.set(9, std("v1"))), op.OutcomeApplied, "", "")

	src.set(2, e.pub)
	up := e.setAt(bundle.Version{Epoch: 2, Counter: 1}, e.priv, std("v2"))
	wantOutcome(t, e.apply("op2", up), op.OutcomeApplied, "", "")
	if st := e.state(); st.Version != (bundle.Version{Epoch: 2, Counter: 1}) {
		t.Fatalf("the mark is %+v, want 2.1", st.Version)
	}
}

func TestBundleFirstSetNeedsNoStatement(t *testing.T) {
	e := newEnv(t)
	e.withSource(&fakeSource{keys: []ed25519.PublicKey{e.pub}})
	wantOutcome(t, e.apply("op1", e.set(1, std("v1"))), op.OutcomeApplied, "", "")
}

func TestKeySourceNilKeepsM10(t *testing.T) {
	e := newEnv(t)
	wantOutcome(t, e.apply("op1", e.set(9, std("v1"))), op.OutcomeApplied, "", "")
	e.pub, e.priv, _ = ed25519.GenerateKey(rand.Reader)
	low := e.set(1, std("v2"))
	wantOutcome(t, e.apply("op2", low), op.OutcomeApplied, "", "")
	up := e.setAt(bundle.Version{Epoch: 5, Counter: 1}, e.priv, std("v3"))
	wantOutcome(t, e.apply("op3", up), op.OutcomeApplied, "", "")
}
