package executor

import (
	"context"
	"crypto/ed25519"
	"errors"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

// signedBy signs a new operation with key.
func (r *rig) signedBy(key ed25519.PrivateKey) []byte {
	r.t.Helper()
	env, err := op.Sign(r.operation(testKind, `{}`), key)
	if err != nil {
		r.t.Fatal(err)
	}
	return env
}

// switchKeys adopts the mgmt-keys set 1.2 that holds only newKey.
func (f *ksFix) switchKeys(t *testing.T, newKey ed25519.PrivateKey) {
	t.Helper()
	set := signSet(t, mgmtSet(keyset.Version{Epoch: 1, Counter: 2}, f.mgmt.PayloadSHA256, newKey), quorum()...)
	if _, err := f.ks.Adopt(t.Context(), set, ksEnv); err != nil {
		t.Fatal(err)
	}
}

func TestExecutorUsesHeldKeys(t *testing.T) {
	f := newKS(t, ksOpt{})
	newKey := seedKey(40)
	f.switchKeys(t, newKey)
	if res := f.e.Execute(ctx, f.r.signedBy(newKey), fence(1, 1)); res.Outcome != op.OutcomeApplied {
		t.Fatalf("operation under the held key: %+v", res)
	}
	res := f.e.Execute(ctx, f.r.signedBy(f.r.priv), fence(1, 2))
	if res.Outcome != op.OutcomeRefused || res.Reason != op.ReasonSignatureInvalid {
		t.Fatalf("operation under a key that left the set: %+v", res)
	}
}

func TestExecutorFallsBackToPin(t *testing.T) {
	r := newRig(t)
	ks := &keyset.Store{Client: r.client, Namespace: DefaultNamespace, Name: "keyset-state", Env: ksEnv}
	e := r.executor("uid-1", func(c *Config) { c.Keysets = ks })
	if res := e.Execute(ctx, r.signedBy(r.priv), fence(1, 1)); res.Outcome != op.OutcomeApplied {
		t.Fatalf("operation under the pin: %+v", res)
	}
	res := e.Execute(ctx, r.signedBy(seedKey(41)), fence(1, 2))
	if res.Outcome != op.OutcomeRefused || res.Reason != op.ReasonSignatureInvalid {
		t.Fatalf("operation under another key: %+v", res)
	}
}

func TestExecutorNewKeyWithoutRestart(t *testing.T) {
	f := newKS(t, ksOpt{})
	newKey := seedKey(40)
	env := f.r.signedBy(newKey)
	if res := f.e.Execute(ctx, env, fence(1, 1)); res.Outcome != op.OutcomeRefused || res.Reason != op.ReasonSignatureInvalid {
		t.Fatalf("before the switch: %+v", res)
	}
	f.switchKeys(t, newKey)
	if res := f.e.Execute(ctx, f.r.signedBy(newKey), fence(1, 2)); res.Outcome != op.OutcomeApplied {
		t.Fatalf("after the switch, on the same executor: %+v", res)
	}
}

type failingSource struct{}

func (failingSource) MgmtKeys(context.Context) ([]ed25519.PublicKey, error) {
	return nil, errors.New("store unreadable")
}

func (failingSource) Epoch(context.Context) (uint64, error) { return 0, errors.New("store unreadable") }

func TestExecutorKeySourceErrorFailsClosed(t *testing.T) {
	r := newRig(t)
	e := r.executor("uid-1", func(c *Config) { c.KeySource = failingSource{} })
	res := e.Execute(ctx, r.signedBy(r.priv), fence(1, 1))
	if res.Outcome != op.OutcomeLeaseLost || res.Reason != ReasonStoreError {
		t.Fatalf("result = %+v, want lease_lost store_error", res)
	}
	if n := r.cnt.count(); n != 0 {
		t.Fatalf("the effect ran %d times", n)
	}
}
