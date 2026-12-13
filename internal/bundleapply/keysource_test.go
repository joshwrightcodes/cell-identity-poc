package bundleapply

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
)

// fakeSource is a KeySource that a test changes between applies.
type fakeSource struct {
	mu    sync.Mutex
	keys  []ed25519.PublicKey
	epoch uint64
	// keysErr and epochErr make the matching call fail.
	keysErr, epochErr error
}

func (f *fakeSource) MgmtKeys(context.Context) ([]ed25519.PublicKey, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.keys, f.keysErr
}

func (f *fakeSource) Epoch(context.Context) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.epoch, f.epochErr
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

func TestBundleFloorAboveZeroFencesEmptyMark(t *testing.T) {
	for name, tc := range map[string]struct {
		floor, epoch uint64
		want         Outcome
	}{
		"floor_zero_first_set":  {0, 3, Outcome{Outcome: op.OutcomeApplied}},
		"floor_at_set_epoch":    {3, 3, Outcome{Outcome: op.OutcomeApplied}},
		"floor_below_set_epoch": {2, 3, refused(op.ReasonVersionOld, DetailEpoch)},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			e.withSource(&fakeSource{keys: []ed25519.PublicKey{e.pub}, epoch: tc.floor})
			b := e.setAt(bundle.Version{Epoch: tc.epoch, Counter: 1}, e.priv, std("v1"))
			wantOutcome(t, e.apply("op1", b), tc.want.Outcome, tc.want.Reason, tc.want.Detail)
		})
	}
}

func TestBundleResumeNeedsNoStatement(t *testing.T) {
	e := newEnv(t)
	e.cfg.KeySource = &fakeSource{keys: []ed25519.PublicKey{e.pub}}
	e.a = e.applier(e.cfg)
	b := e.setAt(bundle.Version{Epoch: 2, Counter: 1}, e.priv, std("v1"))
	second := e.crashedAfterTag(t, &fakeApprovals{}, b, nil)
	if st := e.state(); st.State != stateApplying {
		t.Fatalf("setup: state %s", st.State)
	}
	out, err := second.Apply(t.Context(), "op1", tTarget, b.att)
	if err != nil {
		t.Fatal(err)
	}
	wantOutcome(t, out, op.OutcomeApplied, "", "")
}

func TestBundleKeySourceErrorsFailClosed(t *testing.T) {
	boom := errors.New("store unreadable")
	t.Run("keys", func(t *testing.T) {
		e := newEnv(t)
		e.withSource(&fakeSource{keys: []ed25519.PublicKey{e.pub}, keysErr: boom})
		before := e.state()
		if _, err := e.a.Apply(t.Context(), "op1", tTarget, e.set(1, std("v1")).att); !errors.Is(err, boom) {
			t.Fatalf("err = %v, want the key read error", err)
		}
		if st := e.state(); st.Result != nil || st.Version != before.Version {
			t.Fatalf("state changed: %+v", st)
		}
	})
	t.Run("epoch", func(t *testing.T) {
		e := newEnv(t)
		src := &fakeSource{keys: []ed25519.PublicKey{e.pub}}
		e.withSource(src)
		wantOutcome(t, e.apply("op1", e.set(9, std("v1"))), op.OutcomeApplied, "", "")
		before := e.state()
		src.mu.Lock()
		src.epochErr = boom
		src.mu.Unlock()
		up := e.setAt(bundle.Version{Epoch: 2, Counter: 1}, e.priv, std("v2"))
		if _, err := e.a.Apply(t.Context(), "op2", tTarget, up.att); !errors.Is(err, boom) {
			t.Fatalf("err = %v, want the epoch read error", err)
		}
		if st := e.state(); st.Result == nil || st.Result.OpID != "op1" || st.Version != before.Version {
			t.Fatalf("state changed: %+v", st)
		}
	})
}

func TestBundleEpochRefusalIsNotCountedAsApproved(t *testing.T) {
	e := newEnv(t)
	reader := sdkmetric.NewManualReader()
	e.cfg.Meter = sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader)).Meter("test")
	e.cfg.Approvals = &fakeApprovals{}
	e.cfg.KeySource = &fakeSource{keys: []ed25519.PublicKey{e.pub}, epoch: 1}
	e.a = e.applier(e.cfg)
	b := e.setAt(bundle.Version{Epoch: 2, Counter: 1}, e.priv, std("v1"))
	wantOutcome(t, e.apply("op1", b), op.OutcomeRefused, op.ReasonVersionOld, DetailEpoch)
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == metricApprovalChecks {
				t.Fatalf("an epoch refusal counted an approval check: %+v", m.Data)
			}
		}
	}
}
