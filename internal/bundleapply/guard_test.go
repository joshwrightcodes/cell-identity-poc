package bundleapply

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Paused lets the test gate report the pause of the state store that it wraps.
func (g *gate) Paused(ctx context.Context) (bool, error) {
	return g.Store.(pauser).Paused(ctx)
}

var foreignRoot = "sha256:" + strings.Repeat("a", 64)

// seen makes the simulated Argo CD show the Application root as synced at rev.
func (e *env) seen(rev string) {
	e.t.Helper()
	e.putApp("root", appState{Sync: "Synced", Health: "Healthy", Revision: rev})
}

func (e *env) pause(on bool) {
	e.t.Helper()
	cms := e.cs.CoreV1().ConfigMaps("cell-ops-system")
	cm, err := cms.Get(e.t.Context(), "bundle-state", metav1.GetOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	cm.Annotations = nil
	if on {
		cm.Annotations = map[string]string{PauseAnnotation: PauseValue}
	}
	if _, err := cms.Update(e.t.Context(), cm, metav1.UpdateOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) guard() GuardResult {
	e.t.Helper()
	res, err := e.a.GuardRoot(e.t.Context())
	if err != nil {
		e.t.Fatalf("guard: %v", err)
	}
	return res
}

// wantUntouched checks that the guard wrote nothing to the store and patched nothing.
func (e *env) wantUntouched(store, actions int) {
	e.t.Helper()
	if got := writesOf(e.storeReg, store); len(got) != 0 {
		e.t.Errorf("store requests = %v, want none", got)
	}
	for _, act := range e.dyn.Actions()[actions:] {
		if act.GetVerb() == "patch" {
			e.t.Errorf("the guard patched an Application: %v", act)
		}
	}
}

func TestGuardIntact(t *testing.T) {
	e := newEnv(t)
	b := e.applied(1)
	e.seen(b.root.Digest)
	store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
	res := e.guard()
	if res != (GuardResult{GuardIntact, b.root.Digest, b.root.Digest}) {
		t.Fatalf("result = %+v", res)
	}
	e.wantUntouched(store, actions)
}

func TestGuardRestoresMovedTag(t *testing.T) {
	te := newTelemetryEnv(t)
	e := te.env
	var buf bytes.Buffer
	cfg := e.cfg
	cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	cfg.Meter = te.meter
	e.a = e.applier(cfg)
	b := e.applied(1)
	e.seen(foreignRoot)
	store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
	res := e.guard()
	if res != (GuardResult{GuardRestored, foreignRoot, b.root.Digest}) {
		t.Fatalf("result = %+v", res)
	}
	got := writesOf(e.storeReg, store)
	if len(got) != 1 || !strings.HasSuffix(got[0], "/bundles/root/manifests/current") || !strings.HasPrefix(got[0], "PUT ") {
		t.Fatalf("store requests = %v, want one PUT of the tag current", got)
	}
	if e.currentRoot() != b.root.Digest {
		t.Errorf("tag current = %s, want %s", e.currentRoot(), b.root.Digest)
	}
	var refreshed bool
	for _, act := range e.dyn.Actions()[actions:] {
		refreshed = refreshed || act.GetVerb() == "patch" && strings.Contains(act.GetResource().Resource, "applications")
	}
	if !refreshed {
		t.Error("the root Application was not refreshed")
	}
	line := buf.String()
	if !strings.Contains(line, "root_tag_restored") || !strings.Contains(line, "seen="+foreignRoot) || !strings.Contains(line, "want="+b.root.Digest) {
		t.Errorf("log = %q", line)
	}
	if n := te.sum(t, "bundle.root.restores", attribute.NewSet(attribute.String("outcome", GuardRestored))); n != 1 {
		t.Errorf("bundle.root.restores = %d, want 1", n)
	}
}

func TestGuardRestoresGood0WhenRolledBack(t *testing.T) {
	e := newEnv(t)
	b := e.applied(1)
	st := e.state()
	st.State = stateRolledBack
	st.Root = Root{Digest: foreignRoot, Manifest: []byte("not the good root")}
	e.mustWriteState(st)
	e.seen(foreignRoot)
	res := e.guard()
	if res != (GuardResult{GuardRestored, foreignRoot, b.root.Digest}) {
		t.Fatalf("result = %+v", res)
	}
	if e.currentRoot() != b.root.Digest {
		t.Errorf("tag current = %s, want good[0] %s", e.currentRoot(), b.root.Digest)
	}
}

func TestGuardSkipsWhileLocked(t *testing.T) {
	t.Run("this process", func(t *testing.T) {
		e := newEnv(t)
		e.applied(1)
		e.seen(foreignRoot)
		store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
		e.a.running.Lock()
		res, err := e.a.GuardRoot(t.Context())
		// TryLock succeeds only when the guard released the lock of this process.
		if e.a.running.TryLock() {
			t.Error("the guard released the lock of this process")
		}
		e.a.running.Unlock()
		if err != nil || res.Outcome != GuardSkipped {
			t.Fatalf("result = %+v, %v", res, err)
		}
		e.wantUntouched(store, actions)
	})
	t.Run("another holder", func(t *testing.T) {
		e := newEnv(t)
		e.applied(1)
		e.seen(foreignRoot)
		st := e.state()
		st.Holder, st.Until = "pod-b", e.clk.Now().Add(time.Minute)
		e.mustWriteState(st)
		store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
		if res := e.guard(); res.Outcome != GuardSkipped {
			t.Fatalf("result = %+v", res)
		}
		e.wantUntouched(store, actions)
	})
}

func TestGuardSkipsApplying(t *testing.T) {
	for _, state := range []string{stateApplying, stateRollingBack} {
		t.Run(state, func(t *testing.T) {
			e := newEnv(t)
			e.applied(1)
			st := e.state()
			st.State = state
			e.mustWriteState(st)
			e.seen(foreignRoot)
			store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
			if res := e.guard(); res.Outcome != GuardSkipped {
				t.Fatalf("result = %+v", res)
			}
			e.wantUntouched(store, actions)
		})
	}
}

func TestGuardSkipsBootstrap(t *testing.T) {
	e := newEnv(t)
	e.seen(foreignRoot)
	store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
	if res := e.guard(); res.Outcome != GuardSkipped {
		t.Fatalf("result = %+v", res)
	}
	e.wantUntouched(store, actions)
}

func TestGuardSkipsPaused(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	e.seen(foreignRoot)
	e.pause(true)
	store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
	if res := e.guard(); res.Outcome != GuardSkipped {
		t.Fatalf("result = %+v", res)
	}
	e.wantUntouched(store, actions)
	e.pause(false)
	if res := e.guard(); res.Outcome != GuardRestored {
		t.Fatalf("after the pause ended: %+v", res)
	}
}

func TestGuardUnknownRevision(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	e.seen("")
	store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
	if res := e.guard(); res.Outcome != GuardSkipped {
		t.Fatalf("result = %+v", res)
	}
	e.wantUntouched(store, actions)
}

func TestGuardOperationRunning(t *testing.T) {
	for _, row := range []struct {
		name, phase string
		field       bool
	}{
		{"requested", "Succeeded", true},
		{"running", "Running", false},
		{"terminating", "Terminating", false},
	} {
		t.Run(row.name, func(t *testing.T) {
			e := newEnv(t)
			e.applied(1)
			e.putRootOperation(row.phase, row.field)
			store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
			if res := e.guard(); res.Outcome != GuardSkipped {
				t.Fatalf("result = %+v", res)
			}
			e.wantUntouched(store, actions)
		})
	}
}

// putRootOperation shows root at the foreign revision with a sync operation in phase, and with the
// field operation set when field is true.
func (e *env) putRootOperation(phase string, field bool) {
	e.t.Helper()
	gvr := applicationGVR
	u, err := e.dyn.Resource(gvr).Namespace("argocd").Get(e.t.Context(), "root", metav1.GetOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	u.Object["status"] = map[string]any{
		"sync":   map[string]any{"status": "Synced", "revision": foreignRoot},
		"health": map[string]any{"status": "Healthy"},
		"operationState": map[string]any{
			"phase": phase, "startedAt": e.clk.Now().UTC().Format(time.RFC3339),
		},
	}
	delete(u.Object, "operation")
	if field {
		u.Object["operation"] = map[string]any{"sync": map[string]any{"revision": foreignRoot}}
	}
	if _, err := e.dyn.Resource(gvr).Namespace("argocd").Update(e.t.Context(), u, metav1.UpdateOptions{}); err != nil {
		e.t.Fatal(err)
	}
}

func TestGuardRefusesBadStateManifest(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	st := e.state()
	st.Root.Manifest = []byte("not the root")
	e.mustWriteState(st)
	e.seen(foreignRoot)
	store := len(e.storeReg.Requests())
	res, err := e.a.GuardRoot(t.Context())
	if err == nil || res.Outcome != GuardFailed {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if got := writesOf(e.storeReg, store); len(got) != 0 {
		t.Fatalf("store requests = %v", got)
	}
}

// pauseFails is a state store whose pause read fails.
type pauseFails struct{ Store }

func (pauseFails) Paused(context.Context) (bool, error) {
	return false, errors.New("pause read refused")
}

func TestGuardPauseReadFails(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	e.seen(foreignRoot)
	cfg := e.cfg
	cfg.State = pauseFails{e.gate}
	a := e.applier(cfg)
	store := len(e.storeReg.Requests())
	res, err := a.GuardRoot(t.Context())
	if err == nil || res.Outcome != GuardFailed {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if got := writesOf(e.storeReg, store); len(got) != 0 {
		t.Fatalf("store requests = %v", got)
	}
}

func TestGuardRefusesRootNotInMirror(t *testing.T) {
	te := newTelemetryEnv(t)
	e := te.env
	b := e.applied(1)
	e.mirrorReg.Lose()
	e.seen(foreignRoot)
	store := len(e.storeReg.Requests())
	res, err := e.a.GuardRoot(t.Context())
	if err == nil || res.Outcome != GuardFailed || res.Want != b.root.Digest {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if got := writesOf(e.storeReg, store); len(got) != 0 {
		t.Fatalf("store requests = %v", got)
	}
	if n := te.sum(t, "bundle.root.restores", attribute.NewSet(attribute.String("outcome", GuardFailed))); n != 1 {
		t.Errorf("failed restores = %d, want 1", n)
	}
}

func TestGuardFailureBacksOff(t *testing.T) {
	te := newTelemetryEnv(t)
	e := te.env
	var buf bytes.Buffer
	cfg := e.cfg
	cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	cfg.Meter = te.meter
	e.a = e.applier(cfg)
	e.applied(1)
	e.mirrorReg.Lose()
	e.seen(foreignRoot)
	store := len(e.storeReg.Requests())
	for i := range 4 {
		res, err := e.a.GuardRoot(t.Context())
		if i == 0 && (err == nil || res.Outcome != GuardFailed) || i > 0 && (err != nil || res.Outcome != GuardSkipped) {
			t.Fatalf("run %d: %+v, %v", i, res, err)
		}
		e.clk.Advance(10 * time.Second)
	}
	if got := writesOf(e.storeReg, store); len(got) != 0 {
		t.Fatalf("store requests = %v", got)
	}
	if n := te.sum(t, "bundle.root.restores", attribute.NewSet(attribute.String("outcome", GuardFailed))); n != 1 {
		t.Errorf("failed = %d, want 1", n)
	}
	// The next step after the backoff counts once more, and logs nothing new.
	e.clk.Advance(time.Minute)
	if _, err := e.a.GuardRoot(t.Context()); err == nil {
		t.Fatal("the guard did not try again after the backoff")
	}
	if n := te.sum(t, "bundle.root.restores", attribute.NewSet(attribute.String("outcome", GuardFailed))); n != 2 {
		t.Errorf("failed = %d, want 2", n)
	}
	if n := strings.Count(buf.String(), "root_guard_failed"); n != 1 {
		t.Errorf("root_guard_failed logged %d times, want 1:\n%s", n, buf.String())
	}
}

func TestGuardBacksOffWhileArgoStuck(t *testing.T) {
	te := newTelemetryEnv(t)
	e := te.env
	var buf bytes.Buffer
	cfg := e.cfg
	cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	cfg.Meter = te.meter
	e.a = e.applier(cfg)
	e.applied(1)
	e.seen(foreignRoot)
	store := len(e.storeReg.Requests())
	for i := range 3 {
		if res := e.guard(); i == 0 && res.Outcome != GuardRestored || i > 0 && res.Outcome != GuardSkipped {
			t.Fatalf("run %d: %+v", i, res)
		}
		e.clk.Advance(10 * time.Second)
	}
	if got := writesOf(e.storeReg, store); len(got) != 1 {
		t.Fatalf("store requests = %v, want one PUT", got)
	}
	if n := strings.Count(buf.String(), "root_tag_restored"); n != 1 {
		t.Errorf("root_tag_restored logged %d times, want 1", n)
	}
	if n := te.sum(t, "bundle.root.restores", attribute.NewSet(attribute.String("outcome", GuardRestored))); n != 1 {
		t.Errorf("restores = %d, want 1", n)
	}
	// After 60 s the guard restores again and waits twice as long.
	e.clk.Advance(time.Minute)
	if res := e.guard(); res.Outcome != GuardRestored {
		t.Fatalf("after the backoff: %+v", res)
	}
	if !strings.Contains(buf.String(), "root_guard_stuck") {
		t.Error("root_guard_stuck was not logged")
	}
	e.clk.Advance(time.Minute + 30*time.Second)
	if res := e.guard(); res.Outcome != GuardSkipped {
		t.Fatalf("inside the doubled backoff: %+v", res)
	}
	e.clk.Advance(time.Minute)
	if res := e.guard(); res.Outcome != GuardRestored {
		t.Fatalf("after the doubled backoff: %+v", res)
	}
}

func TestGuardBackoffIsCapped(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	e.seen(foreignRoot)
	for range 8 {
		e.guard()
		e.clk.Advance(guardBackoffMax + time.Second)
		if res := e.guard(); res.Outcome != GuardRestored {
			t.Fatalf("after the cap: %+v", res)
		}
	}
	e.a.guardMu.Lock()
	defer e.a.guardMu.Unlock()
	if e.a.guard.backoff != guardBackoffMax {
		t.Errorf("backoff = %s, want %s", e.a.guard.backoff, guardBackoffMax)
	}
}

func TestGuardRestoresAgainAfterNewSync(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	e.seen(foreignRoot)
	if res := e.guard(); res.Outcome != GuardRestored {
		t.Fatalf("first run: %+v", res)
	}
	e.clk.Advance(5 * time.Second)
	e.ops["root"] = &simOp{"Succeeded", foreignRoot, e.clk.Now()}
	e.seen(foreignRoot)
	if res := e.guard(); res.Outcome != GuardRestored {
		t.Fatalf("after a new sync: %+v", res)
	}
}

func TestGuardBackoffClearsWhenIntact(t *testing.T) {
	e := newEnv(t)
	b := e.applied(1)
	e.seen(foreignRoot)
	e.guard()
	e.seen(b.root.Digest)
	if res := e.guard(); res.Outcome != GuardIntact {
		t.Fatalf("intact run: %+v", res)
	}
	e.seen(foreignRoot)
	if res := e.guard(); res.Outcome != GuardRestored {
		t.Fatalf("a second move: %+v", res)
	}
}

func TestGuardStateMovesBeforePut(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	e.seen(foreignRoot)
	cfg := e.cfg
	cfg.State = &raced{Store: e.gate, at: 2, before: func() {
		st := e.state()
		st.State, st.Holder, st.Until = stateApplying, "pod-b", e.clk.Now().Add(time.Minute)
		e.mustWriteState(st)
	}}
	a := e.applier(cfg)
	store := len(e.storeReg.Requests())
	res, err := a.GuardRoot(t.Context())
	if err != nil || res.Outcome != GuardSkipped {
		t.Fatalf("result = %+v, %v", res, err)
	}
	if got := writesOf(e.storeReg, store); len(got) != 0 {
		t.Fatalf("store requests = %v", got)
	}
}

func TestRunGuardNamesAStoreWithoutPause(t *testing.T) {
	e := newEnv(t)
	var buf bytes.Buffer
	cfg := e.cfg
	cfg.State = &raced{Store: e.gate}
	cfg.Log = slog.New(slog.NewTextHandler(&buf, nil))
	a := e.applier(cfg)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	a.RunGuard(ctx, time.Second)
	if !strings.Contains(buf.String(), "root_guard_pause_unsupported") {
		t.Errorf("log = %q", buf.String())
	}
}

func TestEngineWriteDropsPause(t *testing.T) {
	e := newEnv(t)
	e.applied(1)
	e.pause(true)
	if on, err := e.gate.Paused(t.Context()); err != nil || !on {
		t.Fatalf("paused = %v, %v", on, err)
	}
	e.applied(2)
	if on, err := e.gate.Paused(t.Context()); err != nil || on {
		t.Fatalf("after an engine write: paused = %v, %v", on, err)
	}
}
