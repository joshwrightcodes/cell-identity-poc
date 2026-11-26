package bundleapply

import (
	"bytes"
	"context"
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
	if n := te.sum(t, "bundle.root.restores", attribute.NewSet()); n != 1 {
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
		defer e.a.running.Unlock()
		if res := e.guard(); res.Outcome != GuardSkipped {
			t.Fatalf("result = %+v", res)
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
	e := newEnv(t)
	e.applied(1)
	e.ops["root"] = &simOp{"Running", foreignRoot, e.clk.Now()}
	e.seen(foreignRoot)
	store, actions := len(e.storeReg.Requests()), len(e.dyn.Actions())
	if res := e.guard(); res.Outcome != GuardSkipped {
		t.Fatalf("result = %+v", res)
	}
	e.wantUntouched(store, actions)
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
