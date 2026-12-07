package envd

import (
	"context"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

func TestPullerStartsFromCurrentRecovery(t *testing.T) {
	var x *currentFx
	h := newHarnessWith(t, 2, func(f *fx) (mgmtapi.SpecBundle, *State) {
		x = newCurrentFxWith(t, f)
		return x.bundle, nil
	}, func(c *PullerConfig) { c.RecoveryPin, c.RecoveryCurrent = x.pin, x.c })
	runRounds(t, h.p, h.clk)
	got := h.store.state
	if got == nil || got.Recovery == nil || got.Recovery.PayloadSHA256 != x.c.PayloadSHA256 || got.Revision != rev(9, 2) {
		t.Fatalf("the store holds %+v, want the spec at 9.2 and the current recovery set", got)
	}
	if h.logs.count("recovery_current_used") == 0 {
		t.Error("no recovery_current_used line in the log")
	}
}

func TestPullerAdoptsStoredStateThroughCurrentRecovery(t *testing.T) {
	var x *currentFx
	var h *harness
	h = newHarnessWith(t, 2, func(f *fx) (mgmtapi.SpecBundle, *State) {
		x = newCurrentFxWith(t, f)
		st, _ := heldAtGenesis(t, f, x.r)
		return f.bundleKS(rev(1, 2), nil, x.pin.Envelope), st
	}, func(c *PullerConfig) {
		c.RecoveryPin, c.RecoveryCurrent = x.pin, x.c
		sleep := c.Sleep
		c.Sleep = func(ctx context.Context, d time.Duration) error {
			if next, err := x.accept(Empty(), x.bundle, x.c); err == nil {
				h.store.mu.Lock()
				h.store.state = next
				h.store.mu.Unlock()
			}
			return sleep(ctx, d)
		}
	})
	runRounds(t, h.p, h.clk)
	if h.p.state.Revision != rev(9, 2) || h.p.state.Recovery.PayloadSHA256 != x.c.PayloadSHA256 {
		t.Fatalf("the puller holds %v with recovery %v, want 9.2 and the current set", h.p.state.Revision, h.p.state.Recovery.Set.Version)
	}
	if h.logs.count("state_adopted") == 0 {
		t.Error("no state_adopted line in the log")
	}
}
