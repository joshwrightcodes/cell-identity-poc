package bundleapply

import (
	"context"
	"fmt"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

// The values of GuardResult.Outcome.
const (
	GuardIntact   = "intact"
	GuardRestored = "restored"
	GuardSkipped  = "skipped"
	GuardFailed   = "failed"
)

// guardTimeout bounds one guard run.
const guardTimeout = time.Minute

// GuardResult is the result of one GuardRoot. Seen is the revision that Argo CD synced for the
// Application root, and Want is the digest of the signed root.
type GuardResult struct{ Outcome, Seen, Want string }

// pauser is the part of a state store that reports the pause of the root guard.
type pauser interface {
	Paused(ctx context.Context) (bool, error)
}

// GuardRoot moves the tag current back to the signed root when Argo CD synced another root. It
// reads the sync revision of the Application root, because the store proxy refuses every read of
// the tag. It acts only for the source signed, a state of healthy or rolled_back, a free lock, no
// sync operation on root, a known revision and no pause. It takes the same process lock as Apply.
func (a *Applier) GuardRoot(ctx context.Context) (GuardResult, error) {
	res, reason, err := a.guard(ctx)
	switch {
	case err != nil:
		if a.guardErrChanged(err) {
			a.log.Warn("root_guard_failed", "seen", res.Seen, "want", res.Want, "error", err)
		}
	case res.Outcome == GuardRestored:
		a.log.Warn("root_tag_restored", "seen", res.Seen, "want", res.Want)
	case res.Outcome == GuardSkipped:
		a.log.Debug("root_guard_skipped", "reason", reason)
	}
	if err == nil {
		a.guardErrChanged(nil)
	}
	return res, err
}

// guardErrChanged records the error of the latest guard run and reports whether its text differs
// from the one before, so that a failure that persists is logged once.
func (a *Applier) guardErrChanged(err error) bool {
	text := ""
	if err != nil {
		text = err.Error()
	}
	a.refillMu.Lock()
	defer a.refillMu.Unlock()
	changed := text != a.guardErr
	a.guardErr = text
	return changed
}

func (a *Applier) guard(ctx context.Context) (GuardResult, string, error) {
	skip := GuardResult{Outcome: GuardSkipped}
	if !a.running.TryLock() {
		return skip, "lock_held", nil
	}
	defer a.running.Unlock()
	st, _, err := a.cfg.State.Read(ctx)
	if err != nil {
		return GuardResult{Outcome: GuardFailed}, "", err
	}
	if st.Holder != "" && st.Holder != a.cfg.Holder && a.cfg.Now().Before(st.Until) {
		return skip, "lock_held", nil
	}
	if st.State != stateHealthy && st.State != stateRolledBack {
		return skip, "state_" + st.State, nil
	}
	root, _, reason := refillRoot(st)
	if reason != "" {
		return skip, reason, nil
	}
	res := GuardResult{Outcome: GuardFailed, Want: root.Digest}
	if p, ok := a.cfg.State.(pauser); ok {
		paused, err := p.Paused(ctx)
		if err != nil {
			return res, "", err
		}
		if paused {
			return GuardResult{Outcome: GuardSkipped, Want: root.Digest}, "paused", nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	apps, err := listApps(ctx, a.cfg.Dynamic)
	if err != nil {
		return res, "", err
	}
	app, ok := apps["root"]
	res.Seen = app.Revision
	if !ok || app.Revision == "" {
		return GuardResult{Outcome: GuardSkipped, Want: root.Digest}, "unknown_revision", nil
	}
	if app.Operation || app.Op.Phase == phaseRunning || app.Op.Phase == phaseTerminating {
		return GuardResult{Outcome: GuardSkipped, Seen: res.Seen, Want: root.Digest}, "operation_running", nil
	}
	if app.Revision == root.Digest {
		res.Outcome = GuardIntact
		return res, "", nil
	}
	if got := sha256Digest(root.Manifest); got != root.Digest {
		return res, "", fmt.Errorf("the state holds a root manifest that is %s, not %s", got, root.Digest)
	}
	if _, err := a.cfg.Store.PushManifest(ctx, repoRoot, tagCurrent, bundle.MediaTypeManifest, root.Manifest); err != nil {
		return res, "", fmt.Errorf("move the tag %s back: %w", tagCurrent, err)
	}
	a.refresh(ctx)
	a.tel.rootRestores.Add(context.WithoutCancel(ctx), 1)
	res.Outcome = GuardRestored
	return res, "", nil
}

// RunGuard calls GuardRoot every interval, until ctx ends. A failure is logged and tried again at
// the next tick. An interval of zero or less runs nothing.
func (a *Applier) RunGuard(ctx context.Context, every time.Duration) {
	if every <= 0 {
		return
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		_, _ = a.GuardRoot(ctx)
	}
}
