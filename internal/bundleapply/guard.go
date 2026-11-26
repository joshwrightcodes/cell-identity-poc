package bundleapply

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/ocistore"
)

// The values of GuardResult.Outcome.
const (
	GuardIntact   = "intact"
	GuardRestored = "restored"
	GuardSkipped  = "skipped"
	GuardFailed   = "failed"
)

const (
	// guardTimeout bounds one guard run.
	guardTimeout = time.Minute
	// guardBackoff is the wait after the first restore, one Argo CD poll. It doubles for each restore
	// that Argo CD answers with no new sync, up to guardBackoffMax.
	guardBackoff    = time.Minute
	guardBackoffMax = 10 * time.Minute
)

// GuardResult is the result of one GuardRoot. Seen is the revision that Argo CD synced for the
// Application root, and Want is the digest of the signed root.
type GuardResult struct{ Outcome, Seen, Want string }

// pauser is the part of a state store that reports the pause of the root guard.
type pauser interface {
	Paused(ctx context.Context) (bool, error)
}

var _ pauser = (*ConfigMapStore)(nil)

// guardState is what the guard remembers between runs, under Applier.guardMu. The restore fields
// describe the latest restore that Argo CD has not answered with a new sync of root.
type guardState struct {
	err string
	// want, seen and opStart name the latest restore: the root that the guard put back, the
	// revision that Argo CD still showed, and the start of the last sync operation of root.
	want, seen string
	opStart    time.Time
	at         time.Time
	backoff    time.Duration
}

// GuardRoot moves the tag current back to the signed root when Argo CD synced another root. It
// reads the sync revision of the Application root, because the store proxy refuses every read of
// the tag. It acts only for the source signed, a state of healthy or rolled_back, a free lock, no
// sync operation on root, a known revision and no pause. It takes the same process lock as Apply.
// A failed restore waits in the same way, and its error is logged once for each root. After a restore it waits for Argo CD to start a new sync of root: 60 s, then twice as long for
// each restore that gets no answer, up to 10 min. It restores only a root that the mirror holds.
func (a *Applier) GuardRoot(ctx context.Context) (GuardResult, error) {
	res, reason, err := a.guardRun(ctx)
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
	if err == nil && res.Outcome != GuardSkipped {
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
	a.guardMu.Lock()
	defer a.guardMu.Unlock()
	changed := text != a.guard.err
	a.guard.err = text
	return changed
}

// guardGate reads the state and the pause. It returns the root to hold, or a reason to skip.
func (a *Applier) guardGate(ctx context.Context) (Root, string, error) {
	st, _, err := a.cfg.State.Read(ctx)
	if err != nil {
		return Root{}, "", err
	}
	if st.Holder != "" && st.Holder != a.cfg.Holder && a.cfg.Now().Before(st.Until) {
		return Root{}, "lock_held", nil
	}
	if st.State != stateHealthy && st.State != stateRolledBack {
		return Root{}, "state_" + st.State, nil
	}
	root, _, reason := refillRoot(st)
	if reason != "" {
		return Root{}, reason, nil
	}
	if p, ok := a.cfg.State.(pauser); ok {
		paused, err := p.Paused(ctx)
		if err != nil {
			return root, "", err
		}
		if paused {
			return root, "paused", nil
		}
	}
	return root, "", nil
}

func (a *Applier) guardRun(ctx context.Context) (GuardResult, string, error) {
	skip := GuardResult{Outcome: GuardSkipped}
	if !a.running.TryLock() {
		return skip, "lock_held", nil
	}
	defer a.running.Unlock()
	ctx, cancel := context.WithTimeout(ctx, guardTimeout)
	defer cancel()
	root, reason, err := a.guardGate(ctx)
	if err != nil {
		return GuardResult{Outcome: GuardFailed, Want: root.Digest}, "", err
	}
	skip.Want = root.Digest
	if reason != "" {
		return skip, reason, nil
	}
	res := GuardResult{Outcome: GuardFailed, Want: root.Digest}
	apps, err := listApps(ctx, a.cfg.Dynamic)
	if err != nil {
		return res, "", err
	}
	app, ok := apps["root"]
	res.Seen, skip.Seen = app.Revision, app.Revision
	if !ok || app.Revision == "" {
		return skip, "unknown_revision", nil
	}
	if app.Operation || app.Op.Phase == phaseRunning || app.Op.Phase == phaseTerminating {
		return skip, "operation_running", nil
	}
	if app.Revision == root.Digest {
		a.guardForget()
		res.Outcome = GuardIntact
		return res, "", nil
	}
	wait, again := a.guardWait(root.Digest, app)
	if wait {
		return skip, "restore_pending", nil
	}
	if got := sha256Digest(root.Manifest); got != root.Digest {
		return res, "", fmt.Errorf("the state holds a root manifest that is %s, not %s", got, root.Digest)
	}
	if _, err := ocistore.Fetch(ctx, a.cfg.Mirror, "bundles/"+a.cfg.Target+"/root", root.Digest); err != nil {
		a.tel.rootRestores.Add(context.WithoutCancel(ctx), 1, outcomeAttr(GuardFailed))
		a.guardRestored(root.Digest, app)
		return res, "", fmt.Errorf("the mirror does not hold the root %s: %w", root.Digest, err)
	}
	now, reason, err := a.guardGate(ctx)
	if err != nil {
		return res, "", err
	}
	if reason != "" || now.Digest != root.Digest {
		return skip, "state_moved", nil
	}
	if _, err := a.cfg.Store.PushManifest(ctx, repoRoot, tagCurrent, bundle.MediaTypeManifest, root.Manifest); err != nil {
		a.tel.rootRestores.Add(context.WithoutCancel(ctx), 1, outcomeAttr(GuardFailed))
		a.guardRestored(root.Digest, app)
		return res, "", fmt.Errorf("move the tag %s back: %w", tagCurrent, err)
	}
	a.refresh(ctx)
	a.tel.rootRestores.Add(context.WithoutCancel(ctx), 1, outcomeAttr(GuardRestored))
	if again {
		a.log.Warn("root_guard_stuck", "seen", app.Revision, "want", root.Digest)
	}
	a.guardRestored(root.Digest, app)
	res.Outcome = GuardRestored
	return res, "", nil
}

func outcomeAttr(o string) metric.MeasurementOption {
	return metric.WithAttributes(attribute.String("outcome", o))
}

// guardForget clears the record of the latest restore.
func (a *Applier) guardForget() {
	a.guardMu.Lock()
	defer a.guardMu.Unlock()
	a.guard.want, a.guard.seen, a.guard.opStart, a.guard.at, a.guard.backoff = "", "", time.Time{}, time.Time{}, 0
}

// guardWait reports whether the guard must wait before it restores want again, and whether this
// run would repeat a restore that Argo CD never answered. A new root, another revision or a newer
// sync operation of root clears the record, so the guard restores at once.
func (a *Applier) guardWait(want string, app appState) (wait, again bool) {
	a.guardMu.Lock()
	defer a.guardMu.Unlock()
	g := &a.guard
	if g.backoff == 0 {
		return false, false
	}
	if g.want != want || g.seen != app.Revision || app.Op.StartedAt.After(g.opStart) {
		g.want, g.seen, g.opStart, g.at, g.backoff = "", "", time.Time{}, time.Time{}, 0
		return false, false
	}
	return a.cfg.Now().Before(g.at.Add(g.backoff)), true
}

// guardRestored records a restore of want while Argo CD showed app.
func (a *Applier) guardRestored(want string, app appState) {
	a.guardMu.Lock()
	defer a.guardMu.Unlock()
	g := &a.guard
	switch {
	case g.backoff == 0:
		g.backoff = guardBackoff
	default:
		g.backoff = min(2*g.backoff, guardBackoffMax)
	}
	g.want, g.seen, g.opStart, g.at = want, app.Revision, app.Op.StartedAt, a.cfg.Now()
}

// RunGuard calls GuardRoot every interval, until ctx ends. A failure is logged and tried again at
// the next tick. An interval of zero or less runs nothing. A state store that cannot report the
// pause leaves the guard with no pause, which the log names once.
func (a *Applier) RunGuard(ctx context.Context, every time.Duration) {
	if every <= 0 {
		return
	}
	if _, ok := a.cfg.State.(pauser); !ok {
		a.log.Log(ctx, slog.LevelWarn, "root_guard_pause_unsupported")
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
