package executor

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/approvestore"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const (
	// refusedLogEvery is the shortest gap between two approvers_refused lines with the same detail.
	refusedLogEvery = time.Minute

	// detailRecord is the detail of a record frame that fails the record checks. detailState is the
	// detail of a refusal while the stored state does not decode.
	detailRecord = "record"
	detailState  = "state"
)

// refusedLog limits a log line to one for each detail in refusedLogEvery.
type refusedLog struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (r *refusedLog) due(detail string, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.last == nil {
		r.last = map[string]time.Time{}
	}
	if t, ok := r.last[detail]; ok && now.Sub(t) < refusedLogEvery {
		return false
	}
	r.last[detail] = now
	return true
}

// registerApprovals adds the metrics of the approver directory. The gauge reads the version from
// memory, so a scrape makes no API call.
func (e *Executor) registerApprovals() {
	st := e.cfg.Approvals
	e.refusedDirs, _ = e.cfg.Meter.Int64Counter("celld.approvers.refused",
		metric.WithDescription("Record frames and pins whose approver directory celld refused, by detail"))
	_, _ = e.cfg.Meter.Int64ObservableGauge("celld.approvers.version",
		metric.WithDescription("Counter of the approver directory that celld holds, 0 while it holds none"),
		metric.WithInt64Callback(func(_ context.Context, o metric.Int64Observer) error {
			var n int64
			if v, ok := st.Current(); ok {
				n = int64(v.Counter)
			}
			o.Observe(n)
			return nil
		}))
}

// refuseDirectory counts a refusal and logs it, at most once in refusedLogEvery for each detail.
func (e *Executor) refuseDirectory(ctx context.Context, detail, source string, err error) {
	e.refusedDirs.Add(ctx, 1, metric.WithAttributes(attribute.String("detail", detail)))
	if e.refusedLog.due(detail, e.cfg.Now()) {
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "approvers_refused",
			slog.String("detail", detail), slog.String("source", source), slog.String("error", err.Error()))
	}
}

// TakeRecord handles the cell record of a record frame. It verifies the record with the operation
// keys and checks the cell and the environment, and then passes the directory chain to the store.
// A record that fails a check changes nothing. It returns nothing: a refusal is counted and logged.
func (e *Executor) TakeRecord(ctx context.Context, envelope []byte) {
	st := e.cfg.Approvals
	if st == nil {
		return
	}
	rec, err := record.Verify(envelope, e.cfg.Keys)
	if err != nil {
		e.refuseDirectory(ctx, detailRecord, "record", err)
		return
	}
	if rec.Name != e.cfg.Cell || rec.Env != e.cfg.Env {
		e.refuseDirectory(ctx, detailRecord, "record", errors.New("the record names another cell or environment"))
		return
	}
	field := bytes.TrimSpace(rec.Approvers)
	if len(field) == 0 || bytes.Equal(field, []byte("null")) {
		e.cfg.Log.LogAttrs(ctx, slog.LevelDebug, "record frame without approvers")
		return
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	changed, err := st.Adopt(kctx, field, e.cfg.Env, e.cfg.Keys)
	e.reportAdopt(ctx, changed, "record", err)
}

// TakePin applies the directory of the render pin at the start of celld. It returns an error only
// when the store cannot read the approval state, so the caller can try again.
func (e *Executor) TakePin(ctx context.Context, envelope []byte) error {
	st := e.cfg.Approvals
	if st == nil {
		return nil
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	changed, err := st.Pin(kctx, envelope, e.cfg.Env, e.cfg.Keys)
	if errors.Is(err, approvestore.ErrRead) {
		return err
	}
	e.reportAdopt(ctx, changed, "pin", err)
	return nil
}

func (e *Executor) reportAdopt(ctx context.Context, changed bool, source string, err error) {
	switch {
	case errors.Is(err, approvestore.ErrRead):
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "approval state read failed", slog.String("error", err.Error()))
		return
	case errors.Is(err, approvestore.ErrState):
		e.refuseDirectory(ctx, detailState, source, err)
		return
	case errors.Is(err, approvestore.ErrWrite):
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "approval state write failed; the directory stays in memory",
			slog.String("error", err.Error()))
	case err != nil:
		e.refuseDirectory(ctx, approve.RefusalDetail(err), source, err)
		return
	}
	if changed {
		v, _ := e.cfg.Approvals.Current()
		e.cfg.Log.LogAttrs(ctx, slog.LevelInfo, "approvers_adopted",
			slog.String("source", source), slog.Uint64("epoch", v.Epoch), slog.Uint64("counter", v.Counter))
	}
}
