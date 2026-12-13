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

// TakeRecord handles the cell record of a record frame, in this order. It decodes the record with no
// signature check and checks the cell and the environment. It adopts the epoch statement and then the
// key sets, which verify on their own signers. It verifies the record under the held mgmt-keys keys,
// so a record under a new key that its own quorum set introduces verifies. It writes the trust
// bundles, and then passes the directory chain to the store. A cell with no approval store skips the
// directory step only. A record that fails a check adopts nothing after that check. It returns
// nothing: a refusal is counted and logged.
func (e *Executor) TakeRecord(ctx context.Context, envelope []byte) {
	ks, st := e.cfg.Keysets, e.cfg.Approvals
	if ks == nil && st == nil {
		return
	}
	body, _, err := record.Signatures(envelope, record.PayloadType)
	var c record.Cell
	if err == nil {
		err = record.DecodeStrict(body, &c)
	}
	if err != nil {
		e.refuseRecord(ctx, err)
		return
	}
	if c.Name != e.cfg.Cell || c.Env != e.cfg.Env {
		e.refuseRecord(ctx, errors.New("the record names another cell or environment"))
		return
	}
	var pass *keysetPass
	if ks != nil {
		if pass = e.takeKeysets(ctx, c); pass == nil {
			return
		}
		defer e.finishKeysets(ctx, pass)
	}
	signers, err := e.signers(ctx)
	if err != nil {
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "key set state read failed", slog.String("error", err.Error()))
		return
	}
	rec, err := record.Verify(envelope, signers.MgmtKeys)
	if err != nil {
		e.refuseRecord(ctx, err)
		return
	}
	if rec.Name != e.cfg.Cell || rec.Env != e.cfg.Env {
		e.refuseRecord(ctx, errors.New("the record names another cell or environment"))
		return
	}
	if ks != nil {
		e.verifyRoots(ctx)
	}
	if st == nil {
		return
	}
	field := bytes.TrimSpace(rec.Approvers)
	if len(field) == 0 || bytes.Equal(field, []byte("null")) {
		e.cfg.Log.LogAttrs(ctx, slog.LevelDebug, "record frame without approvers")
		return
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	before, _ := st.Current()
	changed, err := st.Adopt(kctx, field, e.cfg.Env, signers)
	e.reportAdopt(ctx, changed, "record", err)
	// A planned mgmt-keys set needs two platform approvers of the held directory, and the directory
	// of this record can add them. The sets that did not apply run once more.
	if after, _ := st.Current(); pass != nil && after != before {
		e.runKeysets(ctx, pass)
	}
}

// refuseRecord counts and logs a record that fails a decode, cell or signature check.
func (e *Executor) refuseRecord(ctx context.Context, err error) {
	if e.refusedDirs == nil && e.refusedKeys != nil {
		e.refuseKeyset(ctx, classRecord, detailRecord, "record", err)
		return
	}
	if e.refusedDirs != nil {
		e.refusedDirs.Add(ctx, 1, metric.WithAttributes(attribute.String("detail", detailRecord)))
	}
	if e.refusedLog.due(detailRecord, e.cfg.Now()) {
		e.cfg.Log.LogAttrs(ctx, slog.LevelWarn, "approvers_refused",
			slog.String("detail", detailRecord), slog.String("source", "record"), slog.String("error", err.Error()))
	}
}

// signers returns the signers of the held sets. The mgmt-keys keys are those of the held set, or the
// operation keys of the pin while the cell holds no mgmt-keys set. A held set never falls back.
func (e *Executor) signers(ctx context.Context) (approve.Signers, error) {
	if e.cfg.Keysets == nil {
		return approve.Signers{MgmtKeys: e.cfg.Keys}, nil
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	sg, err := e.cfg.Keysets.Signers(kctx)
	if err != nil {
		return approve.Signers{}, err
	}
	if len(sg.MgmtKeys) == 0 {
		sg.MgmtKeys = e.cfg.Keys
	}
	return sg, nil
}

// TakePin applies the directory of the render pin at the start of celld. It returns an error only
// when the store cannot read the approval state, so the caller can try again.
func (e *Executor) TakePin(ctx context.Context, envelope []byte) error {
	st := e.cfg.Approvals
	if st == nil {
		return nil
	}
	signers, err := e.signers(ctx)
	if err != nil {
		return err
	}
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	changed, err := st.Pin(kctx, envelope, e.cfg.Env, signers)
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
