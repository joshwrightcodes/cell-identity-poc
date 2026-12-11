package gateway

import (
	"context"
	"io"
	"math"
	"net/http"
	"time"

	"go.opentelemetry.io/otel/metric"
)

const healthTimeout = 3 * time.Second

// NewHealthHandler serves /healthz and /livez. /healthz answers 200 only when the store answers
// one write and the SVID has loaded. /livez answers 200 while the process runs.
func NewHealthHandler(st *Store, svidReady func() bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok\n") })
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		if svidReady == nil || !svidReady() {
			http.Error(w, "svid not loaded", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), healthTimeout)
		defer cancel()
		if err := st.Healthy(ctx); err != nil {
			http.Error(w, "store not healthy", http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok\n")
	})
	return mux
}

// RegisterGauges registers cellgw.queue.depth and cellgw.streams (attribute cell) and
// cellgw.outbox.items, cellgw.revocations.overlay, cellgw.queue.epoch, cellgw.queue.restores and cellgw.queue.restoring.
// streams may be nil.
func RegisterGauges(m metric.Meter, st *Store, streams func() map[string]int) error {
	depth, err := m.Int64ObservableGauge("cellgw.queue.depth", metric.WithDescription("Operations queued, by cell"))
	if err != nil {
		return err
	}
	open, err := m.Int64ObservableGauge("cellgw.streams", metric.WithDescription("Open celld streams, by cell"))
	if err != nil {
		return err
	}
	outbox, err := m.Int64ObservableGauge("cellgw.outbox.items", metric.WithDescription("Items in the outbox"))
	if err != nil {
		return err
	}
	overlay, err := m.Int64ObservableGauge("cellgw.revocations.overlay", metric.WithDescription("Cells that a signed local revocation holds revoked"))
	if err != nil {
		return err
	}
	epoch, err := m.Int64ObservableGauge("cellgw.queue.epoch", metric.WithDescription("Fence epoch of the queue store"))
	if err != nil {
		return err
	}
	restores, err := m.Int64ObservableCounter("cellgw.queue.restores", metric.WithDescription("Opens of the queue store as a restored copy"))
	if err != nil {
		return err
	}
	restoring, err := m.Int64ObservableGauge("cellgw.queue.restoring", metric.WithDescription("1 while the queue store is a restored copy that no envd sync has confirmed"))
	if err != nil {
		return err
	}
	_, err = m.RegisterCallback(func(ctx context.Context, o metric.Observer) error {
		ctx, cancel := context.WithTimeout(ctx, healthTimeout)
		defer cancel()
		stats, err := st.Stats(ctx)
		if err != nil {
			return err
		}
		for cell, n := range stats.Queued {
			o.ObserveInt64(depth, int64(n), metric.WithAttributes(cellAttr(cell)))
		}
		o.ObserveInt64(outbox, int64(stats.OutboxItems))
		o.ObserveInt64(overlay, int64(st.OverlayCount()))
		o.ObserveInt64(epoch, int64(min(st.Epoch(), math.MaxInt64))) //nolint:gosec // bounded above
		o.ObserveInt64(restores, st.Restores())
		var flag int64
		if st.Restoring() {
			flag = 1
		}
		o.ObserveInt64(restoring, flag)
		if streams != nil {
			for cell, n := range streams() {
				o.ObserveInt64(open, int64(n), metric.WithAttributes(cellAttr(cell)))
			}
		}
		return nil
	}, depth, open, outbox, overlay, epoch, restores, restoring)
	return err
}
