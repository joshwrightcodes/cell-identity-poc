package gateway

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/joshwrightcodes/cell-identity-poc/internal/gwapi"
)

func keySetsOf(pad int) []json.RawMessage {
	return []json.RawMessage{json.RawMessage(`{"payloadType":"x","payload":"` + strings.Repeat("a", pad) + `","signatures":[]}`)}
}

func TestRecordFrameWithKeysetsOnly(t *testing.T) {
	e := newGwEnv(t)
	recs := e.syncWith(2, nil, keySetsOf(10))
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	f := c.expect(gwapi.TypeRecord)
	if !bytesEqualCompact(t, f.Envelope, recs[cell1]) {
		t.Fatal("the record frame carries another envelope")
	}
	c.quiet(pollEvery + 500*time.Millisecond)
}

func TestRecordFrameWithNeither(t *testing.T) {
	e := newGwEnv(t)
	e.syncWith(2, nil, nil)
	_, addr := e.serveStream(StreamConfig{})
	c := e.open(addr, cell1, openOpts{pod: "uid-a"})
	c.hello(opFence())
	c.expect(gwapi.TypeWelcome)
	c.quiet(pollEvery + 500*time.Millisecond)
}

// refusedCount reads the value of cellgw.record.frames.refused for cell.
func refusedCount(t *testing.T, rd *metric.ManualReader, cell string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := rd.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "cellgw.record.frames.refused" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				if v, ok := dp.Attributes.Value("cell"); ok && v.AsString() == cell {
					return dp.Value
				}
			}
		}
	}
	return 0
}

func TestRecordFrameTooLargeRefused(t *testing.T) {
	big := map[string]func(*gwEnv, *testing.T){
		"approvers": func(e *gwEnv, t *testing.T) { e.syncAt(3, sizedDirectory(t, e, MaxRecordBytes-5)) },
		"keysets": func(e *gwEnv, t *testing.T) {
			probe := e.syncWith(2, nil, keySetsOf(0))
			e.syncWith(3, nil, keySetsOf((MaxRecordBytes-5-len(probe[cell1]))*3/4))
		},
	}
	rows := []struct {
		name, first string
		next        func(*gwEnv) // nil keeps the refusal
		frame       bool         // the next record sends a frame
	}{
		{"refused", "approvers", nil, false},
		{"refused_keysets", "keysets", nil, false},
		{"cleared", "approvers", func(e *gwEnv) { e.syncAt(4, directoryOf("d", 10)) }, true},
		{"cleared_by_neither", "approvers", func(e *gwEnv) { e.syncWith(4, nil, nil) }, false},
	}
	for _, row := range rows {
		t.Run(row.name, func(t *testing.T) {
			e := newGwEnv(t)
			rd := metric.NewManualReader()
			mp := metric.NewMeterProvider(metric.WithReader(rd))
			t.Cleanup(func() { _ = mp.Shutdown(context.Background()) })
			big[row.first](e, t)
			_, addr := e.serveStream(StreamConfig{Meter: mp.Meter("test")})
			c := e.open(addr, cell1, openOpts{pod: "uid-a"})
			c.hello(opFence())
			c.expect(gwapi.TypeWelcome)
			c.send(gwapi.Frame{Type: gwapi.TypePing})
			c.expect(gwapi.TypePong)
			c.quiet(pollEvery + 500*time.Millisecond)
			if n := refusedCount(t, rd, cell1); n != 1 {
				t.Fatalf("counter is %d, want 1", n)
			}
			st, err := e.st.Stats(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			r, ok := st.RecordFramesRefused[cell1]
			if !ok || r.Bytes <= MaxRecordBytes-30 || r.Revision.Counter != 3 || r.At.IsZero() {
				t.Fatalf("stats refusal %+v in %+v", r, st.RecordFramesRefused)
			}
			if row.next == nil {
				return
			}
			row.next(e)
			if row.frame {
				if f := c.expect(gwapi.TypeRecord); len(f.Envelope) == 0 {
					t.Fatal("empty record frame")
				}
			} else {
				c.quiet(pollEvery + 500*time.Millisecond)
			}
			st, err = e.st.Stats(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(st.RecordFramesRefused) != 0 {
				t.Fatalf("refusal stays: %+v", st.RecordFramesRefused)
			}
		})
	}
}
