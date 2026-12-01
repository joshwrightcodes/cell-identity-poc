package mgmt

import (
	"strings"
	"testing"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
)

// signPaths returns one call for each way that the plane signs, except the epoch calls and the
// restores, which are the ways out of a state that is behind.
func (k *ksRig) signPaths() map[string]func() error {
	ctx := k.t.Context()
	return map[string]func() error{
		"bundle": func() error {
			_, err := k.plane.SignBundle(ctx, cell1, cellComps(), 0, false, "", false)
			return err
		},
		"op": func() error {
			_, _, err := k.plane.CreateOp(ctx, cell1, op.KindDemoAppend, []byte(`{"line":"x"}`), 0, true)
			return err
		},
		"step": func() error {
			_, err := k.plane.SignStep(ctx, step.Step{BootstrapSHA256: step.TestDigest})
			return err
		},
		"revoke":    func() error { _, err := k.plane.Revoke(ctx, cell1); return err },
		"rotate":    func() error { _, err := k.plane.RotateKey(ctx); return err },
		"emergency": func() error { _, err := k.plane.RotateKeyEmergency(ctx); return err },
		"portal": func() error {
			_, err := k.plane.PortalRecreate(ctx, cell1, step.TestDigest)
			return err
		},
		"directory": func() error {
			_, err := k.plane.ProposeApprovers(ctx, approve.Directory{}, false)
			return err
		},
		"keyset": func() error {
			_, err := k.plane.ProposeKeyset(ctx, keyset.Set{Class: keyset.ClassRecovery}, keyset.Quorum, false)
			return err
		},
		"serve_keyset": func() error { return k.plane.ServeKeyset(ctx, keyset.ClassRecovery, []byte(`{}`)) },
	}
}

// behindRows are the causes of the behind rule and what ends each one. A cause sets a report above
// what the plane holds, and an end sets it back to what the plane holds.
var behindRows = []struct {
	name  string
	mark  string
	cause func(k *ksRig)
	end   func(k *ksRig)
}{
	{"envd_applied", markApplied,
		func(k *ksRig) {
			last := k.status().Signed
			k.plane.Report(mgmtapi.StatusReport{Applied: spec.Revision{Epoch: last.Epoch, Counter: last.Counter + 3}})
		},
		func(k *ksRig) { k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed}) }},
	{"gateway_record", markGateway,
		func(k *ksRig) {
			last := k.status().Signed
			k.plane.Report(mgmtapi.StatusReport{Applied: last, Gateway: &mgmtapi.GatewayStatus{
				Records: map[string]spec.Revision{cell1: {Epoch: last.Epoch, Counter: last.Counter + 3}}}})
		},
		func(k *ksRig) {
			last := k.status().Signed
			k.plane.Report(mgmtapi.StatusReport{Applied: last, Gateway: &mgmtapi.GatewayStatus{
				Records: map[string]spec.Revision{cell1: k.plane.snap.Load().st.Cells[cell1].Record}}})
		}},
	{"bundle_version", markBundle,
		func(k *ksRig) {
			k.statusWith(cell1, func(s *op.Status) {
				s.Bundle = &op.BundleStatus{Version: bundle.Version{Epoch: 1, Counter: 9}, State: "healthy"}
			})
		},
		func(k *ksRig) { k.statusWith(cell1, func(s *op.Status) {}) }},
	{"keyset_version", markKeyset,
		func(k *ksRig) {
			k.statusWith(cell1, func(s *op.Status) {
				s.KeySets = map[string]bundle.Version{keyset.ClassRecovery: {Epoch: 1, Counter: 9}}
			})
		},
		func(k *ksRig) {
			k.statusWith(cell1, func(s *op.Status) {
				s.KeySets = map[string]bundle.Version{keyset.ClassRecovery: {Epoch: 1, Counter: 1}}
			})
		}},
	{"directory_version", markDirectory,
		func(k *ksRig) {
			k.statusWith(cell1, func(s *op.Status) { s.Approvers = bundle.Version{Epoch: 1, Counter: 3} })
		},
		func(k *ksRig) { k.statusWith(cell1, func(s *op.Status) {}) }},
	{"epoch", markEnvdEpoch,
		func(k *ksRig) { k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Epoch: 9}) },
		func(k *ksRig) { k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed}) }},
	{"no_report_since_start", markFirstReport,
		func(k *ksRig) {
			k.mod = func(c *Config) { c.AssumeReport = false }
			k.restart(nil)
		},
		func(k *ksRig) { k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed}) }},
}

func TestBehindRefusesEverySign(t *testing.T) {
	for _, row := range behindRows {
		t.Run(row.name, func(t *testing.T) {
			k := ksBound(t)
			k.release()
			if v := k.plane.Behind(); v.Behind {
				t.Fatalf("behind before the cause: %+v", v)
			}
			row.cause(k)
			v := k.plane.Behind()
			var named []string
			for _, m := range v.Marks {
				if strings.HasPrefix(m.Name, row.mark) && m.Held != m.Reported {
					named = append(named, m.Name)
				}
			}
			if !v.Behind || len(named) == 0 && row.name != "no_report_since_start" {
				t.Fatalf("behind %v, marks %+v", v.Behind, v.Marks)
			}
			if st := k.status(); !st.Behind || len(st.Marks) != len(v.Marks) {
				t.Fatalf("status behind %v with %d marks", st.Behind, len(st.Marks))
			}
			seq := k.status().Seq
			for name, call := range k.signPaths() {
				if name == "revoke" && (row.name == "envd_applied" || row.name == "no_report_since_start") {
					// A revoke waits in the queue until envd reports the signed revision, and signs then.
					continue
				}
				err := call()
				if r, d := reasonDetail(err); r != mgmtapi.ReasonStateBehind || !strings.HasPrefix(d, row.mark) {
					t.Errorf("%s: reason %q detail %q, want state_behind %s: %v", name, r, d, row.mark, err)
				}
			}
			if after := k.status().Seq; after != seq {
				t.Fatalf("a refused path changed the state: %d to %d", seq, after)
			}
		})
	}
}

func TestBehindClearsAtMarks(t *testing.T) {
	for _, row := range behindRows {
		t.Run(row.name, func(t *testing.T) {
			k := ksBound(t)
			k.release()
			row.cause(k)
			if !k.plane.Behind().Behind {
				t.Fatal("setup: not behind")
			}
			row.end(k)
			if v := k.plane.Behind(); v.Behind {
				t.Fatalf("still behind at the marks: %+v", v)
			}
			if _, err := k.plane.SignBundle(t.Context(), cell1, cellComps(), 0, false, "", false); err != nil {
				t.Fatalf("sign after the marks cleared: %v", err)
			}
		})
	}
}

func TestBehindMarkFormat(t *testing.T) {
	k := ksBound(t)
	k.release()
	k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Epoch: 4})
	want := map[string][2]string{
		markEnvdEpoch: {"0", "4"},
		markApplied:   {"1.3", "1.3"},
	}
	last := k.status().Signed
	want[markApplied] = [2]string{formatRev(last), formatRev(last)}
	got := 0
	for _, m := range k.plane.Behind().Marks {
		if w, ok := want[m.Name]; ok {
			got++
			if m.Held != w[0] || m.Reported != w[1] {
				t.Errorf("mark %s: %q %q, want %q %q", m.Name, m.Held, m.Reported, w[0], w[1])
			}
		}
	}
	if got != len(want) {
		t.Fatalf("%d of %d marks listed", got, len(want))
	}
}

func formatRev(r spec.Revision) string {
	return mark{held: bundle.Version{Epoch: r.Epoch, Counter: r.Counter}}.format(bundle.Version{Epoch: r.Epoch, Counter: r.Counter})
}

// gaugeValue returns the value of a gauge with no attributes.
func gaugeValue(t *testing.T, reader *sdkmetric.ManualReader, name string) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if g, ok := m.Data.(metricdata.Gauge[int64]); ok && m.Name == name && len(g.DataPoints) == 1 {
				return g.DataPoints[0].Value
			}
		}
	}
	t.Fatalf("no gauge %s", name)
	return 0
}

func TestEpochAndBehindMetrics(t *testing.T) {
	r, reader := boundRig(t, cell1, cell2)
	k := r.initKeysets(t)
	k.release()
	if gaugeValue(t, reader, "mgmtd.epoch") != 1 || gaugeValue(t, reader, "mgmtd.state.behind") != 0 {
		t.Fatal("gauges at the start")
	}
	last := k.status().Signed
	k.plane.Report(mgmtapi.StatusReport{Applied: spec.Revision{Epoch: last.Epoch, Counter: last.Counter + 1}})
	if gaugeValue(t, reader, "mgmtd.state.behind") != 1 {
		t.Fatal("not behind in the gauge")
	}
	k.bump(t, 4)
	if gaugeValue(t, reader, "mgmtd.epoch") != 4 || gaugeValue(t, reader, "mgmtd.state.behind") != 0 {
		t.Fatal("gauges after the statement")
	}
}
