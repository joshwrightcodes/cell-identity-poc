package mgmt

import (
	"crypto/ed25519"
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"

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
		"stage":     func() error { _, err := k.plane.StageKey(ctx); return err },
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
		"approve_keys": func() error {
			return k.plane.ApproveKeys(ctx, cell1, "approver-a", make([]byte, ed25519.SignatureSize))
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

// Every other guarded path: each needs a state that reaches its signature before the refusal.
func TestBehindRefusesEveryAdoptionPath(t *testing.T) {
	behind := func(k *rig) {
		k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, Epoch: 9})
		if !k.plane.Behind().Behind {
			t.Fatal("setup: not behind")
		}
	}
	refused := func(t *testing.T, err error) {
		t.Helper()
		if r, d := reasonDetail(err); r != mgmtapi.ReasonStateBehind || d != markEnvdEpoch {
			t.Fatalf("want state_behind %s, got %v", markEnvdEpoch, err)
		}
	}
	t.Run("bind", func(t *testing.T) {
		r, _ := boundRig(t, cell1)
		r.release()
		behind(r)
		n := r.nonce(cell2)
		req := mgmtapi.BindRequest{Nonce: n, Token: r.token(cell2, n, r.signers[cell2], nil)}
		_, err := r.plane.Bind(t.Context(), cell2, req)
		refused(t, err)
		// A cell that meets the rule in a report batch gets retry, so it asks again.
		it := mgmtapi.ReportItem{ID: "b1", Cell: cell2, Kind: "bind", Body: json.RawMessage(marshal(t, req))}
		out := r.plane.Reports(t.Context(), mgmtapi.ReportBatch{Items: []mgmtapi.ReportItem{it}}).Outcomes
		if len(out) != 1 || out[0].Outcome != mgmtapi.OutcomeRetry || out[0].Reason != mgmtapi.ReasonStateBehind {
			t.Fatalf("outcome %+v", out)
		}
	})
	t.Run("keycheck", func(t *testing.T) {
		r, _ := boundRig(t, cell1)
		r.release()
		behind(r)
		r.keys.set(cell1, "https://dev-cell-1.test", r.signers[cell1], newSigner(t, "kid-b"))
		r.clk.Advance(61 * time.Second)
		_, err := r.plane.KeyCheck(t.Context(), cell1)
		refused(t, err)
	})
	t.Run("unrevoke", func(t *testing.T) {
		r, _ := boundRig(t, cell1)
		r.release()
		if _, err := r.plane.Revoke(t.Context(), cell1); err != nil {
			t.Fatal(err)
		}
		r.release()
		behind(r)
		_, err := r.plane.Unrevoke(t.Context(), cell1)
		refused(t, err)
	})
	t.Run("portal", func(t *testing.T) {
		r, _ := boundRig(t, cell1)
		r.release()
		behind(r)
		_, err := r.plane.PortalRecreate(t.Context(), cell1, step.TestDigest)
		refused(t, err)
		_, err = r.plane.PortalWithdraw(t.Context(), []string{cell1})
		refused(t, err)
	})
	t.Run("init_approvers", func(t *testing.T) {
		r, _ := boundRig(t, cell1)
		r.release()
		behind(r)
		keys := newApprKeys(t)
		refused(t, r.plane.InitApprovers(t.Context(), genesis(t, keys)))
	})
	t.Run("init_keysets", func(t *testing.T) {
		r, _ := boundRig(t, cell1)
		r.release()
		behind(r)
		rec := newRecKeys(t)
		genR := signedBy(t, recSet(rec, ver(1, 1), ""), rec[0])
		refused(t, r.plane.InitKeysets(t.Context(), map[string][]byte{keyset.ClassRecovery: genR}, popFor(t, genR, rec)))
	})
	t.Run("serve_bundle", func(t *testing.T) {
		r, _ := boundRig(t, cell1)
		res := r.signBundle(cell1, cellComps(), false)
		r.release()
		behind(r)
		_, err := r.plane.ServeBundle(t.Context(), cell1, false, res.Envelope)
		refused(t, err)
	})
}

// A gateway record of a cell that the state does not hold is a mark when it is above the signed
// revision.
func TestBehindGatewayRecordOfUnheldCell(t *testing.T) {
	r, _ := boundRig(t, cell1)
	last := r.release()
	r.plane.Report(mgmtapi.StatusReport{Applied: last, Gateway: &mgmtapi.GatewayStatus{
		Records: map[string]spec.Revision{cell2: last}}})
	if r.plane.Behind().Behind {
		t.Fatal("a record at the signed revision is not behind")
	}
	r.plane.Report(mgmtapi.StatusReport{Applied: last, Gateway: &mgmtapi.GatewayStatus{
		Records: map[string]spec.Revision{cell2: {Epoch: last.Epoch, Counter: last.Counter + 1}}}})
	if !r.plane.Behind().Behind {
		t.Fatal("a record above the signed revision raised no mark")
	}
}

// TestBehindBundleEpoch: a bundle version that a cell reports from an epoch below the epoch of the plane does not hold the plane back,
// because the next set is signed above it. A report from the same epoch or a higher one does.
func TestBehindBundleEpoch(t *testing.T) {
	report := func(k *ksRig, v bundle.Version) {
		k.statusWith(cell1, func(s *op.Status) { s.Bundle = &op.BundleStatus{Version: v, State: "healthy"} })
	}
	t.Run("before_bump", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		report(k, bundle.Version{Epoch: 1, Counter: 9})
		if !k.plane.Behind().Behind {
			t.Fatal("not behind with a higher counter of the current epoch")
		}
	})
	t.Run("old_epoch_after_bump", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		report(k, bundle.Version{Epoch: 1, Counter: 9})
		k.bump(t, 2)
		if v := k.plane.Behind(); v.Behind {
			t.Fatalf("behind on a report of epoch 1 after the bump to epoch 2: %+v", v)
		}
		if _, err := k.plane.SignBundle(t.Context(), cell1, cellComps(), 0, false, "", false); err != nil {
			t.Fatalf("sign after the bump: %v", err)
		}
	})
	t.Run("same_epoch_after_bump", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		k.bump(t, 2)
		report(k, bundle.Version{Epoch: 2, Counter: 9})
		if !k.plane.Behind().Behind {
			t.Fatal("not behind with a higher counter of the new epoch")
		}
	})
	t.Run("higher_epoch", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		report(k, bundle.Version{Epoch: 3, Counter: 1})
		if !k.plane.Behind().Behind {
			t.Fatal("not behind with a report of a higher epoch")
		}
	})
}

// TestBehindPlaneBundleEpoch: the bundle version that envd reports for the control plane follows the same epoch rule as the bundle version of a cell.
func TestBehindPlaneBundleEpoch(t *testing.T) {
	report := func(k *ksRig, v bundle.Version) {
		k.plane.Report(mgmtapi.StatusReport{Applied: k.status().Signed, PlaneBundleStatus: &op.BundleStatus{Version: v, State: "healthy"}})
	}
	behind := func(k *ksRig) bool {
		for _, m := range k.plane.Behind().Marks {
			if m.Name == markPlaneBundle && m.Held != m.Reported {
				return k.plane.Behind().Behind
			}
		}
		return false
	}
	t.Run("before_bump", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		report(k, bundle.Version{Epoch: 1, Counter: 9})
		if !behind(k) {
			t.Fatal("not behind with a higher counter of the current epoch")
		}
	})
	t.Run("old_epoch_after_bump", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		report(k, bundle.Version{Epoch: 1, Counter: 9})
		k.bump(t, 2)
		report(k, bundle.Version{Epoch: 1, Counter: 9})
		if v := k.plane.Behind(); v.Behind {
			t.Fatalf("behind on a report of epoch 1 after the bump to epoch 2: %+v", v)
		}
	})
	t.Run("same_epoch_after_bump", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		k.bump(t, 2)
		report(k, bundle.Version{Epoch: 2, Counter: 9})
		if !behind(k) {
			t.Fatal("not behind with a higher counter of the new epoch")
		}
	})
}

// bundleMark returns the mark of the bundle version of cell1.
func bundleMark(t *testing.T, r *rig) mgmtapi.Mark {
	t.Helper()
	for _, m := range r.plane.Behind().Marks {
		if m.Name == markBundle+"/"+cell1 {
			return m
		}
	}
	t.Fatal("no bundle mark for the cell")
	return mgmtapi.Mark{}
}

// TestBehindHeldBundleSurvivesReplay: a replay of an older set lowers Last, but the plane still
// holds the version of the newest set that it signed, so a cell on that set is not ahead.
func TestBehindHeldBundleSurvivesReplay(t *testing.T) {
	r, _ := boundRig(t, cell1)
	r.release()
	closeOp := func(id, outcome, reason string) {
		t.Helper()
		res := r.bundleResult(id, outcome)
		res.Reason = reason
		want(t, r.one(r.resultItem(res, r.signers[cell1])), mgmtapi.OutcomeAccepted, "", "")
	}
	s1 := r.signBundle(cell1, cellComps(), true)
	closeOp(s1.OpID, op.OutcomeApplied, "")
	s2 := r.signBundle(cell1, appChange(), true)
	closeOp(s2.OpID, op.OutcomeApplied, "")
	r.statusWith(cell1, func(s *op.Status) { s.Bundle = &op.BundleStatus{Version: s2.Version, State: "healthy"} })
	if v := r.plane.Behind(); v.Behind {
		t.Fatalf("behind before the replay: %+v", v)
	}
	replay, err := r.plane.ServeBundle(t.Context(), cell1, false, s1.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	closeOp(replay.OpID, op.OutcomeRefused, op.ReasonVersionOld)
	if v := r.plane.Behind(); v.Behind {
		t.Fatalf("behind after the replay of an older set: %+v", v)
	}
	if m := bundleMark(t, r); m.Held != "1.2" || m.Reported != "1.2" {
		t.Fatalf("bundle mark after the replay: %+v", m)
	}
	if _, err := r.plane.SignBundle(t.Context(), cell1, cellComps(), 0, false, "", false); err != nil {
		t.Fatalf("sign after the replay: %v", err)
	}
}

// TestBehindCellAheadOfSignedCounter: a cell that reports a version above the newest set that the
// plane signed holds the plane back, although a bundle state exists.
func TestBehindCellAheadOfSignedCounter(t *testing.T) {
	r, _ := boundRig(t, cell1)
	r.release()
	for _, comps := range [][]bundle.Component{cellComps(), appChange()} {
		res := r.signBundle(cell1, comps, true)
		want(t, r.one(r.resultItem(r.bundleResult(res.OpID, op.OutcomeApplied), r.signers[cell1])), mgmtapi.OutcomeAccepted, "", "")
	}
	r.statusWith(cell1, func(s *op.Status) {
		s.Bundle = &op.BundleStatus{Version: bundle.Version{Epoch: 1, Counter: 3}, State: "healthy"}
	})
	if !r.plane.Behind().Behind {
		t.Fatal("not behind with a cell above the signed counter")
	}
	if m := bundleMark(t, r); m.Held != "1.2" || m.Reported != "1.3" {
		t.Fatalf("bundle mark: %+v", m)
	}
}

// TestBehindCellFarAheadWedgesUntilRevoked: a cell that reports an epoch and a key set version far
// above the plane holds back every signature, as an honest cell that is ahead does. A local
// revocation of that cell that envd reports, or a revocation in the state, takes its marks out.
func TestBehindCellFarAheadWedgesUntilRevoked(t *testing.T) {
	ahead := bundle.Version{Epoch: math.MaxUint64, Counter: 1}
	wedge := func(k *ksRig) {
		k.statusWith(cell1, func(s *op.Status) {
			s.Epoch = math.MaxUint64
			s.KeySets = map[string]bundle.Version{keyset.ClassRecovery: ahead}
		})
	}
	t.Run("wedged", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		wedge(k)
		_, err := k.plane.SignBundle(t.Context(), cell2, cellComps(), 0, false, "", false)
		if r, _ := reasonDetail(err); r != mgmtapi.ReasonStateBehind {
			t.Fatalf("sign for the other cell: %v", err)
		}
		if _, err := k.plane.ProposeEpoch(t.Context(), 2); ReasonOf(err) != mgmtapi.ReasonEpochUnproven {
			t.Fatalf("propose epoch: %v", err)
		}
	})
	t.Run("local_revocation_clears", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		wedge(k)
		entry := k.entry(newOpKey(t), "0123456789abcdef", k.plane.cfg.Intent.Env, cell1, k.recRev(cell1))
		k.report(k.status().Signed, entry)
		if v := k.plane.Behind(); v.Behind {
			t.Fatalf("behind after the local revocation: %+v", v)
		}
		if _, err := k.plane.ProposeEpoch(t.Context(), 2); err != nil {
			t.Fatalf("propose epoch after the local revocation: %v", err)
		}
		if _, err := k.plane.SignBundle(t.Context(), cell2, cellComps(), 0, false, "", false); err != nil {
			t.Fatalf("sign for the other cell: %v", err)
		}
		if _, err := k.plane.Revoke(t.Context(), cell1); err != nil {
			t.Fatalf("admin revoke of the cell: %v", err)
		}
		if v := k.plane.Behind(); v.Behind {
			t.Fatalf("behind after the admin revoke: %+v", v)
		}
		// envd reports no local entry any more: the revocation in the state keeps the cell out.
		k.report(k.status().Signed)
		if v := k.plane.Behind(); v.Behind {
			t.Fatalf("behind after the report with no local revocation: %+v", v)
		}
		if _, err := k.plane.ProposeEpoch(t.Context(), 2); err != nil {
			t.Fatalf("propose epoch with the cell revoked in the state: %v", err)
		}
	})
	t.Run("honest_cell_ahead_is_not_skipped", func(t *testing.T) {
		k := ksBound(t)
		k.release()
		wedge(k)
		entry := k.entry(newOpKey(t), "fedcba9876543210", k.plane.cfg.Intent.Env, cell2, k.recRev(cell2))
		k.report(k.status().Signed, entry)
		if !k.plane.Behind().Behind {
			t.Fatal("a local revocation of another cell cleared the marks of this cell")
		}
	})
}
