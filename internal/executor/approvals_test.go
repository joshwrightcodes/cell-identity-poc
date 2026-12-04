package executor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	clienttesting "k8s.io/client-go/testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/approvestore"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/gwapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

func seedKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

var apprA, apprB, apprC = seedKey(1), seedKey(2), seedKey(3)

func apprPub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func directory() approve.Directory {
	return approve.Directory{Env: "dev", Version: bundle.Version{Epoch: 1, Counter: 1}, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{approve.RolePlatform}, PublicKey: apprPub(apprA)},
		{ID: "approver-b", Roles: []string{approve.RolePlatform}, PublicKey: apprPub(apprB)},
		{ID: "approver-c", Roles: []string{approve.RoleApp}, PublicKey: apprPub(apprC)},
	}}
}

func addSig(t *testing.T, env []byte, id string, k ed25519.PrivateKey) []byte {
	t.Helper()
	out, err := record.AddSignature(env, approve.DirectoryPayloadType, id, k)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// genesisEnv returns the genesis signed by the approvers, and by mgmtd under key.
func genesisEnv(t *testing.T, mgmt ed25519.PrivateKey) []byte {
	t.Helper()
	env, err := approve.SignDirectory(directory(), approve.KeyIDMgmt, mgmt)
	if err != nil {
		t.Fatal(err)
	}
	for id, k := range map[string]ed25519.PrivateKey{"approver-a": apprA, "approver-b": apprB, "approver-c": apprC} {
		env = addSig(t, env, id, k)
	}
	return env
}

// nextEnv returns the successor of prev, signed by mgmtd and two approvers of prev.
func nextEnv(t *testing.T, prev []byte, mgmt ed25519.PrivateKey) []byte {
	t.Helper()
	h, _, err := approve.ParseDirectory(prev)
	if err != nil {
		t.Fatal(err)
	}
	d := h.Directory
	d.Version.Counter++
	d.PreviousSHA256 = h.PayloadSHA256
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, mgmt)
	if err != nil {
		t.Fatal(err)
	}
	return addSig(t, addSig(t, env, "approver-a", apprA), "approver-b", apprB)
}

func chainJSON(chain ...[]byte) json.RawMessage {
	parts := make([]json.RawMessage, len(chain))
	for i, c := range chain {
		parts[i] = c
	}
	out, _ := json.Marshal(parts)
	return out
}

// cellRecord signs a record of cell in env that carries the approvers field.
func cellRecord(t *testing.T, key ed25519.PrivateKey, cell, env string, approvers json.RawMessage) []byte {
	t.Helper()
	x := base64.RawURLEncoding.EncodeToString(apprPub(key))
	c := record.Cell{
		Name: cell, Env: env, Issuer: "https://issuer.test", Epoch: 1, Counter: 1, Approvers: approvers,
		JWKS: json.RawMessage(fmt.Sprintf(`{"keys":[{"kty":"OKP","crv":"Ed25519","x":%q}]}`, x)),
	}
	env2, err := record.Sign(c, key)
	if err != nil {
		t.Fatal(err)
	}
	return env2
}

func (r *rig) approvals() *approvestore.Store {
	return &approvestore.Store{Client: r.client, Namespace: DefaultNamespace, Name: "approval-state"}
}

func (r *rig) approvalExecutor(st *approvestore.Store, mod ...func(*Config)) *Executor {
	return r.executor("uid-1", append([]func(*Config){func(c *Config) { c.Approvals = st }}, mod...)...)
}

func heldVersion(t *testing.T, st *approvestore.Store) bundle.Version {
	t.Helper()
	h, err := st.Held(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if h == nil {
		return bundle.Version{}
	}
	return h.Directory.Version
}

func v(c uint64) bundle.Version { return bundle.Version{Epoch: 1, Counter: c} }

func TestRecordFrameAdoptsDirectory(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	g := genesisEnv(t, r.priv)
	if err := e.TakePin(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	d2 := nextEnv(t, g, r.priv)
	d3 := nextEnv(t, d2, r.priv)
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "dev", chainJSON(d2, d3)))
	if got := heldVersion(t, st); got != v(3) {
		t.Fatalf("held %+v, want 1.3 after a chain of two", got)
	}
	cm, err := r.client.CoreV1().ConfigMaps(DefaultNamespace).Get(t.Context(), "approval-state", metav1.GetOptions{})
	if err != nil || cm.Data["directory.json"] != string(d3) {
		t.Fatalf("stored directory %v: %v", cm, err)
	}
}

func TestRecordFrameOtherCellIgnored(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	g := genesisEnv(t, r.priv)
	if err := e.TakePin(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	d2 := nextEnv(t, g, r.priv)
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-2", "dev", chainJSON(d2)))
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "prod", chainJSON(d2)))
	if got := heldVersion(t, st); got != v(1) {
		t.Fatalf("held %+v, want 1.1", got)
	}
}

func TestRecordFrameBadSignatureIgnored(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	g := genesisEnv(t, r.priv)
	if err := e.TakePin(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	d2 := nextEnv(t, g, r.priv)
	e.TakeRecord(t.Context(), cellRecord(t, apprC, "cell-1", "dev", chainJSON(d2)))
	if got := heldVersion(t, st); got != v(1) {
		t.Fatalf("held %+v after a record under another key, want 1.1", got)
	}
}

func TestRecordFrameDirectoryRefused(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	g := genesisEnv(t, r.priv)
	if err := e.TakePin(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	// The record is right, but mgmtd alone signs the next directory.
	h, _, _ := approve.ParseDirectory(g)
	d := h.Directory
	d.Version.Counter++
	d.PreviousSHA256 = h.PayloadSHA256
	mgmtOnly, err := approve.SignDirectory(d, approve.KeyIDMgmt, r.priv)
	if err != nil {
		t.Fatal(err)
	}
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "dev", chainJSON(mgmtOnly)))
	if got := heldVersion(t, st); got != v(1) {
		t.Fatalf("held %+v after a directory that mgmtd alone signed, want 1.1", got)
	}
}

func TestRecordFrameNoGenesisWithoutHeld(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	reader, meter := testMeter()
	e := r.approvalExecutor(st, func(c *Config) { c.Meter = meter })
	g := genesisEnv(t, r.priv)
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "dev", chainJSON(nextEnv(t, g, r.priv))))
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "dev", chainJSON(g)))
	if h, err := st.Held(t.Context()); err != nil || h != nil {
		t.Fatalf("held %+v, %v: a record frame seeded a directory", h, err)
	}
	if got := refusals(t, reader)["unpinned"]; got != 2 {
		t.Fatalf("unpinned refusals %d, want 2", got)
	}
}

func TestRecordFrameAbsentApproversIgnored(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	reader, meter := testMeter()
	e := r.approvalExecutor(st, func(c *Config) { c.Meter = meter })
	if err := e.TakePin(t.Context(), genesisEnv(t, r.priv)); err != nil {
		t.Fatal(err)
	}
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "dev", nil))
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "dev", json.RawMessage("null")))
	if got := heldVersion(t, st); got != v(1) {
		t.Fatalf("held %+v, want 1.1", got)
	}
	if n := len(refusals(t, reader)); n != 0 {
		t.Fatalf("an absent field counted as a refusal: %v", refusals(t, reader))
	}
}

func refusals(t *testing.T, reader *sdkmetric.ManualReader) map[string]int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	out := map[string]int64{}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "celld.approvers.refused" {
				continue
			}
			for _, dp := range m.Data.(metricdata.Sum[int64]).DataPoints {
				d, _ := dp.Attributes.Value("detail")
				out[d.AsString()] += dp.Value
			}
		}
	}
	return out
}

func TestPinGenesisWhenNoneHeld(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	// The pin is a later directory, and the cell takes it on trust as its first.
	d3 := nextEnv(t, nextEnv(t, genesisEnv(t, r.priv), r.priv), r.priv)
	if err := e.TakePin(t.Context(), d3); err != nil {
		t.Fatal(err)
	}
	if got := heldVersion(t, st); got != v(3) {
		t.Fatalf("held %+v, want 1.3 from the pin", got)
	}
}

func TestPinCannotReplaceHeld(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	g := genesisEnv(t, r.priv)
	d2 := nextEnv(t, g, r.priv)
	if err := e.TakePin(t.Context(), d2); err != nil {
		t.Fatal(err)
	}
	// A pin of another payload at the held version, one below it, and one two above it.
	h, _, _ := approve.ParseDirectory(d2)
	other := h.Directory
	other.Approvers = other.Approvers[:2]
	otherEnv, err := approve.SignDirectory(other, approve.KeyIDMgmt, r.priv)
	if err != nil {
		t.Fatal(err)
	}
	for name, pin := range map[string][]byte{
		"same version, other payload": otherEnv,
		"lower version":               g,
		"two above":                   nextEnv(t, nextEnv(t, d2, r.priv), r.priv),
	} {
		if err := e.TakePin(t.Context(), pin); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := heldVersion(t, st); got != v(2) {
			t.Fatalf("%s: held %+v, want 1.2", name, got)
		}
		if h, _ := st.Held(t.Context()); !bytes.Equal(h.Envelope, d2) {
			t.Fatalf("%s: the held envelope changed", name)
		}
	}
}

func TestPinChainedUpdateAdopted(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	g := genesisEnv(t, r.priv)
	if err := e.TakePin(t.Context(), g); err != nil {
		t.Fatal(err)
	}
	if err := e.TakePin(t.Context(), nextEnv(t, g, r.priv)); err != nil {
		t.Fatal(err)
	}
	if got := heldVersion(t, st); got != v(2) {
		t.Fatalf("held %+v, want 1.2: a pin one step above is a change", got)
	}
}

func TestStatusCarriesApprovers(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	e := r.approvalExecutor(st)
	status := NewStatus("cell-1", "celld-uid-1", "uid-1", "v1", func() time.Time { return r.clock.Now() }, e)
	if got := status().Approvers; got != (bundle.Version{}) {
		t.Fatalf("status approvers %+v with no directory", got)
	}
	if err := e.TakePin(t.Context(), nextEnv(t, genesisEnv(t, r.priv), r.priv)); err != nil {
		t.Fatal(err)
	}
	if got := status().Approvers; got != v(2) {
		t.Fatalf("status approvers %+v, want 1.2", got)
	}
	plain := r.executor("uid-2")
	if got := NewStatus("cell-1", "p", "u", "v", func() time.Time { return r.clock.Now() }, plain)().Approvers; got != (bundle.Version{}) {
		t.Fatalf("status approvers %+v without approvals", got)
	}
}

func TestApproversMetrics(t *testing.T) {
	r := newRig(t)
	reader, meter := testMeter()
	st := r.approvals()
	e := r.approvalExecutor(st, func(c *Config) { c.Meter = meter })
	if got := versionGauge(t, reader); got != 0 {
		t.Fatalf("gauge %v with no directory", got)
	}
	if err := e.TakePin(t.Context(), nextEnv(t, genesisEnv(t, r.priv), r.priv)); err != nil {
		t.Fatal(err)
	}
	if got := versionGauge(t, reader); got != 2 {
		t.Fatalf("gauge %v, want 2", got)
	}
}

func TestDirectoryBeforeWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.stop()
		st := f.rig.approvals()
		g := genesisEnv(t, f.rig.priv)
		var seen atomic.Pointer[bundle.Version]
		kinds := f.rig.kinds()
		kinds[testKind] = func(ctx context.Context, e *Executor, _ op.Operation) error {
			h, err := e.cfg.Approvals.Held(ctx)
			if err != nil || h == nil {
				return fmt.Errorf("no directory: %v", err)
			}
			ver := h.Directory.Version
			seen.Store(&ver)
			return nil
		}
		f.exec = f.rig.approvalExecutor(st, func(c *Config) { c.Kinds = kinds })
		f.cfg.Exec = f.exec
		if err := f.exec.TakePin(t.Context(), g); err != nil {
			t.Fatal(err)
		}
		base := len(f.rig.client.Actions())
		d2 := nextEnv(t, g, f.rig.priv)
		rec := cellRecord(t, f.rig.priv, "cell-1", "dev", chainJSON(d2))
		lease, opID := f.lease("l1", fence(1, 1))
		f.g.handler = func(s *gwStream) {
			s.loop(func(fr gwapi.Frame) bool {
				if fr.Type != gwapi.TypeClaim {
					return false
				}
				_ = s.send(gwapi.Frame{Type: gwapi.TypeRecord, Envelope: rec})
				_ = s.send(lease)
				return true
			})
		}
		f.start()
		waitFor(t, 10*time.Second, "the result", func() bool { return len(resultsFor(t, f, opID)) > 0 })
		if got := seen.Load(); got == nil || *got != v(2) {
			t.Fatalf("the work saw directory %v, want 1.2: the record frame must come first", got)
		}
		// The write of the new directory comes before the first write of the record of the lease.
		stateAt, workAt := -1, -1
		for i, a := range f.rig.client.Actions()[base:] {
			if a.GetResource().Resource != "configmaps" || (a.GetVerb() != "update" && a.GetVerb() != "create") {
				continue
			}
			name := ""
			switch a := a.(type) {
			case clienttesting.UpdateAction:
				name = a.GetObject().(metav1.Object).GetName()
			case clienttesting.CreateAction:
				name = a.GetObject().(metav1.Object).GetName()
			}
			switch {
			case name == "approval-state" && stateAt < 0:
				stateAt = i
			case name != "approval-state" && workAt < 0:
				workAt = i
			}
		}
		if stateAt < 0 || workAt < 0 || stateAt > workAt {
			t.Fatalf("the approval-state write is at action %d and the first record write at %d, want the state first", stateAt, workAt)
		}
	})
}

func TestRecordFrameWithoutEnvelopeIgnored(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t)
		defer f.stop()
		st := f.rig.approvals()
		reader, meter := testMeter()
		f.exec = f.rig.approvalExecutor(st, func(c *Config) { c.Meter = meter })
		f.cfg.Exec = f.exec
		if err := f.exec.TakePin(t.Context(), genesisEnv(t, f.rig.priv)); err != nil {
			t.Fatal(err)
		}
		f.g.handler = func(s *gwStream) {
			s.loop(func(fr gwapi.Frame) bool {
				if fr.Type == gwapi.TypeClaim {
					_ = s.send(gwapi.Frame{Type: gwapi.TypeRecord})
				}
				return false
			})
		}
		f.start()
		waitFor(t, 10*time.Second, "a second claim", func() bool { return len(f.g.frames(gwapi.TypeClaim)) > 1 })
		if got := heldVersion(t, st); got != v(1) {
			t.Fatalf("held %+v", got)
		}
		if n := refusals(t, reader); len(n) != 0 {
			t.Fatalf("a frame with no envelope counted as a refusal: %v", n)
		}
	})
}

func versionGauge(t *testing.T, reader *sdkmetric.ManualReader) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := reader.Collect(t.Context(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name == "celld.approvers.version" {
				return m.Data.(metricdata.Gauge[int64]).DataPoints[0].Value
			}
		}
	}
	t.Fatal("no metric celld.approvers.version")
	return 0
}

func TestStateDecodeErrorRefusesSets(t *testing.T) {
	r := newRig(t)
	st := r.approvals()
	reader, meter := testMeter()
	e := r.approvalExecutor(st, func(c *Config) { c.Meter = meter })
	if _, err := r.client.CoreV1().ConfigMaps(DefaultNamespace).Create(t.Context(), &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: "approval-state", Namespace: DefaultNamespace},
		Data:       map[string]string{"directory.json": "not an envelope"},
	}, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	g := genesisEnv(t, r.priv)
	if err := e.TakePin(t.Context(), g); err != nil {
		t.Fatalf("a state that does not decode ends the pin step: %v", err)
	}
	e.TakeRecord(t.Context(), cellRecord(t, r.priv, "cell-1", "dev", chainJSON(nextEnv(t, g, r.priv))))
	if _, err := st.Held(t.Context()); !errors.Is(err, approvestore.ErrState) {
		t.Fatalf("Held error %v, want ErrState", err)
	}
	if got := refusals(t, reader)["state"]; got != 2 {
		t.Fatalf("state refusals %d, want 2", got)
	}
}
