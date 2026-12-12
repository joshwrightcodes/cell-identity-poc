package clusterjwt

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func TestSourceFrom(t *testing.T) {
	in := func(vals ...string) context.Context {
		return metadata.NewIncomingContext(context.Background(), metadata.MD{strings.ToLower(ClientIPKey): vals})
	}
	cases := []struct {
		name string
		ctx  context.Context
		want string
	}{
		{"first value", in("10.1.2.3", "10.9.9.9"), "10.1.2.3"},
		{"mapped", in("::ffff:10.1.2.3"), "10.1.2.3"},
		{"ipv6", in("fd00::7"), "fd00::7"},
		{"zone", in("fe80::1%eth0"), "fe80::1"},
		{"loopback", in("127.0.0.1"), ""},
		{"loopback range", in("127.5.5.5"), ""},
		{"loopback v6", in("::1"), ""},
		{"mapped loopback", in("::ffff:127.0.0.1"), ""},
		{"loopback first", in("127.0.0.1", "10.1.2.3"), ""},
		{"unparsable", in("not-an-ip"), ""},
		{"empty", in(""), ""},
		{"port", in("10.1.2.3:4000"), ""},
		{"absent", metadata.NewIncomingContext(context.Background(), metadata.MD{}), ""},
		{"no metadata", context.Background(), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := sourceFrom(c.ctx)
			if c.want == "" {
				if ok {
					t.Fatalf("source %v, want none", got)
				}
				return
			}
			if !ok || got != netip.MustParseAddr(c.want) {
				t.Fatalf("source %v (ok %v), want %s", got, ok, c.want)
			}
		})
	}
}

// failUnknown makes one charged refusal from the current source of the fixture.
func (f *fixture) failUnknown() error { return f.sendPayload("nope") }

// early opens a stream and sends nothing, so a refusal that comes back proves that the plugin refused before it read.
func (f *fixture) early() error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stream, err := f.client.Attest(f.srcCtx(ctx))
	if err != nil {
		return err
	}
	_, err = stream.Recv()
	return err
}

type held struct {
	stream nodeattestorv1.NodeAttestor_AttestClient
	nonce  string
	cancel context.CancelFunc
}

// hold opens a challenge from the current source and leaves it unanswered.
func (f *fixture) hold(cell string) (*held, error) {
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := f.client.Attest(f.srcCtx(ctx))
	if err != nil {
		cancel()
		return nil, err
	}
	payload, _ := json.Marshal(Payload{Cell: cell})
	if err := stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: payload}}); err != nil {
		cancel()
		return nil, err
	}
	resp, err := stream.Recv()
	if err != nil {
		cancel()
		return nil, err
	}
	return &held{stream: stream, nonce: string(resp.GetChallenge()), cancel: cancel}, nil
}

// finish answers the challenge with a good token and expects an attestation.
func (f *fixture) finish(h *held) {
	f.t.Helper()
	defer h.cancel()
	body, _ := json.Marshal(Response{Token: f.goodToken(h.nonce)})
	if err := h.stream.Send(&nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: body}}); err != nil {
		f.t.Fatal(err)
	}
	if _, err := h.stream.Recv(); err != nil {
		f.t.Fatalf("held attestation: %v", err)
	}
}

func (f *fixture) wantLimited() {
	f.t.Helper()
	wantDenied(f.t, f.failUnknown(), SourceLimited)
}

func TestSourceMissingRefused(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	for _, src := range []string{"", "not-an-ip", "10.0.0.1:99"} {
		f.source = src
		wantDenied(t, f.early(), SourceMissing)
		wantDenied(t, f.sendPayload("dev-cell-1"), SourceMissing)
	}
	f.source = "10.0.0.1"
	if _, err := f.attest("dev-cell-1", f.goodToken); err != nil {
		t.Fatal(err)
	}
}

func TestSourceLoopbackRefused(t *testing.T) {
	f := newFixture(t, fixtureOptions{})
	for _, src := range []string{"127.0.0.1", "127.3.4.5", "::1", "::ffff:127.0.0.1"} {
		f.source = src
		wantDenied(t, f.early(), SourceMissing)
		wantDenied(t, f.sendPayload("dev-cell-1"), SourceMissing)
	}
}

func TestSourceRequiredOff(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "require_source = false\nper_source_failures = 2"})
	f.source = ""
	if _, err := f.attest("dev-cell-1", f.goodToken); err != nil {
		t.Fatal(err)
	}
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.source = "127.0.0.1"
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.source = "bad"
	f.wantLimited()
	f.source = "10.0.0.9"
	wantDenied(t, f.failUnknown(), UnknownCell)
}

func TestFailureBudgetPerSource(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 10"})
	for i := range 10 {
		if err := f.failUnknown(); status.Code(err) != codes.PermissionDenied {
			t.Fatalf("failure %d: %v", i+1, err)
		}
	}
	wantDenied(t, f.early(), SourceLimited)
	f.wantLimited()
	wantDenied(t, f.sendPayload("dev-cell-1"), SourceLimited)
	f.source = "10.0.0.2"
	if _, err := f.attest("dev-cell-1", f.goodToken); err != nil {
		t.Fatalf("another source: %v", err)
	}
}

func TestUnknownCellCharged(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 2"})
	wantDenied(t, f.failUnknown(), UnknownCell)
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.wantLimited()
	if _, err := f.attest("dev-cell-1", f.goodToken); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("limited source attested: %v", err)
	}
}

func TestFailuresCharged(t *testing.T) {
	cases := []struct {
		name string
		hcl  string
		fail func(f *fixture) error
		want Reason
	}{
		{"revoked", "", func(f *fixture) error { return f.sendPayload("dev-cell-2") }, Revoked},
		{"malformed", "", func(f *fixture) error { return f.sendMalformed() }, Malformed},
		{"bad token", "", func(f *fixture) error {
			_, err := f.attest("dev-cell-1", func(string) string { return f.goodToken("an-earlier-challenge") })
			return err
		}, WrongAudience},
		{"challenge abandoned", "", func(f *fixture) error {
			h, err := f.hold("dev-cell-1")
			if err != nil {
				return err
			}
			defer h.cancel()
			if err := h.stream.CloseSend(); err != nil {
				return err
			}
			_, err = h.stream.Recv()
			return err
		}, Abandoned},
		{"challenge timeout", `challenge_timeout = "100ms"`, func(f *fixture) error {
			h, err := f.hold("dev-cell-1")
			if err != nil {
				return err
			}
			defer h.cancel()
			_, err = h.stream.Recv()
			return err
		}, ChallengeTimeout},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 1\n" + c.hcl, revoked: map[string]bool{"dev-cell-2": true}})
			wantDenied(t, c.fail(f), c.want)
			f.wantLimited()
		})
	}
}

func TestSuccessNotCharged(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 1"})
	for i := range 5 {
		if _, err := f.attest("dev-cell-1", f.goodToken); err != nil {
			t.Fatalf("attestation %d: %v", i+1, err)
		}
	}
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.wantLimited()
}

func TestLimiterReasonsNotCharged(t *testing.T) {
	cases := []struct {
		name string
		hcl  string
		// provoke makes the refusal and returns a function that frees what it held.
		provoke func(t *testing.T, f *fixture) func()
	}{
		{"rate_limited", "per_cell_burst = 1\nper_cell_rate = 0.001", func(t *testing.T, f *fixture) func() {
			if _, err := f.attest("dev-cell-1", f.goodToken); err != nil {
				t.Fatal(err)
			}
			_, err := f.attest("dev-cell-1", f.goodToken)
			wantDenied(t, err, RateLimited)
			return func() {}
		}},
		{"too_many_pending", "per_cell_inflight = 1", func(t *testing.T, f *fixture) func() {
			f.source = "10.0.0.2"
			h, err := f.hold("dev-cell-1")
			if err != nil {
				t.Fatal(err)
			}
			f.source = "10.0.0.1"
			_, err = f.hold("dev-cell-1")
			wantDenied(t, err, TooManyPending)
			return func() { f.source = "10.0.0.2"; f.finish(h) }
		}},
		{"source_busy", "per_source_inflight = 1", func(t *testing.T, f *fixture) func() {
			h, err := f.hold("dev-cell-1")
			if err != nil {
				t.Fatal(err)
			}
			_, err = f.hold("dev-cell-1")
			wantDenied(t, err, SourceBusy)
			return func() { f.finish(h) }
		}},
		{"internal", "", func(t *testing.T, f *fixture) func() {
			f.plugin.nonce = func() (string, error) { return "", context.DeadlineExceeded }
			_, err := f.hold("dev-cell-1")
			if status.Code(err) != codes.Internal {
				t.Fatalf("err = %v, want Internal", err)
			}
			f.plugin.nonce = nil
			return func() {}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 1\n" + c.hcl})
			free := c.provoke(t, f)
			free()
			f.source = "10.0.0.1"
			wantDenied(t, f.failUnknown(), UnknownCell)
			f.wantLimited()
		})
	}
}

func TestFailureBucketRefills(t *testing.T) {
	clk := &testClock{t: testNow}
	f := newFixture(t, fixtureOptions{clock: clk.now, extraHCL: "per_source_failures = 2\nper_source_refill = \"6s\""})
	wantDenied(t, f.failUnknown(), UnknownCell)
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.wantLimited()
	clk.advance(5900 * time.Millisecond)
	f.wantLimited()
	clk.advance(200 * time.Millisecond)
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.wantLimited()
	clk.advance(12 * time.Second)
	wantDenied(t, f.failUnknown(), UnknownCell)
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.wantLimited()
}

func TestSourceInflightCap(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_inflight = 2\nper_cell_inflight = 4"})
	var hs []*held
	for i := range 2 {
		h, err := f.hold("dev-cell-1")
		if err != nil {
			t.Fatalf("challenge %d: %v", i+1, err)
		}
		hs = append(hs, h)
	}
	_, err := f.hold("dev-cell-1")
	wantDenied(t, err, SourceBusy)
	if n := f.plugin.st.Load().gate.count("dev-cell-1"); n != 2 {
		t.Fatalf("cell slots in use = %d, want 2", n)
	}
	f.source = "10.0.0.2"
	for i := range 2 {
		h, err := f.hold("dev-cell-1")
		if err != nil {
			t.Fatalf("other source, challenge %d: %v", i+1, err)
		}
		hs = append(hs, h)
	}
	_, err = f.hold("dev-cell-1")
	wantDenied(t, err, SourceBusy)
	f.source = "10.0.0.3"
	_, err = f.hold("dev-cell-1")
	wantDenied(t, err, TooManyPending)
	for _, h := range hs {
		h.cancel()
	}
}

func TestSourceBusyReleasedOnReturn(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_inflight = 1\nchallenge_timeout = \"200ms\"\nper_source_failures = 1000"})
	ip := netip.MustParseAddr(f.source)
	g := func() int { return f.plugin.st.Load().sources.gate.count(ip.String()) }
	h, err := f.hold("dev-cell-1")
	if err != nil {
		t.Fatal(err)
	}
	if g() != 1 {
		t.Fatalf("slots held = %d, want 1", g())
	}
	f.finish(h)
	waitIdle(t, f.plugin)
	if g() != 0 {
		t.Fatalf("slots held after a success = %d", g())
	}
	h, err = f.hold("dev-cell-1")
	if err != nil {
		t.Fatalf("after a success: %v", err)
	}
	_, err = h.stream.Recv()
	wantDenied(t, err, ChallengeTimeout)
	h.cancel()
	waitIdle(t, f.plugin)
	if g() != 0 {
		t.Fatalf("slots held after a timeout = %d", g())
	}
	wantDenied(t, f.failUnknown(), UnknownCell)
	if g() != 0 {
		t.Fatalf("slots held after a refusal = %d", g())
	}
	h, err = f.hold("dev-cell-1")
	if err != nil {
		t.Fatalf("after a timeout: %v", err)
	}
	h.cancel()
}

func TestAttestLogsSource(t *testing.T) {
	f := newFixture(t, fixtureOptions{revoked: map[string]bool{"dev-cell-2": true}})
	if _, err := f.attest("dev-cell-1", f.goodToken); err != nil {
		t.Fatal(err)
	}
	wantDenied(t, f.failUnknown(), UnknownCell)
	wantDenied(t, f.sendPayload("dev-cell-2"), Revoked)
	f.source = ""
	wantDenied(t, f.failUnknown(), SourceMissing)
	for _, msg := range []string{"attested", "attestation refused"} {
		lines := f.logLines(msg)
		if len(lines) == 0 {
			t.Fatalf("no %q line", msg)
		}
		for _, l := range lines {
			if l["reason"] == "source_missing" {
				if _, ok := l["source_ip"]; ok {
					t.Fatalf("a refusal with no source names one: %v", l)
				}
				continue
			}
			if l["source_ip"] != "10.0.0.1" {
				t.Fatalf("%q line has source_ip %v, want 10.0.0.1: %v", msg, l["source_ip"], l)
			}
			if l["reason"] == "revoked" && l["source"] != SourceRecord {
				t.Fatalf("the revocation source moved: %v", l)
			}
		}
	}
}

func TestSourceLimitedLoggedOncePerSource(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 1"})
	for _, src := range []string{"10.0.0.1", "10.0.0.2"} {
		f.source = src
		wantDenied(t, f.failUnknown(), UnknownCell)
		for range 5 {
			f.wantLimited()
		}
	}
	counts := map[any]int{}
	for _, l := range f.logLines("attestation refused") {
		if l["reason"] == "source_limited" {
			counts[l["source_ip"]]++
		}
	}
	if len(counts) != 2 || counts["10.0.0.1"] != 1 || counts["10.0.0.2"] != 1 {
		t.Fatalf("source_limited lines by source = %v, want one each", counts)
	}
}

func (f *fixture) logLines(msg string) []map[string]any {
	f.t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(f.logs.String(), "\n") {
		var l map[string]any
		if json.Unmarshal([]byte(line), &l) == nil && l["@message"] == msg {
			out = append(out, l)
		}
	}
	return out
}

func limitedGauge(t *testing.T, r *sdkmetric.ManualReader) int64 {
	t.Helper()
	var rm metricdata.ResourceMetrics
	if err := r.Collect(context.Background(), &rm); err != nil {
		t.Fatal(err)
	}
	for _, sm := range rm.ScopeMetrics {
		for _, m := range sm.Metrics {
			if m.Name != "cluster_jwt.sources.limited" {
				continue
			}
			g, ok := m.Data.(metricdata.Gauge[int64])
			if !ok || len(g.DataPoints) != 1 || g.DataPoints[0].Attributes.Len() != 0 {
				t.Fatalf("data = %#v, want one int64 gauge point with no attributes", m.Data)
			}
			if m.Unit != "{source}" {
				t.Errorf("unit = %q", m.Unit)
			}
			return g.DataPoints[0].Value
		}
	}
	t.Fatal("no cluster_jwt.sources.limited gauge")
	return 0
}

func TestSourcesLimitedGauge(t *testing.T) {
	clk := &testClock{t: testNow}
	f := newFixture(t, fixtureOptions{clock: clk.now, extraHCL: "per_source_failures = 2"})
	r := meterFixture(t, f)
	if n := limitedGauge(t, r); n != 0 {
		t.Fatalf("gauge = %d at start", n)
	}
	wantDenied(t, f.failUnknown(), UnknownCell)
	if n := limitedGauge(t, r); n != 0 {
		t.Fatalf("gauge = %d with one token left", n)
	}
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.source = "10.0.0.2"
	wantDenied(t, f.failUnknown(), UnknownCell)
	wantDenied(t, f.failUnknown(), UnknownCell)
	if n := limitedGauge(t, r); n != 2 {
		t.Fatalf("gauge = %d, want 2", n)
	}
	clk.advance(6 * time.Second)
	if n := limitedGauge(t, r); n != 0 {
		t.Fatalf("gauge = %d after a refill, want 0", n)
	}
}

func TestSourceLimitedBeforeSourceBusy(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_inflight = 1\nper_source_failures = 1"})
	h, err := f.hold("dev-cell-1")
	if err != nil {
		t.Fatal(err)
	}
	defer h.cancel()
	f.plugin.st.Load().sources.charge(netip.MustParseAddr(f.source))
	wantDenied(t, f.early(), SourceLimited)
}

func TestSourceLimitedLinesKeepFaultLines(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 1"})
	for i := range 40 {
		f.source = fmt.Sprintf("10.2.0.%d", i+1)
		wantDenied(t, f.failUnknown(), UnknownCell)
		f.wantLimited()
	}
	f.plugin.logLimited(f.plugin.log.Error, "records_unreadable", "test fault")
	if n := len(f.logLines("records_unreadable")); n != 1 {
		t.Fatalf("%d records_unreadable lines after 40 limited sources, want 1", n)
	}
}

func TestLimitsFileWrittenWhileRunning(t *testing.T) {
	path := filepath.Join(t.TempDir(), "limits.json")
	f := newFixture(t, fixtureOptions{extraHCL: limitsHCL(path)})
	src := f.plugin.st.Load().sources
	src.mu.Lock()
	src.every = 20 * time.Millisecond
	src.mu.Unlock()
	for range 3 {
		wantDenied(t, f.failUnknown(), UnknownCell)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		got, err := loadLimits(path, testNow)
		if err == nil && len(got) == 1 && got[netip.MustParseAddr(f.source)].Tokens == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the file holds %v (err %v) without a Close, want the source with an empty bucket", got, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// openStream opens a stream from the current source with a context that the test can cancel.
func (f *fixture) openStream() (nodeattestorv1.NodeAttestor_AttestClient, context.CancelFunc) {
	f.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	stream, err := f.client.Attest(f.srcCtx(ctx))
	if err != nil {
		cancel()
		f.t.Fatal(err)
	}
	return stream, cancel
}

func TestCancelBeforePayloadNotCharged(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 2"})
	r := meterFixture(t, f)
	for range 4 {
		_, cancel := f.openStream()
		cancel()
	}
	waitCounts(t, r, map[attestKey]int64{{"unknown", "refused", "malformed"}: 4})
	wantDenied(t, f.failUnknown(), UnknownCell)
	wantDenied(t, f.failUnknown(), UnknownCell)
	f.wantLimited()
}

func TestCancelAfterChallengeCharged(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 2"})
	r := meterFixture(t, f)
	for range 2 {
		h, err := f.hold("dev-cell-1")
		if err != nil {
			t.Fatal(err)
		}
		h.cancel()
	}
	waitCounts(t, r, map[attestKey]int64{{"dev-cell-1", "refused", "challenge_abandoned"}: 2})
	f.wantLimited()
}

// failedSendStream is a stream whose challenge Send fails after the payload.
type failedSendStream struct {
	fakeStream
}

func (s *failedSendStream) Send(*nodeattestorv1.AttestResponse) error { return io.ErrClosedPipe }

func TestFailedChallengeSendNotCharged(t *testing.T) {
	f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 2"})
	b, _ := json.Marshal(Payload{Cell: "dev-cell-1"})
	for range 4 {
		ctx, cancel := context.WithCancel(metadata.NewIncomingContext(context.Background(), metadata.Pairs(ClientIPKey, "10.0.0.7")))
		cancel()
		s := &failedSendStream{fakeStream{ctx: ctx, reqs: []*nodeattestorv1.AttestRequest{
			{Request: &nodeattestorv1.AttestRequest_Payload{Payload: b}}}}}
		wantDenied(t, f.plugin.Attest(s), Abandoned)
	}
	ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(ClientIPKey, "10.0.0.7"))
	wantDenied(t, f.plugin.Attest(&fakeStream{ctx: ctx, reqs: []*nodeattestorv1.AttestRequest{
		{Request: &nodeattestorv1.AttestRequest_Payload{Payload: []byte(`{"cell":"nope"}`)}}}}), UnknownCell)
}

func TestClientEOFCharged(t *testing.T) {
	t.Run("before the payload", func(t *testing.T) {
		f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 2"})
		for range 2 {
			stream, cancel := f.openStream()
			if err := stream.CloseSend(); err != nil {
				t.Fatal(err)
			}
			_, err := stream.Recv()
			wantDenied(t, err, Malformed)
			cancel()
		}
		f.wantLimited()
	})
	t.Run("during the challenge", func(t *testing.T) {
		f := newFixture(t, fixtureOptions{extraHCL: "per_source_failures = 2"})
		for range 2 {
			h, err := f.hold("dev-cell-1")
			if err != nil {
				t.Fatal(err)
			}
			if err := h.stream.CloseSend(); err != nil {
				t.Fatal(err)
			}
			_, err = h.stream.Recv()
			wantDenied(t, err, Abandoned)
			h.cancel()
		}
		f.wantLimited()
	})
}

// fakeStream is a server stream that replays two requests and runs a hook when the challenge goes out.
type fakeStream struct {
	grpc.ServerStream
	ctx    context.Context
	reqs   []*nodeattestorv1.AttestRequest
	onSend func()
	mu     sync.Mutex
}

func (s *fakeStream) Context() context.Context { return s.ctx }

func (s *fakeStream) Recv() (*nodeattestorv1.AttestRequest, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.reqs) == 0 {
		return nil, io.EOF
	}
	r := s.reqs[0]
	s.reqs = s.reqs[1:]
	return r, nil
}

func (s *fakeStream) Send(*nodeattestorv1.AttestResponse) error {
	if s.onSend != nil {
		s.onSend()
	}
	return nil
}

// TestDecodedRefusalsChargeAfterCancel checks that a client cannot make a refusal free by cancelling
// the stream after it sent a payload or a reply.
func TestDecodedRefusalsChargeAfterCancel(t *testing.T) {
	payload := func(cell string) *nodeattestorv1.AttestRequest {
		b, _ := json.Marshal(Payload{Cell: cell})
		return &nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_Payload{Payload: b}}
	}
	reply := func(token string) *nodeattestorv1.AttestRequest {
		b, _ := json.Marshal(Response{Token: token})
		return &nodeattestorv1.AttestRequest{Request: &nodeattestorv1.AttestRequest_ChallengeResponse{ChallengeResponse: b}}
	}
	cases := []struct {
		name string
		want Reason
		// stream returns a stream whose context is cancelled before the plugin refuses.
		stream func(f *fixture, cancel context.CancelFunc, ctx context.Context, armed *bool) *fakeStream
	}{
		{"unknown cell", UnknownCell, func(f *fixture, cancel context.CancelFunc, ctx context.Context, _ *bool) *fakeStream {
			cancel()
			return &fakeStream{ctx: ctx, reqs: []*nodeattestorv1.AttestRequest{payload("nope")}}
		}},
		{"bad reply", WrongAudience, func(f *fixture, cancel context.CancelFunc, ctx context.Context, armed *bool) *fakeStream {
			return &fakeStream{ctx: ctx, onSend: func() { *armed = true },
				reqs: []*nodeattestorv1.AttestRequest{payload("dev-cell-1"), reply(f.goodToken("an-earlier-challenge"))}}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var armed bool
			var cancel context.CancelFunc
			clk := func() time.Time {
				if armed && cancel != nil {
					cancel()
				}
				return testNow
			}
			f := newFixture(t, fixtureOptions{clock: clk, extraHCL: "per_source_failures = 2"})
			for i := range 6 {
				var ctx context.Context
				ctx, cancel = context.WithCancel(metadata.NewIncomingContext(context.Background(), metadata.Pairs(ClientIPKey, "10.0.0.7")))
				armed = false
				err := f.plugin.Attest(c.stream(f, cancel, ctx, &armed))
				want := c.want
				if i >= 2 {
					want = SourceLimited
				}
				wantDenied(t, err, want)
			}
		})
	}
}
