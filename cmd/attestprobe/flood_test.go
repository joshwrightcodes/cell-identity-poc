package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"

	"github.com/joshwrightcodes/cell-identity-poc/internal/clusterjwt"
)

// fakeAgent plays the AttestAgent service. Each dial opens a stream: the server sends a challenge,
// and after the answer it refuses with the reason of the cell.
type fakeAgent struct {
	mu        sync.Mutex
	params    map[string]int
	answers   map[string]int
	tokens    []string
	victimErr string
}

func newFakeAgent() *fakeAgent {
	return &fakeAgent{params: map[string]int{}, answers: map[string]int{}, victimErr: "source_limited"}
}

func (a *fakeAgent) stats(cell string) (params, answers int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for c, n := range a.params {
		if (cell == "unknown" && strings.HasPrefix(c, "flood-unknown-")) || c == cell {
			params += n
			answers += a.answers[c]
		}
	}
	return
}

type agentStream struct {
	a    *fakeAgent
	cell string
	step int
}

func (s *agentStream) Send(r *agentv1.AttestAgentRequest) error {
	s.a.mu.Lock()
	defer s.a.mu.Unlock()
	if p := r.GetParams(); p != nil {
		var pl clusterjwt.Payload
		if err := json.Unmarshal(p.GetData().GetPayload(), &pl); err != nil {
			return err
		}
		s.cell = pl.Cell
		s.a.params[s.cell]++
	}
	if resp := r.GetChallengeResponse(); resp != nil {
		var body clusterjwt.Response
		if err := json.Unmarshal(resp, &body); err != nil {
			return err
		}
		s.a.answers[s.cell]++
		s.a.tokens = append(s.a.tokens, body.Token)
	}
	return nil
}

func (s *agentStream) Recv() (*agentv1.AttestAgentResponse, error) {
	s.step++
	if s.step == 1 {
		return &agentv1.AttestAgentResponse{Step: &agentv1.AttestAgentResponse_Challenge{Challenge: []byte(testNonce)}}, nil
	}
	reason := s.a.victimErr
	if strings.HasPrefix(s.cell, "flood-unknown-") {
		reason = "unknown_cell"
	}
	return nil, status.Error(codes.PermissionDenied, "nodeattestor(cluster_jwt): cluster_jwt: "+reason)
}

func (a *fakeAgent) deps(t *testing.T, every time.Duration) deps {
	t.Helper()
	cs, _ := tokenServer(t)
	return deps{
		lookupEnv:    podEnv(nil),
		readFile:     func(string) ([]byte, error) { return nil, fmt.Errorf("no file") },
		tokenClient:  func() (corev1client.ServiceAccountsGetter, error) { return cs.CoreV1(), nil },
		summaryEvery: every,
		dial: func(context.Context, config) (attestStream, func(), error) {
			return &agentStream{a: a}, func() {}, nil
		},
	}
}

func floodArgs(duration, mix string, workers int) []string {
	return append([]string{"--flood", "--duration", duration, "--mix", mix, "--workers", fmt.Sprint(workers)}, baseArgs...)
}

func runFloodTest(t *testing.T, d deps, args []string) ([]map[string]any, int) {
	t.Helper()
	var out bytes.Buffer
	done := make(chan int, 1)
	go func() { done <- execute(context.Background(), args, &out, d) }()
	var code int
	select {
	case code = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the flood did not stop at its duration")
	}
	var lines []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		var rec map[string]any
		if err := json.Unmarshal([]byte(l), &rec); err != nil {
			t.Fatalf("line %q is not JSON: %v", l, err)
		}
		lines = append(lines, rec)
	}
	return lines, code
}

func outcomeCount(rec map[string]any, key string) int {
	m, _ := rec["outcomes"].(map[string]any)
	n, _ := m[key].(float64)
	return int(n)
}

func TestFloodMix(t *testing.T) {
	a := newFakeAgent()
	lines, code := runFloodTest(t, a.deps(t, 0), floodArgs("300ms", "unknown,hold,badtoken", 6))
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	final := lines[len(lines)-1]
	if got := outcomeCount(final, "held"); got < 2 {
		t.Fatalf("want at least the two hold workers held, got %d: %v", got, final)
	}
	if outcomeCount(final, "denied:unknown_cell") == 0 || outcomeCount(final, "denied:source_limited") == 0 {
		t.Fatalf("want refusals by reason for the unknown and badtoken kinds, got %v", final)
	}
	if p, _ := a.stats("unknown"); p == 0 {
		t.Fatal("no attempt named an unknown cell")
	}
	if p, ans := a.stats("dev-cell-1"); p == 0 || ans == 0 {
		t.Fatalf("want attempts and answers for the victim, got %d and %d", p, ans)
	}
	for _, tok := range a.tokens {
		if !strings.HasPrefix(tok, "token-") {
			t.Fatalf("want only tokens of the account of the probe, got %q", tok)
		}
	}
}

func TestFloodHoldNeverAnswers(t *testing.T) {
	a := newFakeAgent()
	lines, _ := runFloodTest(t, a.deps(t, 0), floodArgs("200ms", "hold", 3))
	p, ans := a.stats("dev-cell-1")
	if p < 3 || ans != 0 || len(a.tokens) != 0 {
		t.Fatalf("want at least 3 held attempts for the victim and no answer, got %d params, %d answers, %d tokens", p, ans, len(a.tokens))
	}
	if got := outcomeCount(lines[len(lines)-1], "held"); got != 3 {
		t.Fatalf("want 3 held, got %d", got)
	}
}

func TestFloodSummaryLines(t *testing.T) {
	a := newFakeAgent()
	a.victimErr = "source_busy"
	lines, _ := runFloodTest(t, a.deps(t, 40*time.Millisecond), floodArgs("250ms", "badtoken", 2))
	if len(lines) < 3 {
		t.Fatalf("want periodic lines and a final line, got %d", len(lines))
	}
	for i, rec := range lines {
		for _, k := range []string{"elapsed_s", "attempts", "outcomes"} {
			if _, ok := rec[k]; !ok {
				t.Fatalf("line %d lacks %q: %v", i, k, rec)
			}
		}
		if _, final := rec["final"]; final != (i == len(lines)-1) {
			t.Fatalf("only the last line carries final: line %d %v", i, rec)
		}
	}
	last := lines[len(lines)-1]
	n := outcomeCount(last, "denied:source_busy")
	if n == 0 || float64(n) != last["attempts"].(float64) {
		t.Fatalf("want every attempt counted as denied:source_busy, got %v", last)
	}
}

func TestFloodStopsAtDuration(t *testing.T) {
	a := newFakeAgent()
	start := time.Now()
	_, code := runFloodTest(t, a.deps(t, 0), floodArgs("250ms", "hold", 4))
	if code != 0 {
		t.Fatalf("exit code %d", code)
	}
	if el := time.Since(start); el < 250*time.Millisecond || el > 3*time.Second {
		t.Fatalf("want a stop near the duration, got %v", el)
	}
}

func TestFloodParse(t *testing.T) {
	for name, args := range map[string][]string{
		"no duration":      append([]string{"--flood"}, baseArgs...),
		"bad mix":          floodArgs("1s", "unknown,other", 2),
		"zero workers":     floodArgs("1s", "hold", 0),
		"workers alone":    append([]string{"--variant", "good", "--workers", "2"}, baseArgs...),
		"flood and repeat": append(floodArgs("1s", "hold", 1), "--repeat", "2"),
		"every alone":      append([]string{"--variant", "good", "--every", "1s"}, baseArgs...),
		"bad variant":      append(floodArgs("1s", "hold", 1), "--variant", "long-lifetime"),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parse(args, podEnv(nil)); err == nil {
				t.Fatal("want an error")
			}
		})
	}
	cfg, err := parse(append([]string{"--flood", "--duration", "1m"}, baseArgs...), podEnv(nil))
	if err != nil || cfg.flood.workers != 16 || cfg.flood.mix != "unknown,hold,badtoken" || cfg.variant != "good" {
		t.Fatalf("defaults: got %+v, %v", cfg.flood, err)
	}
}

// chainWithSKI returns the DER of a leaf and of an intermediate that carries ski.
func chainWithSKI(t *testing.T, ski []byte) [][]byte {
	t.Helper()
	make1 := func(serial int64, id []byte) []byte {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "c"}, SubjectKeyId: id,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	return [][]byte{make1(1, []byte("leaf-key-id-0123456789")), make1(2, ski)}
}

func resultChain(chain [][]byte) func([]*agentv1.AttestAgentRequest) (*agentv1.AttestAgentResponse, error) {
	return func([]*agentv1.AttestAgentRequest) (*agentv1.AttestAgentResponse, error) {
		return &agentv1.AttestAgentResponse{Step: &agentv1.AttestAgentResponse_Result_{Result: &agentv1.AttestAgentResponse_Result{
			Svid: &types.X509SVID{Id: &types.SPIFFEID{TrustDomain: "dev.env.poc.internal", Path: "/spire/agent/x"}, CertChain: chain},
		}}}, nil
	}
}

// scriptedDeps gives each dial the next stream of the list.
func scriptedDeps(t *testing.T, streams ...*fakeStream) deps {
	t.Helper()
	td := newTestDeps(t)
	var mu sync.Mutex
	td.deps.dial = func(context.Context, config) (attestStream, func(), error) {
		mu.Lock()
		defer mu.Unlock()
		s := streams[0]
		streams = streams[1:]
		return s, func() {}, nil
	}
	return td.deps
}

func script(fns ...func([]*agentv1.AttestAgentRequest) (*agentv1.AttestAgentResponse, error)) *fakeStream {
	return &fakeStream{responses: fns}
}

func TestRepeatPrintsIntermediateSKI(t *testing.T) {
	skiA, skiB := []byte{0xaa, 0xbb, 0xcc, 0x01}, []byte{0x10, 0x20, 0x30, 0x40}
	d := scriptedDeps(t,
		script(challenge(testNonce), resultChain(chainWithSKI(t, skiA))),
		script(challenge(testNonce), resultChain(chainWithSKI(t, skiB))),
	)
	var out bytes.Buffer
	args := append([]string{"--repeat", "2", "--every", "1ms", "--variant", "good"}, baseArgs...)
	if code := execute(context.Background(), args, &out, d); code != 0 {
		t.Fatalf("exit code %d, output %q", code, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{
		"issued:spiffe://dev.env.poc.internal/spire/agent/x ski:" + hex.EncodeToString(skiA),
		"issued:spiffe://dev.env.poc.internal/spire/agent/x ski:" + hex.EncodeToString(skiB),
		"repeat attempts:2 issued:2 denied:0 errors:0",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("want %q, got %q", want, lines)
	}
}

func TestRepeatCountsDenials(t *testing.T) {
	denied := fail(status.Error(codes.PermissionDenied, "nodeattestor(cluster_jwt): cluster_jwt: source_busy"))
	chain := chainWithSKI(t, []byte{1, 2, 3})
	d := scriptedDeps(t,
		script(challenge(testNonce), resultChain(chain)),
		script(challenge(testNonce), denied),
		script(denied),
	)
	var out bytes.Buffer
	args := append([]string{"--repeat", "3", "--variant", "good"}, baseArgs...)
	if code := execute(context.Background(), args, &out, d); code != 0 {
		t.Fatalf("exit code %d, output %q", code, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[1], "denied:") || lines[3] != "repeat attempts:3 issued:1 denied:2 errors:0" {
		t.Fatalf("got %q", lines)
	}
}
