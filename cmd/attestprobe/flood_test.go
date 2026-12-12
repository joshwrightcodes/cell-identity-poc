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
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	agentv1 "github.com/spiffe/spire-api-sdk/proto/spire/api/server/agent/v1"
	"github.com/spiffe/spire-api-sdk/proto/spire/api/types"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	authenticationv1 "k8s.io/api/authentication/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/kubernetes/fake"
	corev1client "k8s.io/client-go/kubernetes/typed/core/v1"
	k8stesting "k8s.io/client-go/testing"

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
	own       *ownAccount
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

func (a *fakeAgent) received() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return slices.Clone(a.tokens)
}

// ownAccount is a fake clientset that mints "own-<n>" for the service account of the test pod and
// "foreign-<n>" for any other account. It records the tokens that it minted.
type ownAccount struct {
	mu     sync.Mutex
	minted map[string]bool
}

func newOwnAccount() (*fake.Clientset, *ownAccount) {
	o := &ownAccount{minted: map[string]bool{}}
	cs := fake.NewClientset()
	cs.PrependReactor("create", "serviceaccounts", func(a k8stesting.Action) (bool, runtime.Object, error) {
		ca, ok := a.(k8stesting.CreateActionImpl)
		if !ok || a.GetSubresource() != "token" {
			return false, nil, nil
		}
		req, ok := ca.GetObject().(*authenticationv1.TokenRequest)
		if !ok {
			return true, nil, errors.New("not a TokenRequest")
		}
		pod := testPod()
		o.mu.Lock()
		defer o.mu.Unlock()
		kind := "own"
		if ca.GetNamespace() != pod.namespace || ca.Name != pod.serviceAccount {
			kind = "foreign"
		}
		out := req.DeepCopy()
		out.Status.Token = fmt.Sprintf("%s-%d", kind, len(o.minted)+1)
		if kind == "own" {
			o.minted[out.Status.Token] = true
		}
		return true, out, nil
	})
	return cs, o
}

func (o *ownAccount) has(tok string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.minted[tok]
}

func (a *fakeAgent) deps(t *testing.T, every time.Duration) deps {
	t.Helper()
	cs, own := newOwnAccount()
	a.own = own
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
	return append([]string{"--flood", "--duration", duration, "--mix", mix, "--workers", fmt.Sprint(workers), "--timeout", "30s"}, baseArgs...)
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
	toks := a.received()
	if len(toks) == 0 {
		t.Fatal("the server received no token")
	}
	for _, tok := range toks {
		if !a.own.has(tok) {
			t.Fatalf("the server received %q, which is not a token minted for the account of the probe", tok)
		}
	}
}

func TestFloodHoldNeverAnswers(t *testing.T) {
	a := newFakeAgent()
	lines, _ := runFloodTest(t, a.deps(t, 0), floodArgs("200ms", "hold", 3))
	p, ans := a.stats("dev-cell-1")
	if p < 3 || ans != 0 || len(a.received()) != 0 {
		t.Fatalf("want at least 3 held attempts for the victim and no answer, got %d params, %d answers, %d tokens", p, ans, len(a.received()))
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

// pki is a root, a staged intermediate, the SPIRE CA of a server and a leaf, each signed by the one
// above. Go sets the AKI of each from the SKI of its signer.
type pki struct {
	root, intermediate, spireCA, leaf *x509.Certificate
}

func newPKI(t *testing.T, name string) pki {
	t.Helper()
	var parent *x509.Certificate
	var parentKey *ecdsa.PrivateKey
	var certs []*x509.Certificate
	for i, cn := range []string{"root", "intermediate", "spire-ca", "leaf"} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(int64(i + 1)), Subject: pkix.Name{CommonName: name + "-" + cn},
			SubjectKeyId: []byte(name + "-" + cn + "-ski"), IsCA: cn != "leaf", BasicConstraintsValid: true,
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		}
		if parent == nil {
			parent, parentKey = tpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, cert)
		parent, parentKey = cert, key
	}
	return pki{certs[0], certs[1], certs[2], certs[3]}
}

func (p pki) skiHex(c *x509.Certificate) string { return hex.EncodeToString(c.SubjectKeyId) }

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
	a, b := newPKI(t, "a"), newPKI(t, "b")
	if a.leaf.AuthorityKeyId == nil || string(a.leaf.AuthorityKeyId) != string(a.spireCA.SubjectKeyId) {
		t.Fatal("the fixture does not link the leaf to the SPIRE CA by key ID")
	}
	d := scriptedDeps(t,
		script(challenge(testNonce), resultChain([][]byte{a.leaf.Raw, a.spireCA.Raw, a.intermediate.Raw})),
		script(challenge(testNonce), resultChain([][]byte{b.leaf.Raw, b.spireCA.Raw, b.intermediate.Raw, b.root.Raw})),
	)
	var out bytes.Buffer
	args := append([]string{"--repeat", "2", "--every", "1ms", "--variant", "good"}, baseArgs...)
	if code := execute(context.Background(), args, &out, d); code != 0 {
		t.Fatalf("exit code %d, output %q", code, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	want := []string{
		"issued:spiffe://dev.env.poc.internal/spire/agent/x ski:" + a.skiHex(a.intermediate),
		"issued:spiffe://dev.env.poc.internal/spire/agent/x ski:" + b.skiHex(b.intermediate),
		"repeat attempts:2 issued:2 denied:0 errors:0",
	}
	if strings.Join(lines, "\n") != strings.Join(want, "\n") {
		t.Fatalf("want %q, got %q", want, lines)
	}
}

func TestRepeatMarksAChainWithoutAnIntermediate(t *testing.T) {
	p := newPKI(t, "a")
	d := scriptedDeps(t,
		script(challenge(testNonce), resultChain([][]byte{p.leaf.Raw, p.spireCA.Raw})),
		script(challenge(testNonce), resultChain([][]byte{p.leaf.Raw, p.spireCA.Raw, p.root.Raw})),
		script(challenge(testNonce), resultChain(nil)),
	)
	var out bytes.Buffer
	args := append([]string{"--repeat", "3", "--variant", "good"}, baseArgs...)
	if code := execute(context.Background(), args, &out, d); code != 0 {
		t.Fatalf("exit code %d, output %q", code, out.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	for _, l := range lines[:3] {
		if !strings.HasSuffix(l, " ski:unknown") {
			t.Fatalf("want ski:unknown, got %q", l)
		}
	}
}

func TestRepeatCountsDenials(t *testing.T) {
	denied := fail(status.Error(codes.PermissionDenied, "nodeattestor(cluster_jwt): cluster_jwt: source_busy"))
	p := newPKI(t, "a")
	chain := [][]byte{p.leaf.Raw, p.spireCA.Raw, p.intermediate.Raw}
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
