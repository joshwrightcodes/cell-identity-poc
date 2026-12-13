package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"
)

func TestM13LimitsPinned(t *testing.T) {
	conf, err := os.ReadFile("../../components/spire-server/server.conf")
	if err != nil {
		t.Fatal(err)
	}
	n, d, err := m13ParseBudget(string(conf))
	if err != nil || n != m13Failures || d != m13Refill {
		t.Errorf("server.conf sets per_source_failures %d and per_source_refill %s (%v), want %d and %s", n, d, err, m13Failures, m13Refill)
	}
	manifests, err := os.ReadFile("../../components/spire-server/manifests.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for flag, want := range map[string]string{"--source-rate": fmt.Sprint(m13GateRate), "--source-burst": fmt.Sprint(m13GateBurst), "--first-record": m13FirstRecord.String()} {
		m := regexp.MustCompile(`"` + flag + `", "([^"]+)"`).FindStringSubmatch(string(manifests))
		if m == nil || m[1] != want {
			t.Errorf("the attest-gate args set %s %v, want %s", flag, m, want)
		}
	}
	for file, re := range map[string]string{
		"../../internal/clusterjwt/server.go": `repeatWindow\s*=\s*5 \* time\.Minute`,
		"../../internal/attestgate/gate.go":   `logWindow\s*=\s*10 \* time\.Second`,
	} {
		src, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(re).Match(src) {
			t.Errorf("%s does not match %s, which m13LimitLogWindow or m13GateLogWindow pins", file, re)
		}
	}
	src, err := os.ReadFile("../../internal/clusterjwt/server.go")
	if err != nil {
		t.Fatal(err)
	}
	if free := "case NotConfigured, SourceMissing, SourceLimited, SourceBusy, TooManyPending, RateLimited, Internal:"; !strings.Contains(string(src), free) || len(m13FreeReasons) != 7 {
		t.Errorf("chargesSource of internal/clusterjwt/server.go no longer holds %q, which m13FreeReasons copies (%d reasons)", free, len(m13FreeReasons))
	}
	if half, need := m13BurstConns/2, 2*(m13GateBurst+int(m13GateRate*m13BurstWithin.Seconds())); half < need {
		t.Errorf("the burst gives each gate about %d connections, want at least %d", half, need)
	}
	if m13RefillBound != 90*time.Second {
		t.Errorf("the refill bound is %s, want 10 x 6 s + 30 s", m13RefillBound)
	}
}

func TestM13ParseBudget(t *testing.T) {
	n, d, err := m13ParseBudget("plugin {\n  per_source_inflight = 2\n  per_source_failures = 10\n  per_source_refill = \"6s\"\n}\n")
	if err != nil || n != 10 || d != 6*time.Second {
		t.Errorf("got %d %s %v", n, d, err)
	}
	for _, bad := range []string{
		"per_source_failures = 10\n",
		"per_source_failures = x\nper_source_refill = \"6s\"\n",
		"per_source_failures = 10\nper_source_refill = \"0s\"\n",
		"per_source_failures = 10\nper_source_failures = 11\nper_source_refill = \"6s\"\n",
	} {
		if _, _, err := m13ParseBudget(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestM13ProbeReason(t *testing.T) {
	for line, want := range map[string]string{
		"denied:nodeattestor(cluster_jwt): source_limited": "source_limited",
		"denied:nodeattestor(cluster_jwt): unknown_cell":   "unknown_cell",
		"issued:spiffe://x/y ski:ab":                       "issued",
		"error:token request: forbidden":                   "error",
		"repeat attempts:3 issued:0 denied:3 errors:0":     "",
	} {
		if got := m13ProbeReason(line); got != want {
			t.Errorf("%q: got %q, want %q", line, got, want)
		}
	}
	if !m13NonceError("error:token request: serviceaccounts \"m13-nomint\" is forbidden") || m13NonceError("error:attestation failed: EOF") {
		t.Error("m13NonceError")
	}
}

func m13Refused(at float64, reason, source string, more ...any) string {
	f := map[string]any{"msg": m13RefusedMsg, "reason": reason, "cell": "", "kid": "", "source_ip": source}
	for i := 0; i+1 < len(more); i += 2 {
		f[more[i].(string)] = more[i+1]
	}
	return m13Line(at, f)
}

func m13Tries(at float64, every float64, lines ...string) []m13Attempt {
	var out []m13Attempt
	for i, l := range lines {
		s := m13At(at + float64(i)*every)
		out = append(out, m13Attempt{Start: s, End: s.Add(50 * time.Millisecond), Line: l})
	}
	return out
}

func m13LineTimes(n int, line string) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = line
	}
	return out
}

const m13LimitedLine = "denied:nodeattestor(cluster_jwt): source_limited"

func TestM13PodLogKeepsPods(t *testing.T) {
	p := newM13PodLog()
	logs := strings.Join([]string{m13Refused(1, "subject_not_allowed", "172.18.0.6"), m13At(2).Format(time.RFC3339Nano) + " plain text", "no stamp"}, "\n")
	p.add("spire-server-0", m13ServerContainer, logs)
	p.add("spire-server-0", m13ServerContainer, logs)
	p.add("spire-server-1", m13ServerContainer, m13Refused(1, "subject_not_allowed", "172.18.0.6"))
	if len(p.Lines) != 3 {
		t.Fatalf("got %d lines, want 3", len(p.Lines))
	}
	if p.Lines[1].Fields != nil || p.Lines[1].Raw != "plain text" {
		t.Errorf("plain line: %+v", p.Lines[1])
	}
	if got := p.refusals("172.18.0.6", m13At(0), time.Time{}); len(got) != 2 || got[0].Pod == got[1].Pod {
		t.Errorf("refusals: %v", got)
	}
}

func m13DrainLog(s0, s1 int, s0Line bool) *m13PodLog {
	p := newM13PodLog()
	var a, b []string
	for i := range s0 {
		a = append(a, m13Refused(1+float64(i)*0.5, "subject_not_allowed", "172.18.0.6", "cell", "dev-cell-2", "kid", "k1"))
	}
	if s0Line {
		a = append(a, m13Refused(1+float64(s0)*0.5, "source_limited", "172.18.0.6"))
	}
	for i := range s1 {
		b = append(b, m13Refused(1.2+float64(i)*0.5, "subject_not_allowed", "172.18.0.6", "cell", "dev-cell-2", "kid", "k1"))
	}
	b = append(b, m13Refused(2, "subject_not_allowed", "172.18.0.9", "cell", "dev-cell-2"))
	p.add("spire-server-0", m13ServerContainer, strings.Join(a, "\n"))
	p.add("spire-server-1", m13ServerContainer, strings.Join(b, "\n"))
	return p
}

func TestM13DrainOf(t *testing.T) {
	pods := []string{"spire-server-0", "spire-server-1"}
	p := m13DrainLog(10, 11, true)
	tail := m13Tries(8, 0.2, m13LineTimes(12, m13LimitedLine)...)
	d := m13DrainOf(p, tail, "172.18.0.6", m13At(0), pods, 10, 12)
	if !d.reached() || d.Tail != 12 || d.Servers["spire-server-0"].Limited == nil || !d.Servers["spire-server-1"].ByTail {
		t.Fatalf("drain: reached %t, tail %d, %v", d.reached(), d.Tail, d.describe(pods, 6*time.Second))
	}
	if n := len(d.Servers["spire-server-1"].Charged); n != 11 {
		t.Errorf("spire-server-1 has %d charged lines, want 11 (the other source does not count)", n)
	}
	if bad := m13JudgeDrain(d, pods, 10, 2, 6*time.Second, nil); len(bad) > 0 {
		t.Errorf("judge: %v", bad)
	}
	short := m13DrainOf(p, tail[1:], "172.18.0.6", m13At(0), pods, 10, 12)
	if short.reached() {
		t.Error("11 tail tries reached the limit")
	}
	broken := append(m13Tries(8, 0.2, m13LineTimes(12, m13LimitedLine)...), m13Attempt{Start: m13At(11), Line: "denied:nodeattestor(cluster_jwt): subject_not_allowed"})
	if m13DrainOf(p, broken, "172.18.0.6", m13At(0), pods, 10, 12).reached() {
		t.Error("a tail that ends with another refusal reached the limit")
	}
	if got := strings.Join(d.describe(pods, 6*time.Second), "\n"); !strings.Contains(got, "net 10 over a span of 5s") || !strings.Contains(got, "net 11 over a span of 5s") {
		t.Errorf("describe: %s", got)
	}
	ab := m13DrainLog(10, 11, true)
	ab.add("spire-server-0", m13ServerContainer, m13Refused(5.2, "challenge_abandoned", "172.18.0.6", "cell", "dev-cell-2"))
	abd := m13DrainOf(ab, tail, "172.18.0.6", m13At(0), pods, 10, 12)
	if s := abd.Servers["spire-server-0"]; len(s.Charged) != 10 || s.Abandoned != 1 || !strings.Contains(strings.Join(abd.describe(pods, 6*time.Second), "\n"), "1 challenge_abandoned not counted") {
		t.Errorf("challenge_abandoned: %d charged, %d abandoned", len(s.Charged), s.Abandoned)
	}
	few := m13DrainOf(m13DrainLog(10, 9, true), tail, "172.18.0.6", m13At(0), pods, 10, 12)
	if few.reached() || len(m13JudgeDrain(few, pods, 10, 2, 6*time.Second, nil)) != 1 {
		t.Errorf("9 charged lines without a line: reached %t, %v", few.reached(), m13JudgeDrain(few, pods, 10, 2, 6*time.Second, nil))
	}
}

func TestM13JudgeDrain(t *testing.T) {
	pods := []string{"spire-server-0", "spire-server-1"}
	tail := m13Tries(20, 0.2, m13LineTimes(12, m13LimitedLine)...)
	over := m13DrainOf(m13DrainLog(15, 10, true), tail, "172.18.0.6", m13At(0), pods, 10, 12)
	if bad := m13JudgeDrain(over, pods, 10, 2, 6*time.Second, nil); len(bad) != 1 || !strings.Contains(bad[0], "after 15 charged refusals over 7.5s, net 14") {
		t.Errorf("15 charged in 7.5 s: %v", bad)
	}
	one := []string{"spire-server-0"}
	for _, c := range []struct {
		n    int
		span float64
		ok   bool
	}{{12, 13, true}, {14, 13, true}, {16, 13, false}, {10, 1, true}, {11, 13, false}, {13, 2, false}} {
		var lines []string
		for i := range c.n {
			lines = append(lines, m13Refused(1+float64(i)*c.span/float64(c.n), "subject_not_allowed", "172.18.0.6", "cell", "dev-cell-2"))
		}
		lines = append(lines, m13Refused(1+c.span, "source_limited", "172.18.0.6"))
		p := newM13PodLog()
		p.add("spire-server-0", m13ServerContainer, strings.Join(lines, "\n"))
		d := m13DrainOf(p, nil, "172.18.0.6", m13At(0), one, 10, 12)
		if bad := m13JudgeDrain(d, one, 10, 2, 6*time.Second, nil); (len(bad) == 0) != c.ok {
			t.Errorf("%d charged over %.0f s: %v, want ok %t", c.n, c.span, bad, c.ok)
		}
	}
	under := m13DrainOf(m13DrainLog(9, 10, true), tail, "172.18.0.6", m13At(0), pods, 10, 12)
	if bad := m13JudgeDrain(under, pods, 10, 2, 6*time.Second, nil); len(bad) != 1 {
		t.Errorf("9 charged before the line: %v", bad)
	}
	ok := m13DrainOf(m13DrainLog(12, 10, true), tail, "172.18.0.6", m13At(0), pods, 10, 12)
	if bad := m13JudgeDrain(ok, pods, 10, 2, 6*time.Second, nil); len(bad) != 0 {
		t.Errorf("12 charged: %v", bad)
	}
	unknownOnly := func(l m13PodLine) bool { return l.str("reason") == "unknown_cell" }
	if bad := m13JudgeDrain(ok, pods, 10, 2, 6*time.Second, unknownOnly); len(bad) != 2 {
		t.Errorf("subject_not_allowed under an unknown_cell filter: %v", bad)
	}
	none := m13DrainOf(newM13PodLog(), nil, "172.18.0.6", m13At(0), pods, 10, 12)
	if bad := m13JudgeDrain(none, pods, 10, 2, 6*time.Second, nil); len(bad) != 2 {
		t.Errorf("no drain: %v", bad)
	}
}

func TestM13JudgeBeforeValidation(t *testing.T) {
	p := newM13PodLog()
	p.add("spire-server-0", m13ServerContainer, strings.Join([]string{
		m13Refused(1, "source_limited", "172.18.0.6"),
		m13Refused(2, "source_limited", "172.18.0.6", "kid", "k1"),
		m13Refused(3, "source_limited", "172.18.0.6", "challenge_reply_ms", 5),
	}, "\n"))
	lines := p.refusals("172.18.0.6", m13At(0), time.Time{})
	nonce := "error:token request: serviceaccounts \"m13-nomint\" is forbidden"
	good := m13Tries(10, 1, append(m13LineTimes(10, m13LimitedLine), nonce, nonce)...)
	if bad := m13JudgeBeforeValidation(lines[:1], good, 12, 9); len(bad) != 0 {
		t.Errorf("clean: %v", bad)
	}
	if bad := m13JudgeBeforeValidation(lines, good, 12, 9); len(bad) != 2 {
		t.Errorf("a kid and a reply time: %v", bad)
	}
	if bad := m13JudgeBeforeValidation(nil, good, 12, 9); len(bad) != 1 {
		t.Errorf("no line: %v", bad)
	}
	nonces := m13Tries(10, 1, append(m13LineTimes(8, m13LimitedLine), nonce, nonce, nonce, nonce)...)
	if bad := m13JudgeBeforeValidation(lines[:1], nonces, 12, 9); len(bad) != 1 {
		t.Errorf("4 nonces: %v", bad)
	}
	other := m13Tries(10, 1, append(m13LineTimes(11, m13LimitedLine), "denied:nodeattestor(cluster_jwt): subject_not_allowed")...)
	if bad := m13JudgeBeforeValidation(lines[:1], other, 12, 9); len(bad) != 1 {
		t.Errorf("a validated try: %v", bad)
	}
	if bad := m13JudgeBeforeValidation(lines[:1], good[:10], 12, 9); len(bad) != 1 {
		t.Errorf("10 of 12 tries: %v", bad)
	}
}

func TestM13JudgeOtherSource(t *testing.T) {
	probe := m13Tries(10, 2, "issued:spiffe://a ski:1", "issued:spiffe://b ski:2")
	keeper := m13Tries(9, 0.5, m13LineTimes(10, m13LimitedLine)...)
	if bad := m13JudgeOtherSource(probe, keeper, true); len(bad) != 0 {
		t.Errorf("clean: %v", bad)
	}
	if bad := m13JudgeOtherSource(probe, m13Tries(9, 0.5, m13LineTimes(10, "denied:nodeattestor(cluster_jwt): subject_not_allowed")...), true); len(bad) != 1 {
		t.Errorf("keeper not limited: %v", bad)
	}
	if bad := m13JudgeOtherSource(probe, nil, false); len(bad) != 0 {
		t.Errorf("no limit reached: %v", bad)
	}
	if bad := m13JudgeOtherSource(m13Tries(10, 2, m13LimitedLine, "error:x"), keeper, true); len(bad) != 2 {
		t.Errorf("no issue and a source_limited: %v", bad)
	}
}

func TestM13JudgeRefill(t *testing.T) {
	a := m13Tries(20, 3, m13LimitedLine, "issued:spiffe://a ski:1")
	if took, bad := m13JudgeRefill(m13At(10), a, 90*time.Second); len(bad) != 0 || took != 13050*time.Millisecond {
		t.Errorf("issued: %s %v", took, bad)
	}
	if _, bad := m13JudgeRefill(m13At(-80), a, 90*time.Second); len(bad) != 1 {
		t.Errorf("late: %v", bad)
	}
	if _, bad := m13JudgeRefill(time.Time{}, a, 90*time.Second); len(bad) != 1 {
		t.Errorf("no failure: %v", bad)
	}
	if _, bad := m13JudgeRefill(m13At(10), a[:1], 90*time.Second); len(bad) != 1 {
		t.Errorf("never issued: %v", bad)
	}
}

func TestM13JudgeSourceLogged(t *testing.T) {
	pods := []string{"spire-server-0", "spire-server-1"}
	own := m13OwnRefusal("dev-cell-2", "m13-unknown-ab")
	p := newM13PodLog()
	p.add("spire-server-0", m13ServerContainer, strings.Join([]string{
		m13Refused(1, "subject_not_allowed", "172.18.0.6", "cell", "dev-cell-2"),
		m13Refused(2, "source_limited", "172.18.0.6"),
		m13Refused(3, "wrong_audience", "172.18.0.5", "cell", "dev-cell-1"),
	}, "\n"))
	p.add("spire-server-1", m13ServerContainer, m13Refused(1, "unknown_cell", "172.18.0.6", "cell", "m13-unknown-ab"))
	if bad := m13JudgeSourceLogged(p, m13At(0), m13At(10), "172.18.0.6", pods, own); len(bad) != 0 {
		t.Errorf("clean: %v", bad)
	}
	p.add("spire-server-1", m13ServerContainer, m13Refused(4, "unknown_cell", "10.11.0.4", "cell", "m13-unknown-ab"))
	p.add("spire-server-1", m13ServerContainer, m13Line(5, map[string]any{"msg": m13RefusedMsg, "reason": "source_missing"}))
	if bad := m13JudgeSourceLogged(p, m13At(0), m13At(10), "172.18.0.6", pods, own); len(bad) != 1 || !strings.Contains(bad[0], "2 refusal lines") {
		t.Errorf("a pod address and source_missing: %v", bad)
	}
	if bad := m13JudgeSourceLogged(p, m13At(0), m13At(3.5), "172.18.0.6", []string{"spire-server-0", "spire-server-2"}, own); len(bad) != 1 {
		t.Errorf("a server without a line: %v", bad)
	}
}

func TestM13JudgeClusterIP(t *testing.T) {
	p := newM13PodLog()
	p.add("spire-server-1", m13ServerContainer, m13Refused(2, "unknown_cell", "10.11.0.7", "cell", "m13-clusterip-ab"))
	nodes := []string{"172.18.0.4", "172.18.0.5"}
	if bad := m13JudgeClusterIP(p, m13At(0), "m13-clusterip-ab", "10.11.0.7", "denied:x", nodes); len(bad) != 0 {
		t.Errorf("clean: %v", bad)
	}
	for _, c := range []struct{ cell, ip string }{{"m13-clusterip-ab", "10.11.0.8"}, {"m13-clusterip-cd", "10.11.0.7"}, {"m13-clusterip-ab", "172.18.0.4"}, {"m13-clusterip-ab", ""}} {
		if bad := m13JudgeClusterIP(p, m13At(0), c.cell, c.ip, "out", nodes); len(bad) != 1 {
			t.Errorf("%v: %v", c, bad)
		}
	}
}

func TestM13GateLines(t *testing.T) {
	p := newM13PodLog()
	gate := func(at float64, reason, source string) string {
		return m13Line(at, map[string]any{"msg": m13GateRefusedMsg, "reason": reason, "source": source, "suppressed": 0})
	}
	p.add("spire-server-0", m13GateLogName, strings.Join([]string{gate(1, "not_tls", "172.18.0.5"), gate(2, "not_tls", "172.18.0.6"), gate(3, "source_rate", "172.18.0.6")}, "\n"))
	if l, ok := m13GateLine(p, "not_tls", "172.18.0.6", m13At(0), m13At(10)); !ok || !l.At.Equal(m13At(2)) {
		t.Errorf("not_tls: %v %t", l, ok)
	}
	if _, ok := m13GateLine(p, "slow_start", "172.18.0.6", m13At(0), m13At(10)); ok {
		t.Error("slow_start found")
	}
	if got := m13Counts(m13GateReasons(p, "172.18.0.6", m13At(0), m13At(10))); got != "not_tls 1, source_rate 1" {
		t.Errorf("reasons: %s", got)
	}
}

func TestM13SpireLinesFor(t *testing.T) {
	p := newM13PodLog()
	p.add("spire-server-0", m13ServerContainer, strings.Join([]string{
		m13Line(1, map[string]any{"msg": "Agent SVID renewed", "method": "RenewAgent", "caller_addr": "172.18.0.6:4000"}),
		m13Line(2, map[string]any{"msg": m13AttestedMsg, "source_ip": "172.18.0.6"}),
		m13Line(3, map[string]any{"msg": "Datastore read"}),
		m13At(4).Format(time.RFC3339Nano) + " grpc: Server.Serve failed to complete security handshake from \"172.18.0.6:5000\"",
		m13Line(5, map[string]any{"msg": "proxyproto: bad header"}),
		m13At(6).Format(time.RFC3339Nano) + " grpc: Server.Serve failed to complete security handshake from \"127.0.0.1:5001\"",
	}, "\n"))
	if got := m13SpireLinesFor(p, "172.18.0.6", m13At(0), m13At(10)); len(got) != 2 {
		t.Errorf("got %v, want the handshake and the PROXY lines", got)
	}
}

func TestM13GateScripts(t *testing.T) {
	for step, want := range map[string][]string{
		m13GateStepNotTLS: {"/dev/tcp/172.18.0.3/30081", "printf 'GET / HTTP/1.1\\r\\n", "timeout 10 cat", "(e - s) / 1000000"},
		m13GateStepSlow:   {"/dev/tcp/172.18.0.3/30081", "timeout 20 cat"},
		m13GateStepBurst:  {"seq 1 100", "(exec 3<>/dev/tcp/172.18.0.3/30081)", "echo \"$n "},
	} {
		s, err := m13GateScript(step, "172.18.0.3", 30081, 100)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range want {
			if !strings.Contains(s, w) {
				t.Errorf("%s script holds no %q:\n%s", step, w, s)
			}
		}
		if strings.Contains(s, "%!") {
			t.Errorf("%s script has a format error:\n%s", step, s)
		}
		cmd := exec.Command("bash", "-n")
		cmd.Stdin = strings.NewReader(s)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("bash -n of the %s script: %v: %s\n%s", step, err, out, s)
		}
	}
	if _, err := m13GateScript("other", "x", 1, 1); err == nil {
		t.Error("an unknown step made a script")
	}
	if a, d, err := m13ParseScript("0 5012\n"); err != nil || a != 0 || d != 5012*time.Millisecond {
		t.Errorf("parse: %d %s %v", a, d, err)
	}
	for _, bad := range []string{"", "1", "a 2", "1 -3", "1 2 3"} {
		if _, _, err := m13ParseScript(bad); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

func TestM13SourceReadyAt(t *testing.T) {
	p := newM13PodLog()
	if at := m13SourceReadyAt(p, "172.18.0.6", 70*time.Second, 5*time.Minute); !at.IsZero() {
		t.Errorf("empty log: %s", at)
	}
	p.add("spire-server-0", m13ServerContainer, strings.Join([]string{m13Refused(1, "source_limited", "172.18.0.6"), m13Refused(100, "subject_not_allowed", "172.18.0.6"), m13Refused(200, "unknown_cell", "172.18.0.9")}, "\n"))
	if at := m13SourceReadyAt(p, "172.18.0.6", 70*time.Second, 0); !at.Equal(m13At(170)) {
		t.Errorf("refill only: %s", at)
	}
	if at := m13SourceReadyAt(p, "172.18.0.6", 70*time.Second, 5*time.Minute); !at.Equal(m13At(301)) {
		t.Errorf("with the lograte window: %s", at)
	}
}

func TestM13ClusterIPPolicies(t *testing.T) {
	egress := fmt.Sprint(m13ClusterIPEgress("10.96.4.5", 8081, 8082))
	for _, w := range []string{"10.96.4.5/32", "port:8081", "port:8082", "spire-system", "app.kubernetes.io/name:spire-server"} {
		if !strings.Contains(egress, w) {
			t.Errorf("egress holds no %q: %s", w, egress)
		}
	}
	ingress := fmt.Sprint(m13ClusterIPIngress("m13-clusterip-source", "m13-ab12cd34", 8082))
	for _, w := range []string{"namespace:spire-system", "kubernetes.io/metadata.name:m13-ab12cd34", "port:8082", "policyTypes:[Ingress]", "cell.poc.internal/e2e:true"} {
		if !strings.Contains(ingress, w) {
			t.Errorf("ingress holds no %q: %s", w, ingress)
		}
	}
}
