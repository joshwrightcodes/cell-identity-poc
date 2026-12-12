package e2e

// The pure part of TestM13ClusterIPSource, TestM13FailureLimit and TestM13GateRefusals: the failure budget and the gate flags that the
// tests pin, the log lines of each SPIRE server pod, the state of a drain of a source, the scripts of the gate probes and the judgement of
// each subtest. This file has no build tag, so its tests run with no cluster.

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/clusterjwt"
)

const (
	// m13Failures and m13Refill are per_source_failures and per_source_refill of components/spire-server/server.conf. The tests judge
	// against these values, not against the live config, so a changed live budget fails.
	m13Failures = 10
	m13Refill   = 6 * time.Second
	// m13FailureSlack is the number of charged tries, net of refill, over m13Failures that one server may take before it refuses with
	// source_limited.
	m13FailureSlack = 2
	// m13LimitTail is the number of source_limited tries after the last charged refusal that show a server limited when lograte held its line
	// back. The tries spread at random over two servers, so one server misses all of them once in 2^11 at one evaluation. The upper bound of
	// the drain fails a server that keeps charging.
	m13LimitTail = 12
	// m13LimitLogWindow is repeatWindow of internal/clusterjwt/server.go: one source_limited line for each source in each window.
	m13LimitLogWindow   = 5 * time.Minute
	m13NoMintTries      = 12
	m13NoMintMinLimited = 9
	// m13RefillBound is the bound of refills: a full refill of the budget plus 30 s.
	m13RefillBound = m13Failures*m13Refill + 30*time.Second

	// The attest gate flags of components/spire-server/manifests.yaml, and logWindow of internal/attestgate/gate.go.
	m13GateRate      = 5
	m13GateBurst     = 20
	m13FirstRecord   = 5 * time.Second
	m13GateLogWindow = 10 * time.Second
	// m13BurstConns connections in m13BurstWithin. The two gates each take about half, and each half must be at least twice the gate burst
	// plus the refill of m13BurstWithin.
	m13BurstConns  = 100
	m13BurstWithin = time.Second

	m13ServerContainer = "spire-server"
	m13GateLogName     = "attest-gate"
	m13GateStepNotTLS  = "not_tls"
	m13GateStepSlow    = "slow_start"
	m13GateStepBurst   = "source_rate"
)

// m13FreeReasons are the refusals that take no failure token of the source (chargesSource of internal/clusterjwt/server.go).
var m13FreeReasons = map[string]bool{
	string(clusterjwt.NotConfigured): true, string(clusterjwt.SourceMissing): true, string(clusterjwt.SourceLimited): true,
	string(clusterjwt.SourceBusy): true, string(clusterjwt.TooManyPending): true, string(clusterjwt.RateLimited): true,
	string(clusterjwt.Internal): true,
}

func m13Charges(reason string) bool { return reason != "" && !m13FreeReasons[reason] }

// m13ParseBudget returns per_source_failures and per_source_refill of a SPIRE server config.
func m13ParseBudget(conf string) (int, time.Duration, error) {
	var failures, refills []string
	for line := range strings.SplitSeq(conf, "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"`)
		switch strings.TrimSpace(k) {
		case "per_source_failures":
			failures = append(failures, v)
		case "per_source_refill":
			refills = append(refills, v)
		}
	}
	if len(failures) != 1 || len(refills) != 1 {
		return 0, 0, fmt.Errorf("the config sets per_source_failures %d times and per_source_refill %d times, want once each", len(failures), len(refills))
	}
	n, err := strconv.Atoi(failures[0])
	if err != nil || n < 1 {
		return 0, 0, fmt.Errorf("per_source_failures = %q is no positive number", failures[0])
	}
	d, err := time.ParseDuration(refills[0])
	if err != nil || d <= 0 {
		return 0, 0, fmt.Errorf("per_source_refill = %q is no positive duration", refills[0])
	}
	return n, d, nil
}

// m13ProbeReason returns issued, error, the reason of a denied line of attestprobe (for example source_limited), or "".
func m13ProbeReason(line string) string {
	switch {
	case strings.HasPrefix(line, "issued:"):
		return "issued"
	case strings.HasPrefix(line, "error:"):
		return "error"
	}
	msg, ok := strings.CutPrefix(line, "denied:")
	if !ok {
		return ""
	}
	if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	return strings.TrimSpace(msg)
}

// m13NonceError reports whether a line of attestprobe --repeat is the failed token request that follows a nonce.
func m13NonceError(line string) bool { return strings.HasPrefix(line, "error:token request") }

// m13PodLine is one line of kubectl logs --timestamps of a container of a SPIRE server pod. Fields is nil for a line that is no JSON object.
type m13PodLine struct {
	Pod, Container, Raw string
	m13LogLine
}

func (l m13PodLine) String() string {
	return fmt.Sprintf("%s/%s %s %s", l.Pod, l.Container, l.At.UTC().Format("15:04:05.000"), l.Raw)
}

// m13PodLog holds the lines of the containers of the SPIRE server pods. Reads overlap, so each line counts once, by its container and text.
type m13PodLog struct {
	seen  map[string]bool
	Lines []m13PodLine
}

func newM13PodLog() *m13PodLog { return &m13PodLog{seen: map[string]bool{}} }

func (p *m13PodLog) add(pod, container, logs string) {
	for line := range strings.SplitSeq(logs, "\n") {
		line = strings.TrimSpace(line)
		key := pod + "/" + container + " " + line
		if line == "" || p.seen[key] {
			continue
		}
		stamp, text, ok := strings.Cut(line, " ")
		at, err := time.Parse(time.RFC3339Nano, stamp)
		if !ok || err != nil {
			continue
		}
		l := m13PodLine{Pod: pod, Container: container, Raw: text, m13LogLine: m13LogLine{At: at}}
		if j, ok := parseM13JSONLine(line); ok {
			l.Fields = j.Fields
		}
		p.seen[key] = true
		p.Lines = append(p.Lines, l)
	}
}

// pick returns the lines from from to to that keep accepts, by time. A zero to has no end.
func (p *m13PodLog) pick(from, to time.Time, keep func(m13PodLine) bool) []m13PodLine {
	var out []m13PodLine
	for _, l := range p.Lines {
		if l.At.Before(from) || (!to.IsZero() && l.At.After(to)) || !keep(l) {
			continue
		}
		out = append(out, l)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.Before(out[j].At) })
	return out
}

// refusals returns the plugin lines attestation refused of the source, or of every source when source is "".
func (p *m13PodLog) refusals(source string, from, to time.Time) []m13PodLine {
	return p.pick(from, to, func(l m13PodLine) bool {
		return l.Container == m13ServerContainer && l.str("msg") == m13RefusedMsg && (source == "" || l.str("source_ip") == source)
	})
}

// m13SourceReadyAt returns the time from which the source has had no refusal for refillWait and, when quiet is positive, no source_limited
// line for quiet. It is the zero time when the log holds no refusal of the source.
func m13SourceReadyAt(p *m13PodLog, source string, refillWait, quiet time.Duration) time.Time {
	var at time.Time
	for _, l := range p.refusals(source, time.Time{}, time.Time{}) {
		if t := l.At.Add(refillWait); t.After(at) {
			at = t
		}
		if t := l.At.Add(quiet); quiet > 0 && l.str("reason") == string(clusterjwt.SourceLimited) && t.After(at) {
			at = t
		}
	}
	return at
}

// m13ServerDrain is the drain of one server: the charged refusals of the source before its first source_limited line, and that line. ByTail
// marks a server without the line that took at least the budget, while the probe got the source_limited tail. Abandoned counts the
// challenge_abandoned lines, which are free when the stream context ended, apart from Charged.
type m13ServerDrain struct {
	Charged   []m13PodLine
	Limited   *m13PodLine
	ByTail    bool
	Abandoned int
}

func (s *m13ServerDrain) limited() bool { return s.Limited != nil || s.ByTail }

// net returns the charged refusals less the whole tokens that refill gave back from the first charge to the source_limited line, or to the
// last charge without that line, and that span.
func (s *m13ServerDrain) net(refill time.Duration) (int, time.Duration) {
	n := len(s.Charged)
	if n == 0 || refill <= 0 {
		return n, 0
	}
	end := s.Charged[n-1].At
	if s.Limited != nil {
		end = s.Limited.At
	}
	span := end.Sub(s.Charged[0].At)
	return n - int(span/refill), span
}

// m13DrainState is the drain of a source over the servers. Tail counts the last tries of the probe, after the last charged refusal of the
// source on any server, that each got source_limited.
type m13DrainState struct {
	Servers    map[string]*m13ServerDrain
	LastCharge time.Time
	Tail       int
}

func (d m13DrainState) reached() bool {
	for _, s := range d.Servers {
		if !s.limited() {
			return false
		}
	}
	return len(d.Servers) > 0
}

// m13DrainOf reads the drain of the source from from: the refusal lines of each server pod and the tries of the probe that drains it.
func m13DrainOf(p *m13PodLog, attempts []m13Attempt, source string, from time.Time, pods []string, failures, tail int) m13DrainState {
	d := m13DrainState{Servers: map[string]*m13ServerDrain{}}
	for _, pod := range pods {
		d.Servers[pod] = &m13ServerDrain{}
	}
	for _, l := range p.refusals(source, from, time.Time{}) {
		s, ok := d.Servers[l.Pod]
		if !ok {
			continue
		}
		r := l.str("reason")
		if r == string(clusterjwt.Abandoned) {
			if s.Limited == nil {
				s.Abandoned++
			}
			continue
		}
		if m13Charges(r) && l.At.After(d.LastCharge) {
			d.LastCharge = l.At
		}
		switch {
		case s.Limited != nil:
		case r == string(clusterjwt.SourceLimited):
			c := l
			s.Limited = &c
		case m13Charges(r):
			s.Charged = append(s.Charged, l)
		}
	}
	for i := len(attempts) - 1; i >= 0; i-- {
		a := attempts[i]
		if !a.Start.After(d.LastCharge) || m13ProbeReason(a.Line) != string(clusterjwt.SourceLimited) {
			break
		}
		d.Tail++
	}
	for _, s := range d.Servers {
		s.ByTail = s.Limited == nil && len(s.Charged) >= failures && d.Tail >= tail
	}
	return d
}

// describe writes the drain of each server for the log.
func (d m13DrainState) describe(pods []string, refill time.Duration) []string {
	var out []string
	for _, pod := range pods {
		s := d.Servers[pod]
		if s == nil {
			continue
		}
		reasons := map[string]int{}
		for _, l := range s.Charged {
			reasons[l.str("reason")]++
		}
		how := "never refused the source with source_limited"
		switch {
		case s.Limited != nil:
			how = fmt.Sprintf("refused the source with source_limited at %s (kid %q)", s.Limited.At.UTC().Format("15:04:05.000"), s.Limited.str("kid"))
		case s.ByTail:
			how = fmt.Sprintf("logged no source_limited line, which lograte holds back for %s, and took no charged try in the last %d tries of the probe, which each got source_limited", m13LimitLogWindow, d.Tail)
		}
		span := ""
		if n := len(s.Charged); n > 0 {
			net, d := s.net(refill)
			span = fmt.Sprintf(" from %s to %s, net %d over a span of %s", s.Charged[0].At.UTC().Format("15:04:05.000"),
				s.Charged[n-1].At.UTC().Format("15:04:05.000"), net, d.Round(time.Millisecond))
		}
		abandoned := ""
		if s.Abandoned > 0 {
			abandoned = fmt.Sprintf(", %d challenge_abandoned not counted", s.Abandoned)
		}
		out = append(out, fmt.Sprintf("%s: %d charged refusals (%s)%s%s, then %s", pod, len(s.Charged), m13Counts(reasons), span, abandoned, how))
	}
	return out
}

// m13JudgeDrain returns the problems of a drain: each server refuses the source with source_limited after failures to failures+slack
// charged refusals net of refill, and want, when set, accepts each of those refusals.
func m13JudgeDrain(d m13DrainState, pods []string, failures, slack int, refill time.Duration, want func(m13PodLine) bool) []string {
	var bad []string
	for _, pod := range pods {
		s := d.Servers[pod]
		switch {
		case s == nil || !s.limited():
			n := 0
			if s != nil {
				n = len(s.Charged)
			}
			bad = append(bad, fmt.Sprintf("%s did not refuse the source with source_limited: %d charged refusals, and the probe ended with %d source_limited tries after the last charge (%d needed when lograte holds the line back)",
				pod, n, d.Tail, m13LimitTail))
			continue
		}
		if net, span := s.net(refill); net < failures || net > failures+slack {
			bad = append(bad, fmt.Sprintf("%s refused the source with source_limited after %d charged refusals over %s, net %d of refill, want %d to %d",
				pod, len(s.Charged), span.Round(time.Millisecond), net, failures, failures+slack))
		}
		if want == nil {
			continue
		}
		var other []string
		for _, l := range s.Charged {
			if !want(l) {
				other = append(other, l.String())
			}
		}
		if len(other) > 0 {
			bad = append(bad, fmt.Sprintf("%s took %d charged refusals of another kind: %s", pod, len(other), strings.Join(m13First(other, 3), "; ")))
		}
	}
	return bad
}

// m13JudgeBeforeValidation returns the problems of before_validation. Each source_limited line has an empty kid, no challenge_reply_ms and
// no cell, and at least one such line exists. The probe nomint cannot request a token, so a try that gets a nonce prints a failed token
// request: of its tries, at least minLimited must be refused with source_limited, and each other try may only be such a nonce after a refill.
func m13JudgeBeforeValidation(limited []m13PodLine, nomint []m13Attempt, tries, minLimited int) []string {
	var bad []string
	if len(limited) == 0 {
		bad = append(bad, "no SPIRE server logged a source_limited line of the source, so the kid of such a line cannot be read")
	}
	for _, l := range limited {
		_, reply := l.Fields["challenge_reply_ms"]
		if l.str("kid") != "" || reply || l.str("cell") != "" {
			bad = append(bad, "a source_limited line carries a kid, a cell or a challenge reply time: "+l.String())
		}
	}
	refused, nonces := 0, 0
	var other []string
	for _, a := range nomint {
		switch {
		case m13ProbeReason(a.Line) == string(clusterjwt.SourceLimited):
			refused++
		case m13NonceError(a.Line):
			nonces++
		default:
			other = append(other, a.String())
		}
	}
	if len(nomint) < tries {
		bad = append(bad, fmt.Sprintf("the probe without a token right made %d of %d tries", len(nomint), tries))
	}
	if refused < minLimited {
		bad = append(bad, fmt.Sprintf("%d of %d tries of the probe without a token right were refused with source_limited before a nonce, want at least %d; %d got a nonce",
			refused, len(nomint), minLimited, nonces))
	}
	if len(other) > 0 {
		bad = append(bad, fmt.Sprintf("%d tries of the probe without a token right ended neither with source_limited nor with a nonce: %s", len(other), strings.Join(m13First(other, 3), "; ")))
	}
	return bad
}

// m13Window returns the tries that start from from to to.
func m13Window(attempts []m13Attempt, from, to time.Time) []m13Attempt {
	var out []m13Attempt
	for _, a := range attempts {
		if !a.Start.Before(from) && !a.Start.After(to) {
			out = append(out, a)
		}
	}
	return out
}

// m13TryReasons counts tries by their reason.
func m13TryReasons(attempts []m13Attempt) map[string]int {
	out := map[string]int{}
	for _, a := range attempts {
		out[m13ProbeReason(a.Line)]++
	}
	return out
}

// m13JudgeOtherSource returns the problems of other_source_unaffected: the probe of the other cell issues at least once and gets no
// source_limited. When the drain reached the limit, the keeper of the drained source got source_limited while that probe ran.
func m13JudgeOtherSource(probe, keeper []m13Attempt, reached bool) []string {
	got := m13TryReasons(probe)
	var bad []string
	if got["issued"] == 0 {
		bad = append(bad, fmt.Sprintf("the probe of the other cell issued no SVID: %s", m13Counts(got)))
	}
	if n := got[string(clusterjwt.SourceLimited)]; n > 0 {
		bad = append(bad, fmt.Sprintf("the probe of the other cell got source_limited %d times", n))
	}
	if !reached || len(probe) == 0 {
		return bad
	}
	during := m13TryReasons(m13Window(keeper, probe[0].Start, probe[len(probe)-1].End))
	if during[string(clusterjwt.SourceLimited)] == 0 {
		bad = append(bad, fmt.Sprintf("the keeper of the drained source got no source_limited while the probe of the other cell ran, so the source was not limited then: %s", m13Counts(during)))
	}
	return bad
}

// m13JudgeRefill returns the time from the last failure to the first issued try, and the problems of refills: that time is at most bound.
func m13JudgeRefill(lastFailure time.Time, attempts []m13Attempt, bound time.Duration) (time.Duration, []string) {
	if lastFailure.IsZero() {
		return 0, []string{"no charged refusal of the source was logged before the good probe, so there is no last failure to count from"}
	}
	for _, a := range attempts {
		if m13ProbeReason(a.Line) != "issued" {
			continue
		}
		took := a.End.Sub(lastFailure)
		if took > bound {
			return took, []string{fmt.Sprintf("the good probe first issued %s after the last failure at %s, over %s", took.Round(100*time.Millisecond), lastFailure.UTC().Format("15:04:05.000"), bound)}
		}
		return took, nil
	}
	return 0, []string{fmt.Sprintf("the good probe issued no SVID in %d tries after the last failure at %s: %s", len(attempts), lastFailure.UTC().Format("15:04:05.000"), m13Counts(m13TryReasons(attempts)))}
}

// m13OwnRefusal accepts a refusal line of the probes of TestM13FailureLimit: subject_not_allowed of the unregistered account in its cell, or
// any refusal of the unknown cell name.
func m13OwnRefusal(cell, unknown string) func(m13PodLine) bool {
	return func(l m13PodLine) bool {
		return (l.str("cell") == cell && l.str("reason") == string(clusterjwt.SubjectNotAllowed)) || (unknown != "" && l.str("cell") == unknown)
	}
}

// m13JudgeSourceLogged returns the problems of source_logged: from from to to, each server logged a refusal of the probes, every such
// line names the source as source_ip, and no line has source_missing.
func m13JudgeSourceLogged(p *m13PodLog, from, to time.Time, source string, pods []string, own func(m13PodLine) bool) []string {
	var bad, wrong []string
	byPod := map[string]int{}
	for _, l := range p.refusals("", from, to) {
		switch {
		case l.str("reason") == string(clusterjwt.SourceMissing):
			wrong = append(wrong, l.String())
		case own(l):
			byPod[l.Pod]++
			if l.str("source_ip") != source {
				wrong = append(wrong, l.String())
			}
		}
	}
	for _, pod := range pods {
		if byPod[pod] == 0 {
			bad = append(bad, fmt.Sprintf("%s logged no refusal of the probes", pod))
		}
	}
	if len(wrong) > 0 {
		bad = append(bad, fmt.Sprintf("%d refusal lines do not name the source %s: %s", len(wrong), source, strings.Join(m13First(wrong, 3), "; ")))
	}
	return bad
}

// m13JudgeClusterIP returns the problems of clusterip_source: the plugin logged a refusal of the cell name of the probe, and each such line
// names the pod address of the probe as source_ip, which is no node address.
func m13JudgeClusterIP(p *m13PodLog, from time.Time, cell, podIP, probeOut string, nodeIPs []string) []string {
	if podIP == "" {
		return []string{"the probe pod has no address: " + probeOut}
	}
	if slices.Contains(nodeIPs, podIP) {
		return []string{fmt.Sprintf("the probe pod has the node address %s, so it cannot show a pod source", podIP)}
	}
	lines := p.pick(from, time.Time{}, func(l m13PodLine) bool {
		return l.Container == m13ServerContainer && l.str("msg") == m13RefusedMsg && l.str("cell") == cell
	})
	if len(lines) == 0 {
		return []string{fmt.Sprintf("no SPIRE server logged a refusal of the cell %s; the probe printed: %s", cell, probeOut)}
	}
	var bad []string
	for _, l := range lines {
		if l.str("source_ip") != podIP {
			bad = append(bad, fmt.Sprintf("the line names the source %q, want the pod address %s: %s", l.str("source_ip"), podIP, l))
		}
	}
	return bad
}

// m13GateLine returns the first gate line connection refused with the reason and the source from from to to.
func m13GateLine(p *m13PodLog, reason, source string, from, to time.Time) (m13PodLine, bool) {
	lines := p.pick(from, to, func(l m13PodLine) bool {
		return l.Container == m13GateLogName && l.str("msg") == m13GateRefusedMsg && l.str("reason") == reason && l.str("source") == source
	})
	if len(lines) == 0 {
		return m13PodLine{}, false
	}
	return lines[0], true
}

// m13SpireLinesFor returns the spire-server lines from from to to that a raw connection of the source could cause: each line that names the
// source, such as a handshake error, or a PROXY header or preface error, apart from the log lines of a finished API call (method or caller_addr) and the plugin
// lines of an attestation.
func m13SpireLinesFor(p *m13PodLog, source string, from, to time.Time) []string {
	var out []string
	for _, l := range p.pick(from, to, func(l m13PodLine) bool { return l.Container == m13ServerContainer }) {
		_, method := l.Fields["method"]
		_, caller := l.Fields["caller_addr"]
		if method || caller || l.str("msg") == m13RefusedMsg || l.str("msg") == m13AttestedMsg {
			continue
		}
		low := strings.ToLower(l.Raw)
		if strings.Contains(l.Raw, source) || strings.Contains(low, "proxy") || strings.Contains(low, "preface") {
			out = append(out, l.String())
		}
	}
	return out
}

// m13GateScript returns the bash script of one gate step that runs on the node of a cell against ip:port. not_tls sends an HTTP request and
// waits until the gate closes, slow_start sends nothing and waits until the gate closes, and source_rate opens and closes n connections. Each
// prints two numbers: the exit code of the wait and its milliseconds, or the connections made and their milliseconds.
func m13GateScript(step, ip string, port, n int) (string, error) {
	open := fmt.Sprintf("exec 3<>/dev/tcp/%s/%d || exit 3\n", ip, port)
	timed := func(wait time.Duration, send string) string {
		return open + "s=$(date +%s%N)\n" + send +
			fmt.Sprintf("timeout %d cat <&3 >/dev/null 2>&1\nrc=$?\n", int(wait.Seconds())) +
			"e=$(date +%s%N)\necho \"$rc $(( (e - s) / 1000000 ))\"\n"
	}
	switch step {
	case m13GateStepNotTLS:
		return timed(10*time.Second, `printf 'GET / HTTP/1.1\r\nHost: spire-server\r\n\r\n' >&3`+"\n"), nil
	case m13GateStepSlow:
		return timed(4*m13FirstRecord, ""), nil
	case m13GateStepBurst:
		return fmt.Sprintf("s=$(date +%%s%%N)\nn=0\nfor i in $(seq 1 %d); do\n  if (exec 3<>/dev/tcp/%s/%d) 2>/dev/null; then n=$((n + 1)); fi\ndone\n", n, ip, port) +
			"e=$(date +%s%N)\necho \"$n $(( (e - s) / 1000000 ))\"\n", nil
	}
	return "", fmt.Errorf("no gate step %q", step)
}

// m13ParseScript reads the two numbers that a gate script prints.
func m13ParseScript(out string) (int, time.Duration, error) {
	f := strings.Fields(out)
	if len(f) != 2 {
		return 0, 0, fmt.Errorf("the gate script printed %q, want two numbers", strings.TrimSpace(out))
	}
	a, err1 := strconv.Atoi(f[0])
	ms, err2 := strconv.Atoi(f[1])
	if err := errors.Join(err1, err2); err != nil || ms < 0 {
		return 0, 0, fmt.Errorf("the gate script printed %q: %v", strings.TrimSpace(out), err)
	}
	return a, time.Duration(ms) * time.Millisecond, nil
}

// m13ClusterIPEgress returns the egress rules of the namespace of the ClusterIP probe: the Service address on its port, and the SPIRE server
// pods on the gate port, because a policy can match the traffic after the Service address is translated.
func m13ClusterIPEgress(serviceIP string, port, gatePort int) []map[string]any {
	tcp := func(p int) []any { return []any{map[string]any{"protocol": "TCP", "port": p}} }
	return []map[string]any{
		{"to": []any{map[string]any{"ipBlock": map[string]any{"cidr": serviceIP + "/32"}}}, "ports": tcp(port)},
		{"to": []any{map[string]any{
			"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": "spire-system"}},
			"podSelector":       map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "spire-server"}},
		}}, "ports": tcp(gatePort)},
	}
}

// m13ClusterIPIngress returns the NetworkPolicy name of spire-system that admits the namespace ns to the gate port of the SPIRE server pods.
func m13ClusterIPIngress(name, ns string, gatePort int) map[string]any {
	return map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": name, "namespace": "spire-system", "labels": map[string]any{"cell.poc.internal/e2e": "true"}},
		"spec": map[string]any{
			"podSelector": map[string]any{"matchLabels": map[string]any{"app.kubernetes.io/name": "spire-server"}},
			"policyTypes": []any{"Ingress"},
			"ingress": []any{map[string]any{
				"from":  []any{map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]any{"kubernetes.io/metadata.name": ns}}}},
				"ports": []any{map[string]any{"protocol": "TCP", "port": gatePort}},
			}},
		},
	}
}

// m13GateReasons counts the gate lines of the source by reason.
func m13GateReasons(p *m13PodLog, source string, from, to time.Time) map[string]int {
	out := map[string]int{}
	for _, l := range p.pick(from, to, func(l m13PodLine) bool {
		return l.Container == m13GateLogName && l.str("msg") == m13GateRefusedMsg && l.str("source") == source
	}) {
		out[l.str("reason")]++
	}
	return out
}
