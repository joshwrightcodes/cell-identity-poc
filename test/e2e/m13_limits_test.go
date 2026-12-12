//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	m13NoMintAccount    = "m13-nomint"
	m13ClusterIPAccount = "m13-clusterip"
	m13ClusterIPPolicy  = "m13-clusterip-source"
	m13KeepEvery        = 200 * time.Millisecond
	m13KeepTries        = 5000
	m13KeepDeadline     = 900
	m13LimitAttempt     = 10 * time.Second
	m13DrainWait        = time.Minute
	m13DrainPoll        = 2 * time.Second
	m13NoMintEvery      = time.Second
	m13NoMintWait       = 3 * time.Minute
	m13OtherTries       = 5
	m13OtherEvery       = 2 * time.Second
	m13OtherWait        = 90 * time.Second
	m13RefillEvery      = 3 * time.Second
	m13LogSettle        = 3 * time.Second
	// m13ReadyMax bounds the wait for a source with a full bucket and no source_limited line in the lograte window.
	m13ReadyMax     = 8 * time.Minute
	m13GateTries    = 3
	m13ClusterIPJob = 3 * time.Minute
)

// TestM13ClusterIPSource runs attestprobe in dev-cp through the ClusterIP of the spire-server Service, and checks that the plugin logs the
// pod address as the source on that path (verify row 1).
func TestM13ClusterIPSource(t *testing.T) {
	needAttestprobeImage(t)
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	nodes := []string{clusterFacts(t, m13FloodCell).NodeIP, clusterFacts(t, m13VictimCell).NodeIP, clusterFacts(t, spireCluster).NodeIP}
	scan := &m13PodScanner{log: newM13PodLog(), next: time.Now().Add(-logMargin)}
	cip := m13ClusterIPSource(t)
	if cip.err != "" {
		t.Fatal(cip.err)
	}
	t.Logf("the probe in %s/%s (pod address %s) attested to %s and printed: %s", spireCluster, cip.ns, cip.podIP, cip.target, cip.out)
	var bad []string
	for range m13GateTries {
		scan.read(t)
		if bad = m13JudgeClusterIP(scan.log, cip.from, cip.cell, cip.podIP, cip.out, nodes); len(bad) == 0 {
			return
		}
		time.Sleep(m13LogSettle)
	}
	t.Error(strings.Join(bad, "\n"))
}

// TestM13FailureLimit drains the failure budget of the dev-cell-2 source on both SPIRE servers of dev-cp from an unregistered pod in
// dev-cell-2, and checks the refusals that follow: the source address in each line, the limit within the budget, the refusal before a
// nonce (gate check 3), a source of another cell that still attests, the refill, and unknown cell names that also drain the budget.
func TestM13FailureLimit(t *testing.T) {
	needAttestprobeImage(t)
	if n := m13ServerReplicas(t); n != len(m13ServerPair) {
		t.Fatalf("the StatefulSet %s of %s has %d replicas, and the test needs %d. Set SPIRE_SERVER_REPLICAS=%d in cells/%s.env, then run: CELL=%s mise run cell:up",
			m13ServerSet, spireCluster, n, len(m13ServerPair), len(m13ServerPair), spireCluster, spireCluster)
	}
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	source := clusterFacts(t, m13FloodCell).NodeIP
	otherIP := clusterFacts(t, m13VictimCell).NodeIP
	cpIP := clusterFacts(t, spireCluster).NodeIP
	if source == "" || source == otherIP || source == cpIP {
		t.Fatalf("the source %q (node of %s) must differ from %s (%s) and %s (%s)", source, m13FloodCell, otherIP, m13VictimCell, cpIP, spireCluster)
	}
	live := m13LiveBudget(t)
	t.Logf("the test judges per_source_failures = %d and per_source_refill = %s; the live config of %s has %s", m13Failures, m13Refill, spireCluster, live)
	t.Cleanup(func() { m13LeaveRefilled(t, source) })
	scan := &m13PodScanner{log: newM13PodLog(), next: time.Now().Add(-m13LimitLogWindow - time.Minute)}
	scan.read(t)

	ns := m13FloodNamespace(t, cpIP)
	if _, err := kubectl(t, m13FloodCell, "", "-n", ns, "create", "serviceaccount", m13NoMintAccount); err != nil {
		t.Fatal(err)
	}
	m13WaitSourceReady(t, scan, source, m13LimitLogWindow+10*time.Second)

	// Phase A: the keeper drains the source with subject_not_allowed and keeps it drained while the next probes run.
	ownBase := m13ListAgentPods(t, []string{m13FloodCell})
	fromA := time.Now().Add(-logMargin)
	keeper := startAttestProbe(t, probe{cell: m13FloodCell, namespace: ns, account: m13FloodAccount, variant: "good",
		extra:    []string{"--repeat", strconv.Itoa(m13KeepTries), "--every", m13KeepEvery.String(), "--timeout", m13LimitAttempt.String()},
		deadline: m13KeepDeadline})
	keepPod := m13WaitJobPod(t, m13FloodCell, ns, keeper.run, false)
	t.Logf("the keeper runs in %s/%s as %s (unregistered account %s) from the source %s", m13FloodCell, ns, keepPod.Name, m13FloodAccount, source)
	drainA := m13DrainUntil(t, scan, ns, keepPod.Name, source, fromA)

	noMint := startAttestProbe(t, probe{cell: m13FloodCell, namespace: ns, account: m13NoMintAccount, variant: "good",
		extra: []string{"--repeat", strconv.Itoa(m13NoMintTries), "--every", m13NoMintEvery.String(), "--timeout", m13LimitAttempt.String()}})
	noMintPod := m13WaitJobPod(t, m13FloodCell, ns, noMint.run, true)
	noMintTries, noMintErr := m13JobAttempts(t, m13FloodCell, ns, noMintPod.Name, m13NoMintEvery)
	t.Logf("the probe without a token right (%s) ended %s: %s", m13NoMintAccount, noMintPod.Phase, m13Counts(m13TryReasons(noMintTries)))

	other := m13Probe(t, m13VictimCell, m13OtherTries, m13OtherEvery)
	otherTries := m13WaitAttempts(t, other, time.Now().Add(m13OtherWait), func(a []m13Attempt) bool { return len(a) >= m13OtherTries })

	keeperTries, keeperErr := m13JobAttempts(t, m13FloodCell, ns, keepPod.Name, m13KeepEvery)
	m13StopJob(t, m13FloodCell, ns, keeper.run)
	time.Sleep(m13LogSettle)
	scan.read(t)
	lastFailure := m13DrainOf(scan.log, nil, source, fromA, m13ServerPair, m13Failures, m13LimitTail).LastCharge
	t.Logf("the keeper made %d tries: %s; the last charged refusal of the source was at %s", len(keeperTries), m13Counts(m13TryReasons(keeperTries)), lastFailure.UTC().Format("15:04:05.000"))

	refill := m13Probe(t, m13FloodCell, int((m13RefillBound+m13ProbeTimeout)/m13RefillEvery)+1, m13RefillEvery)
	refillTries := m13WaitAttempts(t, refill, lastFailure.Add(m13RefillBound+m13ProbeTimeout), func(a []m13Attempt) bool {
		return slices.ContainsFunc(a, func(x m13Attempt) bool { return m13ProbeReason(x.Line) == "issued" })
	})
	m13StopJob(t, refill.cell, celldNamespace, refill.run)

	// Phase B: after a full refill, unknown cell names alone drain the source.
	m13WaitSourceReady(t, scan, source, 0)
	unknown := "m13-unknown-" + randomHex(t, 4)
	fromB := time.Now().Add(-logMargin)
	uKeeper := startAttestProbe(t, probe{cell: m13FloodCell, namespace: ns, account: m13FloodAccount, variant: "good", claimCell: unknown,
		extra:    []string{"--repeat", strconv.Itoa(m13KeepTries), "--every", m13KeepEvery.String(), "--timeout", m13LimitAttempt.String()},
		deadline: m13KeepDeadline})
	uPod := m13WaitJobPod(t, m13FloodCell, ns, uKeeper.run, false)
	t.Logf("the unknown cell keeper runs in %s/%s as %s with the cell name %s", m13FloodCell, ns, uPod.Name, unknown)
	drainB := m13DrainUntil(t, scan, ns, uPod.Name, source, fromB)
	m13StopJob(t, m13FloodCell, ns, uKeeper.run)
	time.Sleep(m13LogSettle)
	scan.read(t)
	endB := time.Now().Add(logMargin)
	ownPods, ownErr := m9ListPods(t, m13FloodCell)
	ownEnd := m13AgentPods(ownPods)
	if scan.failed > 0 {
		t.Logf("%d log reads of the SPIRE server pods failed; a later read covered each gap from its last good read", scan.failed)
	}

	t.Run("source_logged", func(t *testing.T) {
		own := m13OwnRefusal(m13FloodCell, unknown)
		n := len(scan.log.pick(fromA, endB, func(l m13PodLine) bool {
			return l.Container == m13ServerContainer && l.str("msg") == m13RefusedMsg && own(l)
		}))
		t.Logf("%d refusal lines of the probes from %s to %s", n, fromA.UTC().Format("15:04:05"), endB.UTC().Format("15:04:05"))
		if bad := m13JudgeSourceLogged(scan.log, fromA, endB, source, m13ServerPair, own); len(bad) > 0 {
			t.Errorf("verify row 1, the source %s of %s:\n%s", source, m13FloodCell, strings.Join(bad, "\n"))
		}
	})
	t.Run("limit_reached", func(t *testing.T) {
		for _, l := range drainA.describe(m13ServerPair, m13Refill) {
			t.Log(l)
		}
		if bad := m13JudgeDrain(drainA, m13ServerPair, m13Failures, m13FailureSlack, m13Refill, nil); len(bad) > 0 {
			t.Errorf("the live config has %s:\n%s", live, strings.Join(bad, "\n"))
		}
	})
	t.Run("before_validation", func(t *testing.T) {
		if noMintErr != nil {
			t.Errorf("read the log of the probe without a token right: %v", noMintErr)
		}
		limited := scan.log.refusals(source, fromA, endB)
		limited = slices.DeleteFunc(limited, func(l m13PodLine) bool { return l.str("reason") != "source_limited" })
		for _, l := range limited {
			t.Logf("source_limited line: %s", l)
		}
		if bad := m13JudgeBeforeValidation(limited, noMintTries, m13NoMintTries, m13NoMintMinLimited); len(bad) > 0 {
			t.Errorf("gate check 3:\n%s", strings.Join(bad, "\n"))
		}
	})
	t.Run("unknown_cells_count", func(t *testing.T) {
		for _, l := range drainB.describe(m13ServerPair, m13Refill) {
			t.Log(l)
		}
		alone := func(l m13PodLine) bool { return l.str("reason") == "unknown_cell" && l.str("cell") == unknown }
		if bad := m13JudgeDrain(drainB, m13ServerPair, m13Failures, m13FailureSlack, m13Refill, alone); len(bad) > 0 {
			t.Errorf("the live config has %s:\n%s", live, strings.Join(bad, "\n"))
		}
	})
	t.Run("other_source_unaffected", func(t *testing.T) {
		if keeperErr != nil {
			t.Logf("read the log of the keeper: %v", keeperErr)
		}
		t.Logf("the probe of %s (source %s): %s", m13VictimCell, otherIP, m13Counts(m13TryReasons(otherTries)))
		if bad := m13JudgeOtherSource(otherTries, keeperTries, drainA.reached()); len(bad) > 0 {
			t.Error(strings.Join(bad, "\n"))
		}
	})
	t.Run("refills", func(t *testing.T) {
		took, bad := m13JudgeRefill(lastFailure, refillTries, m13RefillBound)
		t.Logf("the good probe of %s: %s; first issued %s after the last failure (bound %s)", m13FloodCell, m13Counts(m13TryReasons(refillTries)), took.Round(100*time.Millisecond), m13RefillBound)
		if len(bad) > 0 {
			t.Error(strings.Join(bad, "\n"))
		}
	})
	t.Run("own_cell_recorded", func(t *testing.T) {
		if ownErr != nil {
			t.Logf("read the pods of %s at the end of phase B: %v", m13FloodCell, ownErr)
			return
		}
		bad, notes := m13AgentRestarts(ownBase, ownEnd)
		t.Logf("spire-agent restarts of %s from %s to %s: %d", m13FloodCell, fromA.UTC().Format("15:04:05"), endB.UTC().Format("15:04:05"), len(bad))
		for _, l := range append(bad, notes...) {
			t.Logf("%s", l)
		}
	})
}

// TestM13GateRefusals opens raw TCP connections from the node of dev-cell-2 to the SPIRE node port of dev-cp: one that sends GET, one that
// sends nothing, and a burst. The attest gates must log not_tls, slow_start after --first-record and source_rate for the node address, and
// the SPIRE servers must log no line for those connections.
func TestM13GateRefusals(t *testing.T) {
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	facts := clusterFacts(t, m13FloodCell)
	source, node := facts.NodeIP, facts.NodeName
	cpIP := clusterFacts(t, spireCluster).NodeIP
	if source == "" || node == "" || cpIP == "" {
		t.Fatalf("the facts of %s (node %q, address %q) or of %s (address %q) are incomplete", m13FloodCell, node, source, spireCluster, cpIP)
	}
	scan := &m13PodScanner{log: newM13PodLog(), next: time.Now().Add(-logMargin)}
	from := time.Now().Add(-logMargin)
	steps := map[string]m13GateStep{}
	for _, step := range []string{m13GateStepNotTLS, m13GateStepSlow, m13GateStepBurst} {
		steps[step] = m13GateTry(t, scan, node, cpIP, source, step)
	}
	to := time.Now().Add(logMargin)
	scan.read(t)
	if scan.failed > 0 {
		t.Logf("%d log reads of the SPIRE server pods failed", scan.failed)
	}

	check := func(t *testing.T, s m13GateStep) {
		t.Helper()
		if s.Err != nil {
			t.Fatalf("the %s script on %s: %v (output %q)", s.Name, node, s.Err, s.Out)
		}
		if !s.Found {
			t.Errorf("no attest gate logged %s for the source %s in %d tries, each %s after the last; gate lines of the source by reason: %s",
				s.Name, source, s.Tries, m13GateLogWindow+time.Second, m13Counts(m13GateReasons(scan.log, source, from, to)))
			return
		}
		t.Logf("%s after %d tries: %s", s.Name, s.Tries, s.Line)
	}
	t.Run("not_tls", func(t *testing.T) {
		s := steps[m13GateStepNotTLS]
		check(t, s)
		if s.A == 124 || s.Took > 3*time.Second {
			t.Errorf("the gate kept the connection that sent GET open: wait exit %d after %s", s.A, s.Took)
		}
	})
	t.Run("slow_start", func(t *testing.T) {
		s := steps[m13GateStepSlow]
		check(t, s)
		if s.A == 124 || s.Took < m13FirstRecord-500*time.Millisecond || s.Took > m13FirstRecord+2*time.Second {
			t.Errorf("the gate closed the silent connection after %s (wait exit %d), want about %s", s.Took, s.A, m13FirstRecord)
		}
	})
	t.Run("source_rate", func(t *testing.T) {
		s := steps[m13GateStepBurst]
		check(t, s)
		if s.A != m13BurstConns || s.Took > m13BurstWithin {
			t.Errorf("the burst made %d of %d connections in %s, want all within %s", s.A, m13BurstConns, s.Took, m13BurstWithin)
		}
	})
	t.Run("spire_logs_nothing", func(t *testing.T) {
		if lines := m13SpireLinesFor(scan.log, source, from, to); len(lines) > 0 {
			t.Errorf("the SPIRE servers logged %d lines for the raw connections: %s", len(lines), strings.Join(m13First(lines, 5), "\n"))
		}
	})
}

// m13PodScanner reads the logs of the containers spire-server and attest-gate of each SPIRE server pod of dev-cp, with the pod of each line.
// Each read starts m13ScanOverlap before the start of the last good read.
type m13PodScanner struct {
	log    *m13PodLog
	next   time.Time
	failed int
}

func (s *m13PodScanner) read(t *testing.T) bool {
	t.Helper()
	began := time.Now()
	pods, err := m13ServerPods(t)
	if err != nil {
		s.failed++
		t.Logf("list the SPIRE server pods to read their logs: %v", err)
		return false
	}
	ok := true
	for _, name := range m13SortedPods(pods) {
		for _, c := range []string{m13ServerContainer, m13GateLogName} {
			out, err := kubectl(t, spireCluster, "", m13ExecTimeout, "-n", spireNamespace, "logs", name, "-c", c, "--timestamps",
				"--since-time="+s.next.UTC().Format(time.RFC3339))
			if err != nil {
				ok = false
				s.failed++
				t.Logf("read the log of %s/%s: %v", name, c, err)
				continue
			}
			s.log.add(name, c, out)
		}
	}
	if ok {
		s.next = began.Add(-m13ScanOverlap)
	}
	return ok
}

func m13SortedPods(pods map[string]m13ServerPod) []string {
	names := make([]string, 0, len(pods))
	for n := range pods {
		names = append(names, n)
	}
	slices.Sort(names)
	return names
}

// m13LiveBudget returns per_source_failures and per_source_refill of the live config of the SPIRE server of dev-cp, for the log.
func m13LiveBudget(t *testing.T) string {
	t.Helper()
	conf, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "configmap", "spire-server", "-o", `jsonpath={.data.server\.conf}`)
	if err != nil {
		return "an unread budget (" + err.Error() + ")"
	}
	n, d, err := m13ParseBudget(conf)
	if err != nil {
		return "an unread budget (" + err.Error() + ")"
	}
	return fmt.Sprintf("per_source_failures = %d and per_source_refill = %s", n, d)
}

// m13WaitSourceReady waits until each spire-server container has run and the SPIRE servers have logged no refusal of the source for
// m13RefillWait, so its failure bucket is full, and, when quiet is positive, no source_limited line of the source for quiet, so each server
// logs the next one.
func m13WaitSourceReady(t *testing.T, scan *m13PodScanner, source string, quiet time.Duration) {
	t.Helper()
	deadline := time.Now().Add(m13ReadyMax)
	for {
		ok := scan.read(t)
		at := m13SourceReadyAt(scan.log, source, m13RefillWait, quiet)
		started, err := m13ServerStarted(t)
		if err != nil {
			ok = false
			t.Logf("read the start of the spire-server containers: %v", err)
		}
		if full := started.Add(m13RefillWait); full.After(at) {
			at = full
		}
		if ok && !time.Now().Before(at) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the source %s was not ready within %s (ready at %s). Run: mise run gate:m13:repair", source, m13ReadyMax, at.UTC().Format(time.RFC3339))
		}
		wait := 5 * time.Second
		if left := time.Until(at); left > 0 {
			wait = min(max(left, time.Second), m13ScanEvery)
			t.Logf("the source %s is ready at %s: a full bucket %s after its last refusal, and no source_limited line for %s; waiting", source,
				at.UTC().Format("15:04:05"), m13RefillWait, quiet)
		}
		time.Sleep(wait)
	}
}

// m13LeaveRefilled waits at the end of the test until the source has had no refusal for m13RefillWait, so the next test finds a full bucket.
func m13LeaveRefilled(t *testing.T, source string) {
	t.Helper()
	scan := &m13PodScanner{log: newM13PodLog(), next: time.Now().Add(-m13RefillWait - logMargin)}
	deadline := time.Now().Add(m13RefillMax)
	for {
		ok := scan.read(t)
		at := m13SourceReadyAt(scan.log, source, m13RefillWait, 0)
		if ok && !time.Now().Before(at) {
			t.Logf("the source %s has a full failure bucket", source)
			return
		}
		if time.Now().After(deadline) {
			t.Errorf("the source %s still had refusals %s before %s. Run: mise run gate:m13:repair", source, m13RefillWait, at.UTC().Format(time.RFC3339))
			return
		}
		time.Sleep(min(max(time.Until(at), time.Second), m13ScanEvery))
	}
}

// m13JobPod is the pod of an attestprobe Job.
type m13JobPod struct{ Name, Phase, IP string }

// m13WaitJobPod waits until the pod of the Job of run runs, or with done until it ended. IP is the last pod address that a read showed.
func m13WaitJobPod(t *testing.T, cluster, ns, run string, done bool) m13JobPod {
	t.Helper()
	var p m13JobPod
	var ip string
	wait := podTimeout
	if done {
		wait = podTimeout + m13NoMintWait
	}
	waitFor(t, "the pod of the attestprobe run "+run+" in "+cluster+"/"+ns, wait, func() (bool, string) {
		out, err := kubectl(t, cluster, "", "-n", ns, "get", "pods", "-l", probeLabel+"="+run,
			"-o", `jsonpath={range .items[*]}{.metadata.name} {.status.phase} {.status.podIP}{"\n"}{end}`)
		if err != nil {
			return false, err.Error()
		}
		f := strings.Fields(out)
		if len(f) < 2 || len(f) > 3 {
			return false, fmt.Sprintf("pods %q", out)
		}
		switch {
		case len(f) == 3:
			ip = f[2]
		case f[0] != p.Name:
			ip = ""
		}
		p = m13JobPod{Name: f[0], Phase: f[1], IP: ip}
		ended := p.Phase == "Succeeded" || p.Phase == "Failed"
		if done {
			return ended, "phase " + p.Phase
		}
		return p.Phase == "Running" || ended, "phase " + p.Phase
	})
	return p
}

// m13JobAttempts reads the tries that the attestprobe pod of a Job logged so far.
func m13JobAttempts(t *testing.T, cluster, ns, pod string, every time.Duration) ([]m13Attempt, error) {
	t.Helper()
	logs, err := kubectl(t, cluster, "", "-n", ns, "logs", pod, "-c", "attestprobe", "--timestamps")
	if err != nil {
		return nil, err
	}
	return parseM13ProbeLog(logs, every)
}

// m13StopJob deletes the attestprobe Job of run and waits until its pod is gone. The cleanup of startAttestProbe ignores a deleted Job.
func m13StopJob(t *testing.T, cluster, ns, run string) {
	t.Helper()
	if _, err := kubectl(t, cluster, "", "-n", ns, "delete", "jobs", "-l", probeLabel+"="+run, "--cascade=foreground", "--wait=true", "--timeout=120s"); err != nil {
		t.Errorf("stop the attestprobe run %s in %s/%s: %v", run, cluster, ns, err)
	}
}

// m13WaitAttempts reads the tries of a probe run until done accepts them or the deadline passes.
func m13WaitAttempts(t *testing.T, p *m13ProbeRun, deadline time.Time, done func([]m13Attempt) bool) []m13Attempt {
	t.Helper()
	var got []m13Attempt
	for {
		a, err := p.attempts(t)
		if err != nil {
			t.Logf("read the probe log of %s: %v", p.pod, err)
		} else if got = a; done(got) {
			return got
		}
		if time.Now().After(deadline) {
			return got
		}
		time.Sleep(m13DrainPoll)
	}
}

// m13DrainUntil reads the server logs and the tries of the keeper pod until both servers refuse the source with source_limited, or until
// m13DrainWait. It returns the drain from from.
func m13DrainUntil(t *testing.T, scan *m13PodScanner, ns, pod, source string, from time.Time) m13DrainState {
	t.Helper()
	deadline := time.Now().Add(m13DrainWait)
	var d m13DrainState
	for {
		time.Sleep(m13DrainPoll)
		scan.read(t)
		tries, err := m13JobAttempts(t, m13FloodCell, ns, pod, m13KeepEvery)
		if err != nil {
			t.Logf("read the log of the keeper %s: %v", pod, err)
		}
		d = m13DrainOf(scan.log, tries, source, from, m13ServerPair, m13Failures, m13LimitTail)
		if d.reached() {
			t.Logf("both servers refuse the source %s after %s and %d tries of the keeper", source, time.Since(from).Round(time.Second), len(tries))
			return d
		}
		if time.Now().After(deadline) {
			t.Logf("the servers did not both refuse the source %s within %s; %d tries of the keeper: %s", source, m13DrainWait, len(tries), m13Counts(m13TryReasons(tries)))
			return d
		}
	}
}

// m13ClusterIPRun is the result of the ClusterIP probe. err says why the probe could not run.
type m13ClusterIPRun struct {
	ns, cell, target, podIP, out, err string
	from                              time.Time
}

// m13ClusterIPSource runs attestprobe once in a namespace m13-<hex> of dev-cp against the ClusterIP of the Service spire-server, with an
// unknown cell name, so the plugin refuses it before a nonce. The namespace may reach only the Service address and the SPIRE server pods
// on the gate port, and a NetworkPolicy of spire-system admits that namespace to the gate port while the test runs.
func m13ClusterIPSource(t *testing.T) m13ClusterIPRun {
	t.Helper()
	r := m13ClusterIPRun{ns: m13Namespace(t, spireCluster), cell: "m13-clusterip-" + randomHex(t, 4)}
	svc, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "service", "spire-server", "-o", `jsonpath={.spec.clusterIP} {.spec.ports[0].port}`)
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(svc)
	port := 0
	if len(f) == 2 {
		port, _ = strconv.Atoi(f[1])
	}
	gate, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "statefulset", m13ServerSet,
		"-o", `jsonpath={.spec.template.spec.containers[?(@.name=="attest-gate")].ports[?(@.name=="gate")].containerPort}`)
	if err != nil {
		t.Fatal(err)
	}
	gatePort, _ := strconv.Atoi(strings.TrimSpace(gate))
	if port == 0 || gatePort == 0 {
		t.Fatalf("the Service spire-server of %s has the address and port %q and the gate port %q", spireCluster, svc, gate)
	}
	r.target = fmt.Sprintf("%s:%d", f[0], port)

	policy, err := json.Marshal(m13ClusterIPIngress(m13ClusterIPPolicy, r.ns, gatePort))
	if err != nil {
		t.Fatal(err)
	}
	drop := func() error {
		_, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "delete", "networkpolicy", m13ClusterIPPolicy, "--ignore-not-found")
		return err
	}
	if err := drop(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := drop(); err != nil {
			t.Errorf("delete NetworkPolicy %s of %s/%s: %v", m13ClusterIPPolicy, spireCluster, spireNamespace, err)
		}
	})
	if _, err := kubectl(t, spireCluster, string(policy), "create", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	allowEgress(t, spireCluster, r.ns, m13ClusterIPPolicy, m13ClusterIPEgress(f[0], port, gatePort)...)
	if _, err := kubectl(t, spireCluster, "", "-n", r.ns, "create", "serviceaccount", m13ClusterIPAccount); err != nil {
		t.Fatal(err)
	}
	server, err := m13ReadyServer(t)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := m13ServerIn(t, server, "bundle", "show", "-socketPath", spireSocket, "-format", "pem")
	if err != nil || !strings.Contains(bundle, "BEGIN CERTIFICATE") {
		t.Fatalf("spire-server bundle show in %s: %v", server, err)
	}
	cm, err := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": trustBundleMap, "namespace": r.ns}, "data": map[string]string{"bundle.crt": bundle}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kubectl(t, spireCluster, string(cm), "create", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	t.Logf("the namespace %s of %s may reach only %s and the SPIRE server pods on %d; NetworkPolicy %s of %s admits it", r.ns, spireCluster, r.target, gatePort, m13ClusterIPPolicy, spireNamespace)

	r.from = time.Now().Add(-logMargin)
	job := startAttestProbe(t, probe{cell: spireCluster, namespace: r.ns, account: m13ClusterIPAccount, variant: "good", claimCell: r.cell,
		extra: []string{"--server", r.target, "--timeout", "30s"}, deadline: int(m13ClusterIPJob.Seconds())})
	pod := m13WaitJobPod(t, spireCluster, r.ns, job.run, true)
	r.podIP = pod.IP
	out, err := kubectl(t, spireCluster, "", "-n", r.ns, "logs", pod.Name, "-c", "attestprobe")
	if err != nil {
		r.err = fmt.Sprintf("read the log of the ClusterIP probe %s: %v", pod.Name, err)
	}
	r.out = strings.TrimSpace(out)
	time.Sleep(m13LogSettle)
	return r
}

// m13GateStep is one gate step: the script output (A and Took), the gate line found, and the tries it took.
type m13GateStep struct {
	Name, Out string
	A         int
	Took      time.Duration
	Err       error
	Line      m13PodLine
	Found     bool
	Tries     int
}

// m13GateTry runs the script of a step on the node of the cell and looks for the gate line of the step. Each gate logs one line for each
// reason in each m13GateLogWindow, across sources, so a step whose line is missing runs again after the window, up to m13GateTries times.
func m13GateTry(t *testing.T, scan *m13PodScanner, node, cpIP, source, step string) m13GateStep {
	t.Helper()
	s := m13GateStep{Name: step}
	script, err := m13GateScript(step, cpIP, spireNodePort, m13BurstConns)
	if err != nil {
		t.Fatal(err)
	}
	for s.Tries < m13GateTries {
		if s.Tries > 0 {
			time.Sleep(m13GateLogWindow + time.Second)
		}
		s.Tries++
		at := time.Now().Add(-logMargin)
		s.Out, s.Err = dockerExec(t, node, "", "bash", "-c", script)
		if s.Err == nil {
			s.A, s.Took, s.Err = m13ParseScript(s.Out)
		}
		if s.Err != nil {
			return s
		}
		time.Sleep(m13LogSettle)
		scan.read(t)
		if s.Line, s.Found = m13GateLine(scan.log, step, source, at, time.Now().Add(logMargin)); s.Found {
			return s
		}
		t.Logf("try %d of %s: no gate line yet (script printed %q)", s.Tries, step, strings.TrimSpace(s.Out))
	}
	return s
}
