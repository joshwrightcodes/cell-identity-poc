//go:build e2e

package e2e

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	m13ProbeCell  = "dev-cell-1"
	m13ProbeEvery = 2 * time.Second
	// m13ProbeCount covers one stop: the baseline, the stop window, the wait for both intermediates and the waits for Ready pods.
	m13ProbeCount = 400
	// m13StopWindow is three SVID lifetimes of 1m.
	m13StopWindow     = 3 * time.Minute
	m13RenewBound     = 40 * time.Second
	m13SwitchGrace    = 15 * time.Second
	m13EarlyFailures  = 3
	m13BothServeWait  = 5 * time.Minute
	m13SampleEvery    = 5 * time.Second
	m13ServerWait     = 5 * time.Minute
	m13AgentsLiveWait = 5 * time.Minute
	m13BaselineIssued = 3
	m13BaselineWait   = 2 * time.Minute
	m13BaselineRead   = 30 * time.Second
	// m13PromoteLag is how long the samples go on after the window. The server lists a renewed SVID only after the agent next syncs with it.
	m13PromoteLag = 10 * time.Second
	// m13MaxNotJudged is the most agent pods that may be replaced in one window, so a mass replacement cannot hide a failure of agents_renew.
	m13MaxNotJudged = 2
	// m13TTLSlack is the clock skew and rounding that an expiry may have over now plus agent_ttl.
	m13TTLSlack = 2 * time.Second
)

// m13ServerPair is the two SPIRE server pods of dev-cp.
var m13ServerPair = []string{"spire-server-0", "spire-server-1"}

// m13Stop is one stop of a SPIRE server: the pod that stops, the pod that serves on, and whether the delete is forced with no grace period.
type m13Stop struct {
	victim, other string
	force         bool
}

// TestM13ServerStopped stops one SPIRE server of dev-cp while a probe in dev-cell-1 attests each 2 s: a graceful delete of spire-server-1, then
// a forced delete with no grace period of spire-server-0. A cordon of the node of dev-cp keeps the new pod Pending for the stop window. Each
// agent of both cells and of dev-cp must renew through the other server with no spire-agent restart, and the probe must issue under the
// intermediate of the other server. Gate check 1.
func TestM13ServerStopped(t *testing.T) {
	needAttestprobeImage(t)
	if n := m13ServerReplicas(t); n != len(m13ServerPair) {
		t.Fatalf("the StatefulSet %s of %s has %d replicas, and the test needs %d. Set SPIRE_SERVER_REPLICAS=%d in cells/%s.env, then run: CELL=%s mise run cell:up",
			m13ServerSet, spireCluster, n, len(m13ServerPair), len(m13ServerPair), spireCluster, spireCluster)
	}
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	skis := m13ServerSKIs(t)
	m13NeedOwnIntermediates(t, skis)
	ttl := m13AgentTTL(t)
	t.Logf("intermediates: %s signs through %s, %s through %s; the agent SVID lifetime is %s",
		m13ServerPair[0], skis[m13ServerPair[0]], m13ServerPair[1], skis[m13ServerPair[1]], ttl)
	for _, c := range []struct {
		name string
		stop m13Stop
	}{
		{"graceful_server_1", m13Stop{victim: "spire-server-1", other: "spire-server-0"}},
		{"abrupt_server_0", m13Stop{victim: "spire-server-0", other: "spire-server-1", force: true}},
	} {
		t.Run(c.name, func(t *testing.T) { m13StopUnderLoad(t, c.stop, ttl) })
	}
}

// m13NeedOwnIntermediates fails the test unless each SPIRE server pod of the pair signs through an intermediate of its own.
func m13NeedOwnIntermediates(t *testing.T, skis map[string]string) {
	t.Helper()
	a, b := skis[m13ServerPair[0]], skis[m13ServerPair[1]]
	if a == "" || b == "" || a == "unknown" || b == "unknown" || a == b {
		t.Fatalf("each of %v must sign through an intermediate of its own, got %v. Read: CELL=%s mise run cell:verify", m13ServerPair, skis, spireCluster)
	}
}

// m13StopUnderLoad runs one stop: the baseline, the cordon and the delete, the stop window with a sample of the agents through the other pod
// each m13SampleEvery, the three window checks, the uncordon and both_serve.
func m13StopUnderLoad(t *testing.T, s m13Stop, ttl time.Duration) {
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	skis := m13ServerSKIs(t)
	m13NeedOwnIntermediates(t, skis)
	other := skis[s.other]
	clusters := m13AgentClusters(t)
	m13WaitAgentsLive(t, s.other, m13ListAgentPods(t, clusters), m13AgentsLiveWait)

	probe := m13Probe(t, m13ProbeCell, m13ProbeCount, m13ProbeEvery)
	waitFor(t, fmt.Sprintf("%d SVIDs that the probe got before the stop", m13BaselineIssued), m13BaselineWait, func() (bool, string) {
		attempts, err := probe.attempts(t)
		if err != nil {
			return false, err.Error()
		}
		issued := m13IssuedSKIs(attempts, time.Time{})
		n := 0
		for _, c := range issued {
			n += c
		}
		return n >= m13BaselineIssued, fmt.Sprintf("%d attempts, issued by intermediate %v", len(attempts), issued)
	})

	base := m13ListAgentPods(t, clusters)
	series := map[string][]time.Time{}
	samples, failed := 0, 0
	sample := func() error {
		samples++
		exp, err := m13AgentExpiries(t, s.other, base)
		if err != nil {
			failed++
			return err
		}
		limit := time.Now().Add(ttl + m13TTLSlack)
		for k, e := range exp {
			if e.After(limit) {
				t.Fatalf("agent_ttl mismatch: the agent of %s has the expiry %s, later than now plus agent_ttl %s of the ConfigMap plus %s, so the server issues longer SVIDs than the ConfigMap says. Run: CELL=%s mise run cell:restart",
					k, e.UTC().Format(time.RFC3339), ttl, m13TTLSlack, spireCluster)
			}
		}
		for k, e := range exp {
			series[k] = append(series[k], e)
		}
		return nil
	}
	waitFor(t, "a read of the agents through "+s.other+" before the stop", m13BaselineRead, func() (bool, string) {
		if err := sample(); err != nil {
			return false, err.Error()
		}
		return true, ""
	})
	samples, failed = 0, 0

	servers, err := m13ServerPods(t)
	if err != nil {
		t.Fatal(err)
	}
	node := servers[s.victim].Node
	if node == "" {
		t.Fatalf("the SPIRE server pod %s of %s names no node", s.victim, spireCluster)
	}
	release := m13Cordon(t, node)
	args := []string{"-n", spireNamespace, "delete", "pod", s.victim, "--wait=false"}
	if s.force {
		args = append(args, "--grace-period=0", "--force")
	}
	stop := time.Now()
	if _, err := kubectl(t, spireCluster, "", args...); err != nil {
		t.Fatalf("delete the SPIRE server pod %s: %v", s.victim, err)
	}
	end := stop.Add(m13StopWindow)
	t.Logf("deleted %s (UID %s, forced %t) at %s; %s serves on through %s until %s",
		s.victim, servers[s.victim].UID, s.force, stop.UTC().Format(time.RFC3339), s.other, other, end.UTC().Format(time.RFC3339))
	for next := stop.Add(m13SampleEvery); !next.After(end.Add(m13PromoteLag)); next = next.Add(m13SampleEvery) {
		time.Sleep(time.Until(next))
		if err := sample(); err != nil {
			t.Logf("the sample of the agents through %s at %s failed: %v", s.other, time.Now().UTC().Format(time.RFC3339), err)
		}
	}
	m13StillStopped(t, s.victim, servers[s.victim].UID)
	endPods := m13ListAgentPods(t, clusters)
	attempts, err := probe.attempts(t)
	if err != nil {
		t.Fatalf("read the probe log: %v", err)
	}
	t.Logf("in the stop window the probe got: %s", m13Outcomes(attempts, stop, end))

	t.Run("agents_renew", func(t *testing.T) {
		r := m13JudgeRenewals(base, endPods, series, ttl, stop, end, m13RenewBound)
		for _, k := range r.NotJudged {
			t.Logf("not judged: pod %s is gone or was replaced", k)
		}
		t.Logf("the longest time with no new agent SVID in the stop window was %s, for %s; %d of %d agents not judged; %d of %d samples through %s failed",
			r.Worst.Round(time.Second), r.WorstKey, len(r.NotJudged), len(base), failed, samples, s.other)
		if len(r.Bad) > 0 {
			t.Errorf("%d of %d agents got no new SVID for more than %s of the stop window: %s", len(r.Bad), len(base), m13RenewBound, strings.Join(r.Bad, "; "))
		}
		if len(r.NotJudged) > m13MaxNotJudged {
			t.Errorf("%d agent pods were gone or replaced at the end of the stop window, over %d, so agents_renew cannot judge the window", len(r.NotJudged), m13MaxNotJudged)
		}
	})
	t.Run("no_agent_restarts", func(t *testing.T) {
		bad, notes := m13AgentRestarts(base, endPods)
		for _, n := range notes {
			t.Logf("not judged: %s", n)
		}
		if len(bad) > 0 {
			t.Errorf("%d spire-agent containers restarted in the stop window: %s", len(bad), strings.Join(bad, "; "))
		}
	})
	t.Run("attest_through_other", func(t *testing.T) {
		minLate := int((m13StopWindow - m13SwitchGrace) / (3 * m13ProbeEvery))
		if problems := m13ThroughOther(attempts, stop, end, m13SwitchGrace, other, m13EarlyFailures, minLate); len(problems) > 0 {
			t.Error(strings.Join(problems, "\n"))
		}
	})

	release()
	uncordoned := time.Now()
	t.Run("both_serve", func(t *testing.T) {
		want := []string{skis[m13ServerPair[0]], skis[m13ServerPair[1]]}
		waitFor(t, "SVIDs of the probe under both intermediates "+strings.Join(want, " and ")+" after the uncordon", m13BothServeWait, func() (bool, string) {
			attempts, err := probe.attempts(t)
			if err != nil {
				return false, err.Error()
			}
			seen := m13IssuedSKIs(attempts, uncordoned)
			return seen[want[0]] > 0 && seen[want[1]] > 0, fmt.Sprintf("issued by intermediate since the uncordon: %v", seen)
		})
		t.Logf("the probe got SVIDs under both intermediates within %s of the uncordon", time.Since(uncordoned).Round(time.Second))
	})
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
}

// m13StillStopped fails the test when the stopped SPIRE server pod is Ready again before the end of the stop window: then the cordon did not
// hold it, and the window checks would judge two servers.
func m13StillStopped(t *testing.T, victim, oldUID string) {
	t.Helper()
	pods, err := m13ServerPods(t)
	if err != nil {
		t.Fatal(err)
	}
	p, ok := pods[victim]
	switch {
	case !ok:
		t.Logf("at the end of the stop window %s has no pod", victim)
	case p.Ready:
		t.Fatalf("the stop window did not hold: %s (UID %s) is Ready again before its end, so the cordon did not keep it Pending", victim, p.UID)
	default:
		t.Logf("at the end of the stop window %s is %s (UID %s, old UID %s, node %q, deleting %t)", victim, p.Phase, p.UID, oldUID, p.Node, p.Deleting)
	}
}

// m13Outcomes counts the attempts that start from stop to end, by outcome and intermediate.
func m13Outcomes(attempts []m13Attempt, stop, end time.Time) string {
	counts := map[string]int{}
	for _, a := range attempts {
		if a.Start.Before(stop) || !a.Start.Before(end) {
			continue
		}
		key := a.Outcome
		if a.Outcome == "issued" {
			key += " ski:" + a.SKI
		}
		counts[key]++
	}
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(counts)) {
		parts = append(parts, fmt.Sprintf("%s %d", k, counts[k]))
	}
	return strings.Join(parts, ", ")
}
