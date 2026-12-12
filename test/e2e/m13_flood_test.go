//go:build e2e

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	m13VictimCell   = "dev-cell-1"
	m13FloodCell    = "dev-cell-2"
	m13FloodAccount = "m13-flood"
	m13FloodWorkers = 16
	m13FloodMix     = "unknown,hold,badtoken"
	// m13FloodAttempt bounds one attempt of the flood. It is over challenge_timeout of 10 s, so the server ends a held attempt with its
	// own refusal.
	m13FloodAttempt  = 15 * time.Second
	m13FloodDeadline = 600
	m13FloodPolicy   = "m13-flood"
	m13ViewNamespace = "mesh-view-system"
	m13ViewLabel     = "app.kubernetes.io/name=mesh-view"
	m13ViewReadyWait = "--timeout=5m"
	m13GateContainer = "attest-gate"
	m13ScanEvery     = 20 * time.Second
	m13ScanOverlap   = 5 * time.Second
	m13VictimPoll    = 2 * time.Second
	m13SummaryWait   = time.Minute
	m13AlertEvery    = 15 * time.Second
	m13AlertGrace    = 2 * time.Minute
	// m13RefillWait is the time with no refusal of a source after which its failure bucket is full on each server: per_source_failures 10
	// at per_source_refill 6s is 60 s, and gate:m13:repair waits 70 s too.
	m13RefillWait   = 70 * time.Second
	m13RefillMax    = 4 * time.Minute
	m13GateAlert    = "Attest gate refusals over 50 in 5 minutes"
	m13LimitedAlert = "Source limited"
)

// TestM13FloodBound floods the SPIRE servers of dev-cp for 6 minutes from an unregistered pod in dev-cell-2, with attestations that name
// dev-cell-1 or a cell that does not exist. From 60 s into the flood it deletes the mesh-view pod of dev-cell-1 three times, 90 s apart,
// and measures each new pod from the start of its spire-agent container to the plugin line attested with its pod UID. Gate check 2.
func TestM13FloodBound(t *testing.T) {
	needAttestprobeImage(t)
	bound := m13FloodBound(t)
	if n := m13ServerReplicas(t); n != len(m13ServerPair) {
		t.Fatalf("the StatefulSet %s of %s has %d replicas, and the test needs %d. Set SPIRE_SERVER_REPLICAS=%d in cells/%s.env, then run: CELL=%s mise run cell:up",
			m13ServerSet, spireCluster, n, len(m13ServerPair), len(m13ServerPair), spireCluster, spireCluster)
	}
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	source := clusterFacts(t, m13FloodCell).NodeIP
	victimIP := clusterFacts(t, m13VictimCell).NodeIP
	cpIP := clusterFacts(t, spireCluster).NodeIP
	if source == "" || source == victimIP {
		t.Fatalf("the flood source %s (node of %s) must differ from the node address %s of %s", source, m13FloodCell, victimIP, m13VictimCell)
	}
	m13ViewReady(t)
	t.Cleanup(func() { m13ViewRecover(t) })
	victimBase := m13ListAgentPods(t, []string{m13VictimCell})
	ownBase := m13ListAgentPods(t, []string{m13FloodCell})

	ns := m13FloodNamespace(t, cpIP)
	creds, credErr := m13GrafanaCreds(t)
	m13WaitSourceFull(t, source)
	flog := newM13FloodLog()
	scan := &m13Scanner{log: flog, next: time.Now().Add(-logMargin)}
	job := startAttestProbe(t, probe{cell: m13FloodCell, namespace: ns, account: m13FloodAccount, variant: "good", claimCell: m13VictimCell,
		extra: []string{"--flood", "--workers", strconv.Itoa(m13FloodWorkers), "--duration", m13FloodDuration.String(),
			"--mix", m13FloodMix, "--timeout", m13FloodAttempt.String()},
		deadline: m13FloodDeadline})
	floodPod, start := m13WaitFloodPod(t, ns, job.run)
	end := start.Add(m13FloodDuration)
	t.Logf("the flood runs in %s/%s as %s from %s (source %s) against %s until %s; %s attests from %s",
		m13FloodCell, ns, floodPod, start.UTC().Format(time.RFC3339), source, m13VictimCell, end.UTC().Format(time.RFC3339), m13VictimCell, victimIP)
	alerts := m13WatchAlerts(t, creds, credErr, end)

	var victims []m13Victim
	for i := range m13Victims {
		scan.until(t, m13VictimAt(start, i))
		v, stop := m13ReplaceView(t, scan)
		if stop {
			t.Logf("victim %d: %s; the remaining deletes are skipped", i+1, v.Missing)
			victims = append(victims, v)
			break
		}
		t.Logf("victim %d, deleted at flood +%s: %s", i+1, v.Deleted.Sub(start).Round(time.Second), v)
		victims = append(victims, v)
	}
	victimEnd := m13ListAgentPods(t, []string{m13VictimCell})
	expired, expErr := m13ExpiredAgents(t, victimEnd)
	scan.until(t, end.Add(m13ScanOverlap))
	summary, found, probeErr := m13WaitFloodSummary(t, ns, floodPod, end)
	scan.read(t)
	ownEnd := m13ListAgentPods(t, []string{m13FloodCell})
	ownStates, ownErr := m13AgentStatesOf(t, m13FloodCell, "-A")
	seen := alerts.wait()
	from, to := start.Add(-logMargin), end.Add(logMargin)
	if scan.failed > 0 {
		t.Logf("%d log reads of the SPIRE server pods failed; a later read covered each gap from its last good read", scan.failed)
	}

	t.Run("victim_within_bound", func(t *testing.T) {
		for i, v := range victims {
			if v.Missing == "" {
				t.Logf("victim %d VICTIM_SECONDS=%.1f", i+1, v.Delay().Seconds())
			}
		}
		if bad := m13JudgeVictims(victims, m13Victims, bound); len(bad) > 0 {
			t.Errorf("GATE_M13_FLOOD_BOUND_SECONDS=%d of harness/versions.env:\n%s", int(bound.Seconds()), strings.Join(bad, "\n"))
		}
	})
	t.Run("victim_agents_renew", func(t *testing.T) {
		bad, notes := m13AgentRestarts(victimBase, victimEnd)
		for _, n := range notes {
			t.Logf("not judged: %s", n)
		}
		if len(bad) > 0 {
			t.Errorf("%d spire-agent containers of %s restarted under the flood: %s", len(bad), m13VictimCell, strings.Join(bad, "; "))
		}
		switch {
		case expErr != nil:
			t.Errorf("read the agent SVIDs of %s under the flood: %v", m13VictimCell, expErr)
		case len(expired) > 0:
			t.Errorf("%d agents of %s had no live SVID near the end of the flood: %s", len(expired), m13VictimCell, strings.Join(expired, "; "))
		default:
			t.Logf("each of %d agents of %s had a live SVID near the end of the flood", len(victimEnd), m13VictimCell)
		}
	})
	t.Run("flood_limited", func(t *testing.T) {
		switch {
		case !found:
			t.Errorf("the flood probe printed no summary line (error line %s)", probeErr)
		case !summary.Final:
			t.Errorf("the flood probe printed no final summary line within %s of the end of the flood, so it did not run to its end (error line %s); last: %d attempts in %d s, %s",
				m13SummaryWait, probeErr, summary.Attempts, summary.ElapsedS, m13Counts(summary.Outcomes))
		default:
			t.Logf("the flood probe made %d attempts in %d s: %s", summary.Attempts, summary.ElapsedS, m13Counts(summary.Outcomes))
		}
		plugin := m13CountBy(flog.Refused, from, to, "reason", func(l m13LogLine) bool { return l.str("source_ip") == source })
		t.Logf("plugin refusals of the source %s by reason: %s", source, m13Counts(plugin))
		suppressed := 0
		for _, l := range flog.Gate {
			if n, ok := l.Fields["suppressed"].(float64); ok && l.str("source") == source && !l.At.Before(from) && !l.At.After(to) {
				suppressed += int(n)
			}
		}
		gate := m13CountBy(flog.Gate, from, to, "reason", func(l m13LogLine) bool { return l.str("source") == source })
		t.Logf("gate lines of the source %s by reason: %s; each gate logs at most one line for each reason in 10 s, and those lines report %d suppressed refusals of any source",
			source, m13Counts(gate), suppressed)
		if bad := m13JudgeFlood(flog, source, from, to); len(bad) > 0 {
			t.Error(strings.Join(bad, "\n"))
		}
	})
	t.Run("victim_slots_free", func(t *testing.T) {
		all := m13CountBy(flog.Refused, from, to, "cell", func(l m13LogLine) bool { return l.str("reason") == "too_many_pending" })
		t.Logf("too_many_pending refusals in the flood by cell: %s", m13Counts(all))
		if bad := m13JudgeSlots(flog, m13VictimCell, from, to); len(bad) > 0 {
			t.Error(strings.Join(bad, "\n"))
		}
	})
	t.Run("own_cell_recorded", func(t *testing.T) {
		bad, notes := m13AgentRestarts(ownBase, ownEnd)
		t.Logf("spire-agent restarts of %s under the flood: %d", m13FloodCell, len(bad))
		for _, l := range append(bad, notes...) {
			t.Logf("%s", l)
		}
		if ownErr != nil {
			t.Logf("read the pods of %s: %v", m13FloodCell, ownErr)
		}
		for _, l := range m13OwnRecord(flog, m13FloodCell, ownStates, from, to) {
			t.Logf("%s", l)
		}
	})
	t.Run("alerts_seen", func(t *testing.T) {
		if alerts.skip != "" {
			t.Skipf("the alert list of Grafana cannot be read, so the alerts are not judged: %s", alerts.skip)
		}
		if seen.Polls == 0 {
			t.Skipf("no read of the alert list of Grafana worked in %d tries: %s", seen.Failed, seen.LastErr)
		}
		t.Logf("%d reads of the alert list, %d failed (last error: %s); at the first read: %s %q, %s %q", seen.Polls, seen.Failed, seen.LastErr,
			m13GateAlert, alerts.initial[m13GateAlert], m13LimitedAlert, alerts.initial[m13LimitedAlert])
		t.Logf("poc-attest-gate-refusals (%s): %s; %s", m13GateAlert, seen.states(m13GateAlert, start),
			seen.attribution(m13GateAlert, alerts.initial[m13GateAlert], start))
		t.Logf("poc-source-limited (%s, hold 5m): %s; %s", m13LimitedAlert, seen.states(m13LimitedAlert, start),
			seen.attribution(m13LimitedAlert, alerts.initial[m13LimitedAlert], start))
		if _, ok := seen.First[m13GateAlert]["alerting"]; !ok {
			t.Errorf("poc-attest-gate-refusals (%s) did not fire for %s by %s after the end of the flood", m13GateAlert, spireCluster, m13AlertGrace)
		}
	})
}

// m13FloodBound returns GATE_M13_FLOOD_BOUND_SECONDS of harness/versions.env.
func m13FloodBound(t *testing.T) time.Duration {
	t.Helper()
	v := m12EnvValue(t, "../../harness/versions.env", "GATE_M13_FLOOD_BOUND_SECONDS")
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		t.Fatalf("harness/versions.env sets GATE_M13_FLOOD_BOUND_SECONDS=%q, want a positive number of seconds", v)
	}
	bound := time.Duration(n) * time.Second
	if bound >= m13VictimWait {
		t.Fatalf("GATE_M13_FLOOD_BOUND_SECONDS=%d is not under the wait of %s for each victim", n, m13VictimWait)
	}
	return bound
}

// m13FloodNamespace makes the flood namespace in dev-cell-2: the account m13-flood that may request its own tokens, the trust bundle of
// the cell, default deny, and egress only to the SPIRE node port of dev-cp and to the API server of the cell.
func m13FloodNamespace(t *testing.T, cpIP string) string {
	t.Helper()
	ns := m13Namespace(t, m13FloodCell)
	rbac := fmt.Sprintf(`apiVersion: v1
kind: ServiceAccount
metadata: {name: %[1]s, namespace: %[2]s}
automountServiceAccountToken: false
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: %[1]s, namespace: %[2]s}
rules:
  - {apiGroups: [""], resources: [serviceaccounts/token], resourceNames: [%[1]s], verbs: [create]}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: %[1]s, namespace: %[2]s}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: %[1]s}
subjects:
  - {kind: ServiceAccount, name: %[1]s, namespace: %[2]s}
`, m13FloodAccount, ns)
	if _, err := kubectl(t, m13FloodCell, rbac, "create", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	copyTrustBundle(t, m13FloodCell, ns)
	svc, err := kubectl(t, m13FloodCell, "", "-n", "default", "get", "service", "kubernetes", "-o", `jsonpath={.spec.clusterIP} {.spec.ports[0].port}`)
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(svc)
	svcPort := 0
	if len(fields) == 2 {
		svcPort, _ = strconv.Atoi(fields[1])
	}
	if svcPort == 0 {
		t.Fatalf("the Service kubernetes of %s has the address and port %q", m13FloodCell, svc)
	}
	raw, err := kubectl(t, m13FloodCell, "", "-n", "default", "get", "endpointslices", "-l", "kubernetes.io/service-name=kubernetes", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	peers, port, err := parseM13APIPeers(raw)
	if err != nil {
		t.Fatal(err)
	}
	allowEgress(t, m13FloodCell, ns, m13FloodPolicy, m13FloodEgress(cpIP, spireNodePort, fields[0], svcPort, peers, port)...)
	t.Logf("the namespace %s of %s allows egress only to %s:%d, %s:%d and %v on %d", ns, m13FloodCell, cpIP, spireNodePort, fields[0], svcPort, peers, port)
	return ns
}

// m13WaitSourceFull waits until each spire-server container of dev-cp has run for m13RefillWait and the servers have logged no refusal of
// the source for m13RefillWait, so that its failure bucket is full when the flood starts and the first burst of the flood reaches the
// in-flight cap.
func m13WaitSourceFull(t *testing.T, source string) {
	t.Helper()
	deadline := time.Now().Add(m13RefillMax)
	for {
		s := &m13Scanner{log: newM13FloodLog(), next: time.Now().Add(-m13RefillWait)}
		s.read(t)
		last := m13LastRefusal(s.log.Refused, source)
		started, startErr := m13ServerStarted(t)
		if startErr != nil {
			t.Logf("read the start of the spire-server containers: %v", startErr)
		}
		if started.After(last) && time.Since(started) < m13RefillWait {
			last = started
		}
		if s.failed == 0 && startErr == nil && (last.IsZero() || time.Since(last) >= m13RefillWait) {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the SPIRE servers refused the source %s, or a spire-server container started, within %s of each read for %s (last at %s), so its failure bucket may not be full. Run: mise run gate:m13:repair",
				source, m13RefillWait, m13RefillMax, last.UTC().Format(time.RFC3339))
		}
		wait := 5 * time.Second
		if !last.IsZero() {
			wait = max(time.Until(last.Add(m13RefillWait)), time.Second)
			t.Logf("the last refusal of the source %s or spire-server start was at %s; waiting %s until its failure bucket is full", source, last.UTC().Format(time.RFC3339), wait.Round(time.Second))
		}
		time.Sleep(wait)
	}
}

// m13ServerStarted returns the latest start of the running spire-server containers of dev-cp. A container that does not run counts as
// started now.
func m13ServerStarted(t *testing.T) (time.Time, error) {
	t.Helper()
	out, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "pods", "-l", m13ServerLabel, "-o", "json")
	if err != nil {
		return time.Time{}, err
	}
	var list struct {
		Items []struct {
			Status struct {
				ContainerStatuses []struct {
					Name  string `json:"name"`
					State struct {
						Running *struct {
							StartedAt string `json:"startedAt"`
						} `json:"running"`
					} `json:"state"`
				} `json:"containerStatuses"`
			} `json:"status"`
		} `json:"items"`
	}
	if err := json.Unmarshal([]byte(out), &list); err != nil {
		return time.Time{}, fmt.Errorf("decode the SPIRE server pods of %s: %w", spireCluster, err)
	}
	var latest time.Time
	for _, it := range list.Items {
		for _, c := range it.Status.ContainerStatuses {
			if c.Name != m13ServerContainer {
				continue
			}
			at := time.Now()
			if c.State.Running != nil {
				if at, err = time.Parse(time.RFC3339, c.State.Running.StartedAt); err != nil {
					return time.Time{}, fmt.Errorf("the spire-server container has the startedAt %q: %w", c.State.Running.StartedAt, err)
				}
			}
			if at.After(latest) {
				latest = at
			}
		}
	}
	return latest, nil
}

// m13WaitFloodPod waits until the pod of the flood Job runs, and returns its name and the start of its container.
func m13WaitFloodPod(t *testing.T, ns, run string) (string, time.Time) {
	t.Helper()
	var name string
	var start time.Time
	waitFor(t, "the flood pod in "+m13FloodCell+"/"+ns+" running", podTimeout, func() (bool, string) {
		out, err := kubectl(t, m13FloodCell, "", "-n", ns, "get", "pods", "-l", probeLabel+"="+run, "-o", "json")
		if err != nil {
			return false, err.Error()
		}
		var list struct {
			Items []struct {
				Metadata struct {
					Name string `json:"name"`
				} `json:"metadata"`
				Status struct {
					Phase             string `json:"phase"`
					ContainerStatuses []struct {
						State struct {
							Running *struct {
								StartedAt string `json:"startedAt"`
							} `json:"running"`
						} `json:"state"`
					} `json:"containerStatuses"`
				} `json:"status"`
			} `json:"items"`
		}
		if err := json.Unmarshal([]byte(out), &list); err != nil {
			return false, err.Error()
		}
		if len(list.Items) != 1 {
			return false, fmt.Sprintf("%d pods", len(list.Items))
		}
		p := list.Items[0]
		name = p.Metadata.Name
		switch p.Status.Phase {
		case "Succeeded", "Failed":
			logs, _ := kubectl(t, m13FloodCell, "", "-n", ns, "logs", name)
			t.Fatalf("the flood pod %s ended %s before the test read it: %s", name, p.Status.Phase, lastLines(logs, 5))
		}
		if len(p.Status.ContainerStatuses) != 1 || p.Status.ContainerStatuses[0].State.Running == nil {
			return false, "phase " + p.Status.Phase
		}
		start, err = time.Parse(time.RFC3339, p.Status.ContainerStatuses[0].State.Running.StartedAt)
		return err == nil, fmt.Sprintf("startedAt: %v", err)
	})
	return name, start
}

// m13WaitFloodSummary reads the log of the flood pod until it holds the final summary line, or until m13SummaryWait after the end of the
// flood. It returns the last summary line, whether there was one, and the error line of the probe.
func m13WaitFloodSummary(t *testing.T, ns, pod string, end time.Time) (m13FloodSummary, bool, string) {
	t.Helper()
	var s m13FloodSummary
	var found bool
	var probeErr string
	for {
		out, err := kubectl(t, m13FloodCell, "", "-n", ns, "logs", pod, "-c", "attestprobe")
		if err != nil {
			t.Logf("read the log of the flood pod %s: %v", pod, err)
		} else if s, found, probeErr = parseM13FloodSummary(out); found && s.Final {
			return s, found, probeErr
		}
		if time.Now().After(end.Add(m13SummaryWait)) {
			return s, found, probeErr
		}
		time.Sleep(5 * time.Second)
	}
}

// m13Scanner reads the logs of the containers spire-server and attest-gate of each SPIRE server pod of dev-cp into a flood log. Each read
// starts m13ScanOverlap before the start of the last good read, so log rotation in a long flood loses no line of a read.
type m13Scanner struct {
	log    *m13FloodLog
	next   time.Time
	failed int
}

func (s *m13Scanner) read(t *testing.T) {
	t.Helper()
	began := time.Now()
	pods, err := m13ServerPods(t)
	if err != nil {
		s.failed++
		t.Logf("list the SPIRE server pods to read their logs: %v", err)
		return
	}
	names := make([]string, 0, len(pods))
	for n := range pods {
		names = append(names, n)
	}
	slices.Sort(names)
	ok := true
	for _, name := range names {
		for _, c := range []string{"spire-server", m13GateContainer} {
			out, err := kubectl(t, spireCluster, "", m13ExecTimeout, "-n", spireNamespace, "logs", name, "-c", c, "--timestamps",
				"--since-time="+s.next.UTC().Format(time.RFC3339))
			if err != nil {
				ok = false
				s.failed++
				t.Logf("read the log of %s/%s: %v", name, c, err)
				continue
			}
			s.log.add(name+"/"+c, out)
		}
	}
	if ok {
		s.next = began.Add(-m13ScanOverlap)
	}
}

// until reads the logs each m13ScanEvery until at, and once more at at.
func (s *m13Scanner) until(t *testing.T, at time.Time) {
	t.Helper()
	for {
		left := time.Until(at)
		if left <= 0 {
			return
		}
		time.Sleep(min(left, m13ScanEvery))
		s.read(t)
	}
}

// m13AgentStatesOf returns the pods of a cluster that kubectl get pods selects with args, with the starts of their spire-agent containers.
func m13AgentStatesOf(t *testing.T, cluster string, args ...string) ([]m13AgentState, error) {
	t.Helper()
	out, err := kubectl(t, cluster, "", append(append([]string{"get", "pods"}, args...), "-o", "json")...)
	if err != nil {
		return nil, err
	}
	return parseM13AgentStates(out)
}

// m13ViewReady fails the test unless the Deployment mesh-view of dev-cell-1 is available.
func m13ViewReady(t *testing.T) {
	t.Helper()
	if out, err := kubectl(t, m13VictimCell, "", "-n", m13ViewNamespace, "rollout", "status", "deployment/mesh-view", m13ViewReadyWait); err != nil {
		t.Fatalf("the Deployment mesh-view of %s is not available before the flood: %v %s. Read: mise run harness:status", m13VictimCell, err, out)
	}
}

// m13ViewRecover waits until the Deployment mesh-view of dev-cell-1 is available again after the deletes of its pod.
func m13ViewRecover(t *testing.T) {
	t.Helper()
	if out, err := kubectl(t, m13VictimCell, "", "-n", m13ViewNamespace, "rollout", "status", "deployment/mesh-view", m13ViewReadyWait); err != nil {
		t.Errorf("the Deployment mesh-view of %s is not available after the test: %v %s. Read: mise run harness:status", m13VictimCell, err, out)
		return
	}
	t.Logf("the Deployment mesh-view of %s is available", m13VictimCell)
}

// m13ReplaceView deletes the mesh-view pod of dev-cell-1, and measures the pod that the Deployment makes in its place, from the first start
// of its spire-agent container to the plugin line attested with its pod UID. It waits up to m13VictimWait after the delete, and returns a
// victim with Missing set when the wait ends first. It returns stop when the cell holds no single live mesh-view pod to delete.
func m13ReplaceView(t *testing.T, scan *m13Scanner) (m13Victim, bool) {
	t.Helper()
	before, err := m13AgentStatesOf(t, m13VictimCell, "-n", m13ViewNamespace, "-l", m13ViewLabel)
	if err != nil {
		t.Fatalf("list the mesh-view pods of %s: %v", m13VictimCell, err)
	}
	known := map[string]bool{}
	var live []string
	for _, p := range before {
		known[p.UID] = true
		if !p.Deleting {
			live = append(live, p.Name)
		}
	}
	if len(live) != 1 {
		return m13Victim{Deleted: time.Now(), Missing: fmt.Sprintf("%s/%s holds the mesh-view pods %v that do not terminate, want one",
			m13VictimCell, m13ViewNamespace, live)}, true
	}
	v := m13Victim{Deleted: time.Now()}
	if _, err := kubectl(t, m13VictimCell, "", "-n", m13ViewNamespace, "delete", "pod", live[0], "--wait=false"); err != nil {
		t.Fatalf("delete the mesh-view pod %s of %s: %v", live[0], m13VictimCell, err)
	}
	deadline := v.Deleted.Add(m13VictimWait)
	for {
		states, err := m13AgentStatesOf(t, m13VictimCell, "-n", m13ViewNamespace, "-l", m13ViewLabel)
		if err != nil {
			t.Logf("list the mesh-view pods of %s: %v", m13VictimCell, err)
		}
		for _, p := range states {
			if known[p.UID] || p.Deleting || (v.UID != "" && p.UID != v.UID) {
				continue
			}
			v.Pod, v.UID, v.Restarts = p.Name, p.UID, p.Restarts
			if fs := p.firstStart(); !fs.IsZero() && (v.Start.IsZero() || fs.Before(v.Start)) {
				v.Start = fs
			}
		}
		if v.UID != "" {
			scan.read(t)
			if at, ok := scan.log.attestedAt(m13VictimCell, v.UID); ok && !v.Start.IsZero() {
				v.Attested = at
				return v, false
			}
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(m13VictimPoll)
	}
	switch {
	case v.UID == "":
		v.Missing = fmt.Sprintf("no new mesh-view pod within %s of the delete of %s", m13VictimWait, live[0])
	case v.Start.IsZero():
		v.Missing = fmt.Sprintf("its spire-agent container did not start within %s of the delete", m13VictimWait)
	default:
		v.Missing = fmt.Sprintf("no plugin line attested with its pod UID within %s of the delete (spire-agent started %s, %d restarts)",
			m13VictimWait, v.Start.UTC().Format("15:04:05"), v.Restarts)
	}
	return v, false
}

// m13ExpiredAgents returns each pod whose agent has no live SVID in the agent list of a Ready SPIRE server pod of dev-cp. A failed read is
// tried three times.
func m13ExpiredAgents(t *testing.T, pods []m9Pod) ([]string, error) {
	t.Helper()
	var exp map[string]time.Time
	var err error
	for try := range 3 {
		if try > 0 {
			time.Sleep(5 * time.Second)
		}
		var server string
		if server, err = m13ReadyServer(t); err != nil {
			continue
		}
		if exp, err = m13AgentExpiries(t, server, pods); err == nil {
			break
		}
	}
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []string
	for _, p := range pods {
		switch e, ok := exp[p.Key()]; {
		case !ok:
			out = append(out, p.Key()+": no agent listed")
		case !e.After(now):
			out = append(out, fmt.Sprintf("%s: expired at %s", p.Key(), e.UTC().Format(time.RFC3339)))
		}
	}
	return out, nil
}

// m13GrafanaCreds returns the Grafana credentials of the M15 alert tests, from Secret grafana-admin of management, or an error when
// the harness has no Grafana or the Secret cannot be read.
func m13GrafanaCreds(t *testing.T) (string, error) {
	t.Helper()
	if _, err := kubectl(t, mgmtCluster, "", "-n", obsNamespace, "get", "pod", lgtmPod, "-o", "name"); err != nil {
		return "", fmt.Errorf("no harness answers (pod %s in %s of %s): %v", lgtmPod, obsNamespace, mgmtCluster, err)
	}
	out, err := kubectl(t, mgmtCluster, "", "-n", obsNamespace, "get", "secret", "grafana-admin", "-o", "jsonpath={.data.password}")
	if err != nil {
		return "", fmt.Errorf("read Secret grafana-admin of %s: %v", mgmtCluster, err)
	}
	pw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil || len(pw) == 0 {
		return "", errors.New("Secret grafana-admin of " + mgmtCluster + " holds no valid password key")
	}
	return "admin:" + string(pw), nil
}

// m13AlertWatch reads the alert list of Grafana each m13AlertEvery in the background, as TestM15AlertRulesFireAndClear reads it. It stops
// m13AlertGrace after the end of the flood, or after the end once both rules fire. initial holds the state of each
// rule at the first good read.
type m13AlertWatch struct {
	seen       *m13AlertSeen
	initial    map[string]string
	skip       string
	stop, done chan struct{}
	once       sync.Once
}

func m13WatchAlerts(t *testing.T, creds string, credErr error, end time.Time) *m13AlertWatch {
	t.Helper()
	w := &m13AlertWatch{seen: newM13AlertSeen(), stop: make(chan struct{}), done: make(chan struct{})}
	if credErr != nil {
		w.skip = credErr.Error()
		close(w.done)
		return w
	}
	go func() {
		defer close(w.done)
		for {
			code, body, err := m15Call(creds, "GET", "/api/prometheus/grafana/api/v1/alerts", "")
			now := time.Now()
			var alerts []m13Alert
			if err == nil && code != 200 {
				err = fmt.Errorf("HTTP %d: %.200s", code, body)
			}
			if err == nil {
				alerts, err = parseM13Alerts(body)
			}
			if err != nil {
				w.seen.Failed++
				w.seen.LastErr = err.Error()
			} else {
				if w.initial == nil {
					w.initial = map[string]string{m13GateAlert: m13AlertState(alerts, m13GateAlert, spireCluster),
						m13LimitedAlert: m13AlertState(alerts, m13LimitedAlert, spireCluster)}
				}
				w.seen.note(now, alerts, spireCluster, m13GateAlert, m13LimitedAlert)
			}
			_, gate := w.seen.First[m13GateAlert]["alerting"]
			_, limited := w.seen.First[m13LimitedAlert]["alerting"]
			if now.After(end.Add(m13AlertGrace)) || (gate && limited && now.After(end)) {
				return
			}
			select {
			case <-w.stop:
				return
			case <-time.After(m13AlertEvery):
			}
		}
	}()
	t.Cleanup(w.halt)
	return w
}

func (w *m13AlertWatch) halt() {
	w.once.Do(func() { close(w.stop) })
	<-w.done
}

// wait waits until the watch stops on its own and returns what it saw.
func (w *m13AlertWatch) wait() *m13AlertSeen {
	<-w.done
	return w.seen
}
