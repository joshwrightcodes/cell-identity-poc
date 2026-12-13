//go:build e2e

package e2e

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cmdrun"
)

const (
	// m13RestartRun bounds cell:restart of the SPIRE servers: SPIRE_RESTART_WAIT of 300 s for each of two pods, and the deletes.
	m13RestartRun = 15 * time.Minute
	// m13KeptWait bounds the wait after cell:restart for a source_limited refusal of the source by each restarted server.
	m13KeptWait      = 2 * time.Minute
	m13FileEvery     = 2 * time.Second
	m13DatastoreName = "spire-datastore-0"
	m13RecoverBound  = 2 * time.Minute
	m13AttestAfter   = time.Minute
	// m13OutageMax bounds the samples of TestM13DatastoreRestart after the delete.
	m13OutageMax = 6 * time.Minute
	// m13RotateRun bounds spire:rotate-datastore-password: two restarts of up to 300 s each, and its checks.
	m13RotateRun    = 15 * time.Minute
	m13CheckRun     = 3 * time.Minute
	m13RotationFile = "m13-rotation"
	m13SecretRead   = time.Minute
)

// TestM13LimitsSurviveRestart drains the failure budget of the dev-cell-2 source on both SPIRE servers of dev-cp with a keeper in dev-cell-2
// that keeps it drained, and restarts the servers one at a time with cell:restart while the keeper runs. Each restarted server must load
// the limits file with the source, and must refuse the source with source_limited after fewer charged refusals than a full bucket, as many
// as the persisted bucket and its refill allow (gate check 4). The live plugin settings must equal the render.
func TestM13LimitsSurviveRestart(t *testing.T) {
	needAttestprobeImage(t)
	m13NeedServerPair(t)
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	source := clusterFacts(t, m13FloodCell).NodeIP
	cpIP := clusterFacts(t, spireCluster).NodeIP
	if source == "" || source == cpIP {
		t.Fatalf("the source %q (node of %s) must differ from the node address %q of %s", source, m13FloodCell, cpIP, spireCluster)
	}
	t.Logf("the test judges per_source_failures = %d and per_source_refill = %s; the live config of %s has %s", m13Failures, m13Refill, spireCluster, m13LiveBudget(t))
	files, filesErr := m13VolumeFiles(t)
	if filesErr != nil {
		t.Logf("the limits files cannot be read: %v", filesErr)
	}
	t.Cleanup(func() { m13LeaveRefilled(t, source) })
	m13WaitSourceReady(t, &m13PodScanner{log: newM13PodLog(), next: time.Now().Add(-m13RefillWait - logMargin)}, source, 0)
	before, err := m13ServerPods(t)
	if err != nil {
		t.Fatal(err)
	}

	ns := m13FloodNamespace(t, cpIP)
	keeper := startAttestProbe(t, probe{cell: m13FloodCell, namespace: ns, account: m13FloodAccount, variant: "good",
		extra:    []string{"--repeat", strconv.Itoa(m13KeepTries), "--every", m13KeepEvery.String(), "--timeout", m13LimitAttempt.String()},
		deadline: m13KeepDeadline})
	keepPod := m13WaitJobPod(t, m13FloodCell, ns, keeper.run, false)
	t.Logf("the keeper runs in %s/%s as %s (unregistered account %s) from the source %s", m13FloodCell, ns, keepPod.Name, m13FloodAccount, source)
	m13WaitKeeperDrained(t, ns, keepPod.Name)
	for _, pod := range m13ServerPair {
		if f, ok := files[pod]; ok {
			s, err := m13ReadFile(t, pod, f, source)
			t.Logf("before the restart: %s (%v)", s, err)
		}
	}

	sampler := m13SampleFiles(t, files, source)
	down := m13WatchServerDown(t)
	restartAt := time.Now()
	res, err := cmdrun.Run(m13RestartRun, "../..", []string{"CELL=" + spireCluster, "RESTART_SCOPE=server"}, "mise", "run", "cell:restart")
	for _, l := range m13ScriptLog(res.Stderr) {
		t.Logf("cell:restart: %s", l)
	}
	if err != nil || res.Code != 0 {
		t.Fatalf("CELL=%s RESTART_SCOPE=server mise run cell:restart exited %d after %s (%v): %s", spireCluster, res.Code,
			time.Since(restartAt).Round(time.Second), err, lastLines(res.Stderr, 5))
	}
	t.Logf("cell:restart restarted both servers in %s", time.Since(restartAt).Round(time.Second))
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	after, err := m13ServerPods(t)
	if err != nil {
		t.Fatal(err)
	}
	for _, pod := range m13ServerPair {
		if after[pod].UID == before[pod].UID {
			t.Fatalf("cell:restart did not replace %s (UID %s)", pod, before[pod].UID)
		}
	}
	scan := &m13PodScanner{log: newM13PodLog(), next: restartAt.Add(-10 * time.Minute)}
	m13WaitKept(t, scan, source)
	if tries, err := m13JobAttempts(t, m13FloodCell, ns, keepPod.Name, m13KeepEvery); err != nil {
		t.Logf("read the log of the keeper: %v", err)
	} else {
		t.Logf("the keeper made %d tries: %s", len(tries), m13Counts(m13TryReasons(tries)))
	}
	m13StopJob(t, m13FloodCell, ns, keeper.run)
	samples, sampleFailed, sampleErr := sampler.result()
	down.report(t, "the restart of the servers")
	if scan.failed > 0 {
		t.Logf("%d log reads of the restarted SPIRE server pods failed; a later read covered each gap from its last good read", scan.failed)
	}

	t.Run("limits_loaded", func(t *testing.T) {
		if filesErr != nil {
			t.Errorf("the limits files cannot be read, so the source in them cannot be shown: %v", filesErr)
		}
		if sampleFailed > 0 {
			t.Logf("%d reads of the limits files in the restart failed, the last: %s", sampleFailed, sampleErr)
		}
		for _, pod := range m13ServerPair {
			load, ok := m13LoadLine(scan.log, pod)
			if !ok {
				t.Errorf("%s (UID %s) logged no %q line after its restart, so its plugin loaded no limits file", pod, after[pod].UID, m13LoadedMsg)
				continue
			}
			n, nok := m13LoadedSources(load)
			p, pok := m13Persisted(samples, pod, load.At)
			t.Logf("%s: %s", pod, load)
			switch {
			case !nok || n < 1:
				t.Errorf("%s loaded %v sources, want at least the source %s", pod, load.Fields["sources"], source)
			case !pok:
				t.Errorf("no read of the limits file of %s shows a write at or before its load at %s", pod, load.At.UTC().Format("15:04:05.000"))
			case !p.Found:
				t.Errorf("the limits file that %s loaded holds no entry of the source %s: %s", pod, source, p)
			default:
				t.Logf("the file that it loaded: %s", p)
			}
		}
	})
	t.Run("limits_kept", func(t *testing.T) {
		for _, pod := range m13ServerPair {
			var persisted *m13LimitsEntry
			if load, ok := m13LoadLine(scan.log, pod); ok {
				if p, ok := m13Persisted(samples, pod, load.At); ok && p.Found {
					e := p.Entry
					persisted = &e
				}
			}
			if persisted == nil {
				t.Logf("%s: no persisted entry of the source was read, so only the bound of a full bucket applies", pod)
			}
			desc, bad := m13JudgeKept(m13PodRefusals(scan.log, pod, source), pod, persisted, m13Failures, m13Refill, m13KeptSlack)
			t.Log(desc)
			if len(bad) > 0 {
				t.Errorf("gate check 4:\n%s", strings.Join(bad, "\n"))
			}
		}
	})
	t.Run("config_kept", func(t *testing.T) {
		live, err := m13PluginData(m13LiveConf(t))
		if err != nil {
			t.Fatalf("the live config of %s: %v", spireCluster, err)
		}
		conf, sum, err := m13BundleServer(m8Objects(t, m8Hydrated(t, spireCluster, "spire-server")))
		if err != nil {
			t.Fatal(err)
		}
		want, err := m13PluginData(conf)
		if err != nil {
			t.Fatalf("the render of %s: %v", spireCluster, err)
		}
		var limits []string
		for _, k := range []string{"per_cell_inflight", "per_cell_rate", "per_cell_burst", "per_source_inflight", "per_source_failures",
			"per_source_refill", "require_source", "limits_file", "max_sources"} {
			limits = append(limits, k+" = "+live[k])
		}
		t.Logf("the live limits: %s", strings.Join(limits, ", "))
		if diff := m13PluginDiff(live, want); len(diff) > 0 {
			t.Errorf("the live settings of the cluster_jwt plugin differ from the render in build/%s/bundles/spire-server:\n%s", spireCluster, strings.Join(diff, "\n"))
		}
		for _, pod := range m13ServerPair {
			got, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "pod", pod, "-o", `jsonpath={.metadata.annotations.cell\.poc\.internal/config-checksum}`)
			if err != nil || strings.TrimSpace(got) != sum {
				t.Errorf("%s started with the config checksum %q (%v), and the render has %q", pod, strings.TrimSpace(got), err, sum)
			}
		}
	})
}

// TestM13DatastoreRestart deletes spire-datastore-0 of dev-cp while a probe in dev-cell-1 attests each 2 s, and samples the agents of both
// cells and of dev-cp through a Ready server each 5 s until one agent lifetime after both servers are Ready again. Both servers must be
// Ready again within 2 minutes of the delete with no restart of a spire-server container, each agent must hold a live SVID throughout and
// renew after the datastore is back, no spire-agent container may restart (verify row 7), and the probe must issue within 60 s of the
// datastore Ready.
func TestM13DatastoreRestart(t *testing.T) {
	needAttestprobeImage(t)
	m13NeedServerPair(t)
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	ds := m13WaitDatastoreReady(t)
	ttl := m13AgentTTL(t)
	clusters := m13AgentClusters(t)
	server, err := m13ReadyServer(t)
	if err != nil {
		t.Fatal(err)
	}
	m13WaitAgentsLive(t, server, m13ListAgentPods(t, clusters), m13AgentsLiveWait)
	probe := m13Probe(t, m13ProbeCell, m13ProbeCount, m13ProbeEvery)
	m13WaitProbeBaseline(t, probe)
	base := m13ListAgentPods(t, clusters)
	cpBase, err := m9ListPods(t, spireCluster)
	if err != nil {
		t.Fatalf("list the pods of %s: %v", spireCluster, err)
	}
	series := map[string][]time.Time{}
	samples, failed := 0, 0
	sample := func() error {
		samples++
		server, err := m13ReadyServer(t)
		if err == nil {
			var exp map[string]time.Time
			if exp, err = m13AgentExpiries(t, server, base); err == nil {
				for k, e := range exp {
					series[k] = append(series[k], e)
				}
			}
		}
		if err != nil {
			failed++
		}
		return err
	}
	waitFor(t, "a read of the agents before the delete", m13BaselineRead, func() (bool, string) {
		if err := sample(); err != nil {
			return false, err.Error()
		}
		return true, ""
	})
	samples, failed = 0, 0

	down := m13WatchServerDown(t)
	deleted := time.Now()
	if _, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "delete", "pod", m13DatastoreName, "--wait=false"); err != nil {
		t.Fatalf("delete the pod %s: %v", m13DatastoreName, err)
	}
	t.Logf("deleted %s (UID %s) at %s", m13DatastoreName, ds.UID, deleted.UTC().Format(time.RFC3339))
	since := func() string { return time.Since(deleted).Round(time.Second).String() }
	var dsSeen, recovered time.Time
	var dsNew m13DatastoreState
	ready := map[string]bool{}
	for _, n := range m13ServerPair {
		ready[n] = true
	}
	for next := deleted.Add(m13SampleEvery); ; next = next.Add(m13SampleEvery) {
		time.Sleep(time.Until(next))
		if err := sample(); err != nil {
			t.Logf("the sample of the agents at +%s failed: %v", since(), err)
		}
		if s, err := m13DatastoreNow(t); err == nil && dsSeen.IsZero() && s.UID != ds.UID && s.Ready {
			dsSeen, dsNew = time.Now(), s
			t.Logf("%s is Ready again at +%s (UID %s, Ready since %s by the cluster clock)", m13DatastoreName, since(), s.UID, s.ReadySince.UTC().Format(time.RFC3339))
		}
		if pods, err := m13ServerPods(t); err == nil {
			both := true
			for _, n := range m13ServerPair {
				if r := pods[n].Ready; r != ready[n] {
					ready[n] = r
					t.Logf("%s Ready %t at +%s (UID %s)", n, r, since(), pods[n].UID)
				}
				both = both && pods[n].Ready
			}
			if both && !dsSeen.IsZero() && recovered.IsZero() {
				recovered = time.Now()
				t.Logf("both servers are Ready at +%s", since())
			}
		}
		if (!recovered.IsZero() && time.Since(recovered) >= ttl+m13PromoteLag) || time.Since(deleted) >= m13OutageMax {
			break
		}
	}
	windowEnd := time.Now().Add(-m13PromoteLag)
	if !recovered.IsZero() {
		windowEnd = recovered.Add(ttl)
	}
	down.report(t, "the restart of the datastore")
	endPods := m13ListAgentPods(t, clusters)
	cpEnd, err := m9ListPods(t, spireCluster)
	if err != nil {
		t.Fatalf("list the pods of %s: %v", spireCluster, err)
	}
	attempts, err := probe.attempts(t)
	if err != nil {
		t.Fatalf("read the probe log: %v", err)
	}
	t.Logf("from the delete to %s the probe got: %s", windowEnd.UTC().Format(time.RFC3339), m13Outcomes(attempts, deleted, windowEnd))

	t.Run("servers_recover", func(t *testing.T) {
		replaced, restarted := m13ContainerRestarts(cpBase, cpEnd, spireNamespace, m13ServerPair)
		for _, c := range slices.Sorted(maps.Keys(restarted)) {
			if c != "spire-server" {
				t.Logf("recorded, no pass condition: %s", strings.Join(restarted[c], "; "))
			}
		}
		switch {
		case dsSeen.IsZero():
			t.Errorf("%s was not Ready again within %s of the delete", m13DatastoreName, m13OutageMax)
		case recovered.IsZero():
			t.Errorf("the servers were not both Ready after the datastore within %s of the delete", m13OutageMax)
		case recovered.Sub(deleted) > m13RecoverBound:
			t.Errorf("both servers were Ready again %s after the delete, over %s", recovered.Sub(deleted).Round(time.Second), m13RecoverBound)
		default:
			t.Logf("the datastore was Ready again %s after the delete, and both servers %s after it", dsSeen.Sub(deleted).Round(time.Second), recovered.Sub(deleted).Round(time.Second))
		}
		if len(replaced) > 0 {
			t.Errorf("the server pods did not stay: %s", strings.Join(replaced, "; "))
		}
		if l := restarted["spire-server"]; len(l) > 0 {
			t.Errorf("spire-server containers restarted in the outage, so the liveness probe did not tolerate it: %s", strings.Join(l, "; "))
		}
	})
	t.Run("agents_renew", func(t *testing.T) {
		renewed := dsNew.ReadySince
		if dsSeen.IsZero() {
			renewed = windowEnd
		}
		r := m13JudgeLive(base, endPods, series, ttl, deleted, windowEnd, renewed, m13TTLSlack)
		for _, k := range r.NotJudged {
			t.Logf("not judged: pod %s is gone or was replaced", k)
		}
		t.Logf("the longest time with no new agent SVID from the delete was %s, for %s; %d of %d agents not judged; %d of %d samples failed",
			r.Worst.Round(time.Second), r.WorstKey, len(r.NotJudged), len(base), failed, samples)
		if len(r.Lapsed) > 0 {
			t.Errorf("%d of %d agents had no live SVID for a time: %s", len(r.Lapsed), len(base), strings.Join(r.Lapsed, "; "))
		}
		if len(r.NoRenew) > 0 {
			t.Errorf("%d of %d agents got no SVID issued after the datastore was Ready again: %s", len(r.NoRenew), len(base), strings.Join(r.NoRenew, "; "))
		}
		if len(r.NotJudged) > m13MaxNotJudged {
			t.Errorf("%d agent pods were gone or replaced, over %d, so agents_renew cannot judge the outage", len(r.NotJudged), m13MaxNotJudged)
		}
	})
	t.Run("no_agent_restarts", func(t *testing.T) {
		bad, notes := m13AgentRestarts(base, endPods)
		for _, n := range notes {
			t.Logf("not judged: %s", n)
		}
		if len(bad) > 0 {
			t.Errorf("verify row 7: %d spire-agent containers restarted after the restart of %s: %s", len(bad), m13DatastoreName, strings.Join(bad, "; "))
		}
	})
	t.Run("attest_after", func(t *testing.T) {
		if dsSeen.IsZero() {
			t.Fatalf("%s was not Ready again, so there is no time to count from", m13DatastoreName)
		}
		a, ok := m13FirstIssued(attempts, dsNew.ReadySince)
		if !ok {
			t.Fatalf("the probe issued no SVID after %s was Ready at %s: %s", m13DatastoreName, dsNew.ReadySince.UTC().Format(time.RFC3339),
				m13Outcomes(attempts, dsNew.ReadySince, time.Now().Add(time.Hour)))
		}
		took := a.End.Sub(dsNew.ReadySince)
		t.Logf("the probe first issued %s after %s was Ready: %s", took.Round(100*time.Millisecond), m13DatastoreName, a)
		if took > m13AttestAfter {
			t.Errorf("the first SVID of the probe came %s after %s was Ready, over %s", took.Round(100*time.Millisecond), m13DatastoreName, m13AttestAfter)
		}
	})
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
}

// TestM13DatastorePasswordRotation runs spire:rotate-datastore-password while a probe in dev-cell-1 attests each 2 s. The rotation must
// finish with both servers restarted on the new password, the old password refused by its own check and no record left, with no spire-agent
// restart. The failed probe attempts in the rotation are recorded (verify row 11). The test reads Secret spire-datastore only as key names
// and a resource version, and never signs in.
func TestM13DatastorePasswordRotation(t *testing.T) {
	needAttestprobeImage(t)
	m13NeedServerPair(t)
	record := m10GateFile(m13RotationFile)
	if _, err := os.Stat(record); err == nil {
		t.Fatal("build/gate/m13-rotation exists, so an earlier rotation of the datastore password did not finish. Run: mise run gate:m13:repair")
	}
	m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	m13WaitDatastoreReady(t)
	secretBefore, err := m13ReadSecretMeta(t)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(secretBefore.Keys, []string{"password"}) {
		t.Fatalf("Secret spire-datastore of %s has the keys %v, want only password", spireCluster, secretBefore.Keys)
	}
	clusters := m13AgentClusters(t)
	server, err := m13ReadyServer(t)
	if err != nil {
		t.Fatal(err)
	}
	m13WaitAgentsLive(t, server, m13ListAgentPods(t, clusters), m13AgentsLiveWait)
	probe := m13Probe(t, m13ProbeCell, m13ProbeCount, m13ProbeEvery)
	m13WaitProbeBaseline(t, probe)
	base := m13ListAgentPods(t, clusters)
	before, err := m13ServerPods(t)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := os.Stat(record); err == nil {
			t.Errorf("the rotation stopped halfway and left build/gate/m13-rotation, so the role, Secret spire-datastore and the servers can disagree. Run: mise run gate:m13:repair")
		}
	})

	env := []string{"CELL=" + spireCluster}
	down := m13WatchServerDown(t)
	start := time.Now()
	res, runErr := cmdrun.Run(m13RotateRun, "../..", env, "mise", "run", "spire:rotate-datastore-password")
	end := time.Now()
	down.report(t, "the rotation")
	for _, l := range m13ScriptLog(res.Stderr) {
		t.Logf("rotation: %s", l)
	}
	out, found := parseM13Rotation(res.Stdout)
	t.Logf("spire:rotate-datastore-password exited %d after %s (%v): %s", res.Code, end.Sub(start).Round(time.Second), runErr, out.Line)
	endPods := m13ListAgentPods(t, clusters)
	attempts, probeErr := probe.attempts(t)
	_, statErr := os.Stat(record)
	recordLeft := statErr == nil
	secretAfter, secretErr := m13ReadSecretMeta(t)
	after, afterErr := m13ServerPods(t)
	cres, checkErr := cmdrun.Run(m13CheckRun, "../..", env, "mise", "run", "spire:rotate-datastore-password", "--", "--check")
	var check m13RotationCheck
	if checkErr == nil {
		check, checkErr = parseM13RotationCheck(cres.Stdout)
	}

	t.Run("rotated", func(t *testing.T) {
		var bad []string
		if runErr != nil || res.Code != 0 {
			bad = append(bad, fmt.Sprintf("the rotation exited %d (%v): %s %s", res.Code, runErr, out.Error, out.Repair))
		}
		switch {
		case !found || !out.Rotated:
			bad = append(bad, "the rotation printed no line with rotated true: "+out.Line)
		case !slices.Equal(out.Restarted, m13ServerPair):
			bad = append(bad, fmt.Sprintf("the rotation restarted %v, want %v", out.Restarted, m13ServerPair))
		}
		if recordLeft {
			bad = append(bad, "build/gate/m13-rotation stays after the rotation")
		}
		switch {
		case secretErr != nil:
			bad = append(bad, secretErr.Error())
		case !slices.Equal(secretAfter.Keys, []string{"password"}):
			bad = append(bad, fmt.Sprintf("Secret spire-datastore has the keys %v after the rotation, want only password", secretAfter.Keys))
		case secretAfter.Version == secretBefore.Version:
			bad = append(bad, fmt.Sprintf("Secret spire-datastore kept the resource version %s, so the rotation did not patch it", secretBefore.Version))
		}
		if afterErr != nil {
			bad = append(bad, afterErr.Error())
		}
		for _, pod := range m13ServerPair {
			if p := after[pod]; afterErr == nil && (p.UID == before[pod].UID || !p.Ready) {
				bad = append(bad, fmt.Sprintf("%s has the UID %s (before %s) and Ready %t, want a new Ready pod", pod, p.UID, before[pod].UID, p.Ready))
			}
		}
		switch {
		case checkErr != nil:
			bad = append(bad, fmt.Sprintf("spire:rotate-datastore-password -- --check: %v", checkErr))
		case !check.OK:
			bad = append(bad, fmt.Sprintf("spire:rotate-datastore-password -- --check is not ok: rotation pending %t, %d of %d servers Ready, datastore Ready %t, the password of the Secret signs in %t",
				check.RotationPending, check.Servers.Ready, check.Servers.Want, check.Datastore, check.SecretSignsIn))
		}
		if len(bad) > 0 {
			t.Error(strings.Join(bad, "\n"))
		}
	})
	t.Run("old_refused", func(t *testing.T) {
		switch {
		case runErr != nil || res.Code != 0 || !out.Rotated:
			t.Errorf("the rotation did not finish, so its check of the old password did not pass: %s", out.Error)
		case strings.Contains(res.Stderr, m13OldCheckSkipped):
			t.Errorf("the rotation skipped its check of the old password, because Secret spire-datastore held no password before the run")
		case !slices.Contains(m13ScriptLog(res.Stderr), m13OldRefusedLine):
			t.Errorf("the rotation printed rotated true but no line %q", m13OldRefusedLine)
		default:
			t.Logf("the rotation logged its own check over the pod address of %s: %s", m13DatastoreName, m13OldRefusedLine)
		}
	})
	t.Run("no_agent_restarts", func(t *testing.T) {
		bad, notes := m13AgentRestarts(base, endPods)
		for _, n := range notes {
			t.Logf("not judged: %s", n)
		}
		if len(bad) > 0 {
			t.Errorf("%d spire-agent containers restarted in the rotation: %s", len(bad), strings.Join(bad, "; "))
		}
	})
	t.Run("probe_failures", func(t *testing.T) {
		if probeErr != nil {
			t.Fatalf("read the probe log: %v", probeErr)
		}
		in := m13Window(attempts, start, end)
		reasons := m13TryReasons(in)
		var failed []string
		for _, a := range in {
			if a.Outcome != "issued" {
				failed = append(failed, a.String())
			}
		}
		t.Logf("verify row 11: %d of %d probe attempts in the rotation of %s failed: %s", len(failed), len(in), end.Sub(start).Round(time.Second), m13Counts(reasons))
		for _, f := range m13First(failed, 20) {
			t.Logf("failed: %s", f)
		}
		if len(in) == 0 {
			t.Error("the probe made no attempt in the rotation, so verify row 11 has no record")
		}
	})
	if !recordLeft {
		m13WaitServersReady(t, m13ServerWait, m13ServerPair...)
	}
}

// m13NeedServerPair fails the test unless the StatefulSet spire-server of dev-cp has two replicas.
func m13NeedServerPair(t *testing.T) {
	t.Helper()
	if n := m13ServerReplicas(t); n != len(m13ServerPair) {
		t.Fatalf("the StatefulSet %s of %s has %d replicas, and the test needs %d. Set SPIRE_SERVER_REPLICAS=%d in cells/%s.env, then run: CELL=%s mise run cell:up",
			m13ServerSet, spireCluster, n, len(m13ServerPair), len(m13ServerPair), spireCluster, spireCluster)
	}
}

// m13WaitProbeBaseline waits until the probe has issued m13BaselineIssued SVIDs.
func m13WaitProbeBaseline(t *testing.T, probe *m13ProbeRun) {
	t.Helper()
	waitFor(t, fmt.Sprintf("%d SVIDs that the probe got before the change", m13BaselineIssued), m13BaselineWait, func() (bool, string) {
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
}

// m13LiveConf returns server.conf of ConfigMap spire-server of dev-cp.
func m13LiveConf(t *testing.T) string {
	t.Helper()
	conf, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "configmap", "spire-server", "-o", `jsonpath={.data.server\.conf}`)
	if err != nil {
		t.Fatal(err)
	}
	return conf
}

// m13VolumeFile is the limits file of one SPIRE server pod on its node.
type m13VolumeFile struct{ Node, Path string }

// m13VolumeFiles returns the limits file of each server pod on the node, through its PersistentVolumeClaim data-<pod>, and limits_file of
// the live config.
func m13VolumeFiles(t *testing.T) (map[string]m13VolumeFile, error) {
	t.Helper()
	data, err := m13PluginData(m13LiveConf(t))
	if err != nil {
		return nil, err
	}
	rel, err := m13LimitsRel(data)
	if err != nil {
		return nil, err
	}
	pods, err := m13ServerPods(t)
	if err != nil {
		return nil, err
	}
	out := map[string]m13VolumeFile{}
	for _, pod := range m13ServerPair {
		pv, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "pvc", "data-"+pod, "-o", "jsonpath={.spec.volumeName}")
		if err != nil {
			return nil, err
		}
		path, err := kubectl(t, spireCluster, "", "get", "pv", strings.TrimSpace(pv), "-o", "jsonpath={.spec.hostPath.path}{.spec.local.path}")
		if err != nil {
			return nil, err
		}
		if strings.TrimSpace(path) == "" || pods[pod].Node == "" {
			return nil, fmt.Errorf("the volume %q of %s has the path %q on the node %q", strings.TrimSpace(pv), pod, strings.TrimSpace(path), pods[pod].Node)
		}
		out[pod] = m13VolumeFile{Node: pods[pod].Node, Path: strings.TrimRight(strings.TrimSpace(path), "/") + "/" + rel}
	}
	return out, nil
}

// m13ReadFile reads the limits file of a server pod from its node.
func m13ReadFile(t *testing.T, pod string, f m13VolumeFile, source string) (m13FileSample, error) {
	t.Helper()
	script, err := m13FileScript(f.Path)
	if err != nil {
		return m13FileSample{Pod: pod}, err
	}
	out, err := dockerExec(t, f.Node, "", "sh", "-c", script)
	if err != nil {
		return m13FileSample{Pod: pod}, err
	}
	return parseM13FileRead(pod, out, source)
}

// m13FileSampler reads the limits file of each server pod each m13FileEvery in the background.
type m13FileSampler struct {
	mu         sync.Mutex
	samples    []m13FileSample
	failed     int
	lastErr    string
	stop, done chan struct{}
	once       sync.Once
}

func m13SampleFiles(t *testing.T, files map[string]m13VolumeFile, source string) *m13FileSampler {
	t.Helper()
	s := &m13FileSampler{stop: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			for _, pod := range m13ServerPair {
				f, ok := files[pod]
				if !ok {
					continue
				}
				smp, err := m13ReadFile(t, pod, f, source)
				s.mu.Lock()
				if err != nil {
					s.failed++
					s.lastErr = err.Error()
				} else {
					s.samples = append(s.samples, smp)
				}
				s.mu.Unlock()
			}
			select {
			case <-s.stop:
				return
			case <-time.After(m13FileEvery):
			}
		}
	}()
	t.Cleanup(s.halt)
	return s
}

func (s *m13FileSampler) halt() {
	s.once.Do(func() { close(s.stop) })
	<-s.done
}

// result stops the sampler and returns its samples, the number of failed reads and the last error.
func (s *m13FileSampler) result() ([]m13FileSample, int, string) {
	s.halt()
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.samples), s.failed, s.lastErr
}

// m13WaitKeeperDrained waits until m13LimitTail tries of the keeper in a row got source_limited. Each try reaches one of the two servers at
// random, so such a run shows both servers limited.
func m13WaitKeeperDrained(t *testing.T, ns, pod string) {
	t.Helper()
	deadline := time.Now().Add(m13DrainWait)
	for {
		time.Sleep(m13DrainPoll)
		tries, err := m13JobAttempts(t, m13FloodCell, ns, pod, m13KeepEvery)
		if err != nil {
			t.Logf("read the log of the keeper %s: %v", pod, err)
		}
		if run := m13LimitedRun(tries); run >= m13LimitTail {
			t.Logf("the keeper drained the source on both servers: %d tries in a row got source_limited, of %d tries: %s", run, len(tries), m13Counts(m13TryReasons(tries)))
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the keeper did not drain the source within %s: at most %d tries in a row got source_limited, want %d; %d tries: %s",
				m13DrainWait, m13LimitedRun(tries), m13LimitTail, len(tries), m13Counts(m13TryReasons(tries)))
		}
	}
}

// m13WaitKept reads the logs of the restarted servers until each refused the source with source_limited, or until m13KeptWait.
func m13WaitKept(t *testing.T, scan *m13PodScanner, source string) {
	t.Helper()
	deadline := time.Now().Add(m13KeptWait)
	for {
		scan.read(t)
		if m13KeptDone(scan.log, m13ServerPair, source) {
			return
		}
		if time.Now().After(deadline) {
			t.Logf("not every restarted server refused the source %s with source_limited within %s", source, m13KeptWait)
			return
		}
		time.Sleep(m13DrainPoll)
	}
}

// m13DatastoreNow reads the pod spire-datastore-0 of dev-cp.
func m13DatastoreNow(t *testing.T) (m13DatastoreState, error) {
	t.Helper()
	out, err := kubectl(t, spireCluster, "", m13ExecTimeout, "-n", spireNamespace, "get", "pod", m13DatastoreName, "-o", "json")
	if err != nil {
		return m13DatastoreState{}, err
	}
	return parseM13DatastorePod(out)
}

// m13WaitDatastoreReady waits until spire-datastore-0 of dev-cp is Ready, and returns it.
func m13WaitDatastoreReady(t *testing.T) m13DatastoreState {
	t.Helper()
	var s m13DatastoreState
	waitFor(t, m13DatastoreName+" of "+spireCluster+" Ready", m13ServerWait, func() (bool, string) {
		var err error
		if s, err = m13DatastoreNow(t); err != nil {
			return false, err.Error()
		}
		return s.Ready, fmt.Sprintf("UID %s, Ready %t, deleting %t", s.UID, s.Ready, s.Deleting)
	})
	return s
}

// m13ReadSecretMeta reads the key names and the resource version of Secret spire-datastore of dev-cp. jq projects the JSON in the pipe,
// so no value of the Secret reaches the test.
func m13ReadSecretMeta(t *testing.T) (m13SecretMeta, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), m13SecretRead)
	defer cancel()
	script := `set -o pipefail; kubectl --context "kind-$1" -n "$2" get secret spire-datastore -o json | jq -c '{keys: ((.data // {}) | keys), version: .metadata.resourceVersion}'`
	cmd := exec.CommandContext(ctx, "bash", "-c", script, "m13", spireCluster, spireNamespace)
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return m13SecretMeta{}, fmt.Errorf("read the key names of Secret spire-datastore of %s: %w: %.300s", spireCluster, err, stderr.String())
	}
	return parseM13SecretMeta(string(out))
}

// m13DownWatch reads the alert list of Grafana each m13AlertEvery in the background, and keeps the first time of each state of the alert
// SPIRE server down.
type m13DownWatch struct {
	mu            sync.Mutex
	first         map[string]time.Time
	polls, failed int
	lastErr, skip string
	start         time.Time
	stop, done    chan struct{}
	once          sync.Once
}

func m13WatchServerDown(t *testing.T) *m13DownWatch {
	t.Helper()
	w := &m13DownWatch{first: map[string]time.Time{}, start: time.Now(), stop: make(chan struct{}), done: make(chan struct{})}
	creds, err := m13GrafanaCreds(t)
	if err != nil {
		w.skip = err.Error()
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
			w.mu.Lock()
			if err != nil {
				w.failed++
				w.lastErr = err.Error()
			} else {
				w.polls++
				state := m13DownState(alerts, spireCluster)
				if state == "" {
					state = "not listed"
				}
				if _, ok := w.first[state]; !ok {
					w.first[state] = now
				}
			}
			w.mu.Unlock()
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

func (w *m13DownWatch) halt() {
	w.once.Do(func() { close(w.stop) })
	<-w.done
}

// report stops the watch and logs the states that it saw. It is an observation with no pass condition: the alert holds for 2 minutes.
func (w *m13DownWatch) report(t *testing.T, what string) {
	t.Helper()
	w.halt()
	if w.skip != "" {
		t.Logf("poc-spire-server-down (%s) was not watched during %s: %s", m13ServerDownAlert, what, w.skip)
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(w.first)) {
		parts = append(parts, fmt.Sprintf("%s first at +%s", k, w.first[k].Sub(w.start).Round(time.Second)))
	}
	t.Logf("poc-spire-server-down (%s, hold 2m) during %s: %s; %d reads, %d failed (last error: %s)", m13ServerDownAlert, what,
		strings.Join(parts, ", "), w.polls, w.failed, w.lastErr)
}
