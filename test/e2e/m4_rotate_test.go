//go:build e2e

package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/cmdrun"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
)

// sortedStrings returns the values in order, as the keys field of hostsvc:serve -- status lists them.
func sortedStrings(v ...string) []string {
	out := slices.Clone(v)
	slices.Sort(out)
	return out
}

// rotateWait bounds each call of rotate-signing-key: the cell passes, the render of dev-cp, the link of management and two verify runs.
const rotateWait = 45 * time.Minute

var approversLine = regexp.MustCompile(`^\s*(?:export\s+)?POC_ROTATE_APPROVERS=(.+)$`)

var recordKeysLine = regexp.MustCompile(`(?m)^\s*record_public_keys = \[(.*)\]$`)

// serverStart returns the start time of the spire-server container of one SPIRE server pod of dev-cp.
func serverStart(t *testing.T, pod string) time.Time {
	t.Helper()
	out, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "pod", pod, "-o",
		`jsonpath={.status.containerStatuses[?(@.name=="spire-server")].state.running.startedAt}`)
	if err != nil {
		t.Fatal(err)
	}
	at, err := time.Parse(time.RFC3339, strings.TrimSpace(out))
	if err != nil {
		t.Fatalf("the start time of spire-server in %s is %q: %v", pod, out, err)
	}
	return at
}

// cellVerify runs `mise run cell:verify` for a cluster.
func cellVerify(t *testing.T, cell string) {
	t.Helper()
	res, err := cmdrun.Run(10*time.Minute, "../..", []string{"CELL=" + cell}, "mise", "run", "cell:verify")
	if err != nil || res.Code != 0 {
		t.Errorf("CELL=%s mise run cell:verify: %v (exit %d)\n%s%s", cell, err, res.Code, res.Stdout, res.Stderr)
	}
}

// rotateOut is the JSON line that rotate-signing-key --step prints.
type rotateOut struct {
	Rotated bool   `json:"rotated"`
	Staged  bool   `json:"staged"`
	Old     string `json:"old_key_sha256"`
	New     string `json:"new_key_sha256"`
	Epoch   uint64 `json:"epoch"`
	Seconds int    `json:"seconds"`
}

// rotateStepErr runs `mise run mgmt -- rotate-signing-key --step <name> --yes` and returns the one JSON line that it prints. It never
// stops the test, so a goroutine can call it.
func rotateStepErr(t *testing.T, name string, env ...string) (out rotateOut, err error) {
	started := time.Now()
	res, err := cmdrun.Run(rotateWait, "", env, "mise", "run", "mgmt", "--", "rotate-signing-key", "--step", name, "--yes")
	if err == nil && res.Code != 0 {
		err = fmt.Errorf("exit status %d", res.Code)
	}
	t.Logf("rotate-signing-key --step %s took %s", name, time.Since(started).Round(time.Second))
	if err != nil {
		return out, fmt.Errorf("mise run mgmt -- rotate-signing-key --step %s: %w\nstdout: %s\nstderr (the remaining commands):\n%s", name, err, res.Stdout, res.Stderr)
	}
	if strings.Count(res.Stdout, "\n") != 1 || json.Unmarshal([]byte(res.Stdout), &out) != nil {
		return out, fmt.Errorf("standard output of --step %s is %q, want one JSON line. stderr:\n%s", name, res.Stdout, res.Stderr)
	}
	return out, nil
}

func rotateStep(t *testing.T, name string) rotateOut {
	t.Helper()
	out, err := rotateStepErr(t, name)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// nodeNow returns the time of the dev-cp node, which stamps the cluster logs and the container start. It falls back to the Mac clock.
func nodeNow(t *testing.T) time.Time {
	t.Helper()
	out, err := command("", "docker", "exec", "dev-cp-control-plane", "date", "-u", "+%s")
	if sec, perr := strconv.ParseInt(strings.TrimSpace(out), 10, 64); err == nil && perr == nil {
		return time.Unix(sec, 0)
	}
	t.Logf("the time of the node is unreadable (%v), so the Mac clock stands in for it", err)
	return time.Now()
}

// rotateApproversReady fails the test when the approvers of a planned rotation are not set up.
func rotateApproversReady(t *testing.T) {
	t.Helper()
	list := os.Getenv("POC_ROTATE_APPROVERS")
	file := os.Getenv("POC_ENVRC_LOCAL")
	if file == "" {
		file = "../../.envrc.local"
	}
	if local, err := os.ReadFile(file); list == "" && err == nil {
		for line := range strings.SplitSeq(string(local), "\n") {
			if m := approversLine.FindStringSubmatch(line); m != nil {
				list = strings.Trim(strings.TrimSpace(m[1]), `"'`)
			}
		}
	}
	if list == "" {
		t.Fatal("POC_ROTATE_APPROVERS is not set, and mgmtd holds a mgmt-keys set, so --step stage needs two approvers. Set it in .envrc.local, for example POC_ROTATE_APPROVERS=<id>,<id>")
	}
	if _, err := os.Stat(m10BuildFile("approvers/keys.env")); err != nil {
		t.Fatalf("build/approvers/keys.env is missing: %v. Check it with: mise run approver:check-key", err)
	}
}

// opKeys returns the keys of ConfigMap mgmt-op-key in a cell, by file name.
func opKeys(t *testing.T, cell string) map[string]string {
	t.Helper()
	out, err := kubectl(t, cell, "", "-n", celldNamespace, "get", "configmap", "mgmt-op-key", "-o", "json")
	if err != nil {
		t.Fatal(err)
	}
	var cm struct {
		Data map[string]string `json:"data"`
	}
	if err := json.Unmarshal([]byte(out), &cm); err != nil {
		t.Fatal(err)
	}
	keys := map[string]string{}
	for name, v := range cm.Data {
		if strings.HasSuffix(name, ".pub") {
			keys[name] = strings.TrimSpace(v)
		}
	}
	return keys
}

// celldReplicas returns the replicas of Deployment celld in a cell.
func celldReplicas(t *testing.T, cell string) string {
	t.Helper()
	out, err := kubectl(t, cell, "", "-n", celldNamespace, "get", "deployment", celldDeployment, "-o", "jsonpath={.spec.replicas}")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

// TestRotationSigningKey rotates the signing key of mgmtd step by step (mise run mgmt -- rotate-signing-key --step), while celld of one
// cell is down and an operation X waits in the gateway. The epoch stays the same. After the commit and the planes, the queue row of X
// holds the latest envelope of mgmtd for X with no claim, ConfigMap cell-steps holds the open step re-signed, and the host service
// holds the new key alone. Then celld applies X once, no celld log line refuses X, and mgmt-signing-pub, the SPIRE server, envd and
// cell-records hold the new key. The test logs the attestation gap. The name is outside the pattern of gate:m4.
//
// When mgmtd holds a mgmt-keys set, --step stage includes the approvals of the staged set (POC_ROTATE_APPROVERS) and no cell pass
// runs. celld of the cell stays down until mgmtd holds the retire set with the new key alone. It then starts and adopts the set before its
// first claim, so only the re-signed envelope can apply. Each cell must hold that set, and mgmt-op-key must not change. A marker in
// build/gate lets gate:m11:repair resume a stopped run. A plane with no set runs --step cells twice, and mgmt-op-key holds the live and
// the staged key between them, then the new key alone.
//
// The cell controller is down while the step of dev-cell-2 is re-signed. After the planes, the host service refuses the old-epoch step
// with bootstrap_mismatch only, and never with signature_invalid or step_unindexed. The cleanup cancels the step.
func TestRotationSigningKey(t *testing.T) {
	const cell = rejectCell
	closer := newOpCloser(t)
	before := mgmtStatus(t)
	oldPub := mgmtSigningPub(t)
	started := time.Now()
	setMode := len(m11View(t).Classes["mgmt-keys"].Envelope) > 0
	plannedAdded := false
	if setMode {
		m11KeyStateClean(t)
		rotateApproversReady(t)
		plannedAdded = m10Mark(t, "m11-mgmtkey", "mode=planned")
	}
	pins := map[string]map[string]string{}
	for _, c := range clustersWith(t, agentCellSet) {
		pins[c] = opKeys(t, c)
	}
	t.Logf("mgmtd holds a mgmt-keys set: %v", setMode)

	// The cell controller stays down while the step is re-signed, so that the host service sees the re-signed step only after the planes.
	setReplicas(t, spireCluster, cellCtlNamespace, "deployment/"+cellCtlDeployment, 0)
	t.Cleanup(func() { setReplicas(t, spireCluster, cellCtlNamespace, "deployment/"+cellCtlDeployment, 1) })
	openStep := m6Recreate(t, m6TestCell)
	openEnvelope := stepEnvelopeOf(t, m6TestCell, openStep, 2*time.Minute)
	_, _, openEpoch, err := step.Peek(openEnvelope)
	if err != nil {
		t.Fatal(err)
	}

	// The stage, and the first cell pass of a plane with no key set.
	staged := rotateStep(t, "stage")
	if staged.Rotated || !staged.Staged || staged.New == "" || staged.Old == staged.New {
		t.Fatalf("the stage printed %+v, want a staged key that differs from the live key", staged)
	}
	if keys := hostsvcStatus(t).Keys; !slices.Equal(keys, sortedStrings(staged.Old, staged.New)) {
		t.Errorf("after the stage the host service holds the keys %v, want the old and the staged key %v", keys, sortedStrings(staged.Old, staged.New))
	}
	setReplicas(t, spireCluster, cellCtlNamespace, "deployment/"+cellCtlDeployment, 0)
	if !setMode {
		rotateStep(t, "cells")
		for _, c := range clustersWith(t, agentCellSet) {
			keys := opKeys(t, c)
			if len(keys) != 2 || keys["op.pub"] != oldPub || keys["op.next.pub"] == "" || keys["op.next.pub"] == oldPub {
				t.Errorf("after the first cell pass mgmt-op-key of %s holds %v, want op.pub = the live key and op.next.pub = the staged key", c, keys)
			}
		}
	}

	// An operation that mgmtd signs under the old key waits in the queue while celld is down.
	setReplicas(t, cell, celldNamespace, "deployment/"+celldDeployment, 0)
	t.Cleanup(func() { setReplicas(t, cell, celldNamespace, "deployment/"+celldDeployment, 1) })
	line := "m5 rotation " + randomHex(t, 4)
	id := opCreate(t, cell, line, 30*time.Minute)
	closer.add(id)
	created := opGet(t, id)
	if created.KeyEpoch != before.Signed.Epoch {
		t.Fatalf("the operation %s has the key epoch %d, want %d", id, created.KeyEpoch, before.Signed.Epoch)
	}
	if len(created.Envelopes) != 1 {
		t.Fatalf("the operation %s has %d envelope digests, want 1", id, len(created.Envelopes))
	}
	oldDigest := created.Envelopes[0]
	waitFor(t, "the queue of the gateway to hold "+id+" with the first envelope", 3*time.Minute, func() (bool, string) {
		row := queueRow(t, cell, id)
		return row.OpID == id && row.EnvelopeSHA256 == oldDigest, fmt.Sprintf("row %+v", row)
	})

	// The commit and the planes: the re-sign gives X an envelope under the new key at the same epoch, and the gateway swaps the row.
	// The stage pass has let the controller send the old-epoch step already, and the host logged bootstrap_mismatch for it. Only a line
	// after this time shows that the re-signed envelope reached the host service.
	commitAt := time.Now()
	nodeCommitAt := nodeNow(t)
	commit := rotateStep(t, "commit")
	if !commit.Rotated || commit.Epoch != before.Signed.Epoch || commit.New != staged.New {
		t.Fatalf("the commit printed %+v, want the staged key at the epoch %d", commit, before.Signed.Epoch)
	}
	if keys := hostsvcStatus(t).Keys; !slices.Equal(keys, []string{commit.New}) {
		t.Errorf("after the commit the host service holds the keys %v, want the new key %s alone", keys, commit.New)
	}
	if openEpoch != commit.Epoch {
		t.Fatalf("the step %s had the key epoch %d before the commit, want %d", openStep, openEpoch, commit.Epoch)
	}
	waitHostSpecAtLeast(t, mgmtStatus(t).Signed, 2*time.Minute)
	rotateStep(t, "planes")
	waitHostSpecAtLeast(t, mgmtStatus(t).Signed, 2*time.Minute)
	waitFor(t, "ConfigMap cell-steps to hold step "+openStep+" re-signed at the key epoch "+fmt.Sprint(commit.Epoch), 5*time.Minute, func() (bool, string) {
		data, _, _, err := cellStepsConfigMap(t)
		if err != nil {
			return false, err.Error()
		}
		raw := []byte(data[m6TestCell+".step.json"])
		id, _, epoch, err := step.Peek(raw)
		return err == nil && id == openStep && epoch == commit.Epoch && !bytes.Equal(raw, openEnvelope),
			fmt.Sprintf("the key holds step %q at the epoch %d (%v), re-signed %v", id, epoch, err, !bytes.Equal(raw, openEnvelope))
	})
	// The renders of the planes set the replicas of the cell controller back to 1, and the cleanup does it again.
	startCellController(t)
	reasons := waitStepRefusedAtHost(t, openStep, commitAt)
	for _, r := range reasons {
		if r == step.DetailSignatureInvalid || r == step.DetailStepUnindexed {
			t.Errorf("the log of the host service for step %s holds the reason %s, want bootstrap_mismatch alone: %v", openStep, r, reasons)
		}
	}
	waitFor(t, "the queue of the gateway to swap the row of "+id+" to the latest envelope of mgmtd", 5*time.Minute, func() (bool, string) {
		digests := opGet(t, id).Envelopes
		latest := digests[len(digests)-1]
		row := queueRow(t, cell, id)
		return latest != oldDigest && row.OpID == id && row.EnvelopeSHA256 == latest && row.Claims == 0,
			fmt.Sprintf("row %s with %d claims, latest %s, first %s", row.EnvelopeSHA256, row.Claims, latest, oldDigest)
	})

	newPub := mgmtSigningPub(t)
	if setMode {
		// The retire step runs while celld is down, so celld adopts the retire set before its first claim.
		retired := make(chan error, 1)
		go func() {
			_, err := rotateStepErr(t, "retire", "MGMT_ROTATE_KEY_WAIT=300")
			retired <- err
		}()
		joined := false
		t.Cleanup(func() {
			if !joined {
				setReplicas(t, cell, celldNamespace, "deployment/"+celldDeployment, 1)
				<-retired
			}
		})
		waitFor(t, "mgmtd to hold the retire mgmt-keys set with the new key alone", 20*time.Minute, func() (bool, string) {
			select {
			case err := <-retired:
				joined = true
				t.Fatalf("the retire step ended before mgmtd held the retire set: %v", err)
			default:
			}
			_, set := m11Held(t, "mgmt-keys")
			return len(set.Keys) == 1 && set.Keys[0].Data == newPub, fmt.Sprintf("%d keys at %s", len(set.Keys), m10Version(set.Version))
		})
		setReplicas(t, cell, celldNamespace, "deployment/"+celldDeployment, 1)
		err := <-retired
		joined = true
		if err != nil {
			t.Fatal(err)
		}
		m11SignedRootsVerify(t, newPub)
		if plannedAdded {
			m10Unmark(t, "m11-mgmtkey", "mode=planned")
		}
	} else {
		rotateStep(t, "cells")
	}
	took := time.Since(started)
	t.Logf("the rotation took %s in all", took.Round(time.Second))
	if newPub == oldPub || newPub != ctlPub(t) {
		t.Errorf("mgmt-signing-pub holds %q, mgmtd holds %q, and the old key was %q", newPub, ctlPub(t), oldPub)
	}
	for _, c := range clustersWith(t, agentCellSet) {
		keys := opKeys(t, c)
		switch {
		case setMode && !equalStringMaps(keys, pins[c]):
			t.Errorf("after the rotation mgmt-op-key of %s holds %d keys that differ from the %d keys before it, want the same pins", c, len(keys), len(pins[c]))
		case !setMode && (len(keys) != 1 || keys["op.pub"] != newPub):
			t.Errorf("after the second cell pass mgmt-op-key of %s holds %v, want only op.pub = the new key", c, keys)
		}
	}
	if setMode {
		_, held := m11Held(t, "mgmt-keys")
		for _, c := range m11Cells {
			m11WaitCellKey(t, c, newPub, m11KeySetWait)
			if _, v := m11CellMgmtKeys(t, c); v != held.Version {
				t.Errorf("%s holds the mgmt-keys set %s, want %s", c, m10Version(v), m10Version(held.Version))
			}
		}
	} else if got := celldReplicas(t, cell); got != "1" {
		t.Errorf("the second cell pass left %s replicas of celld in %s, want 1", got, cell)
	}
	waitOpReported(t, cell, id, opWait)
	seen := map[string]m11CelldEvent{}
	m11CelldEvents(t, cell, started, seen)
	for _, e := range seen {
		if e.Line.str("msg") == "operation result" && (e.Line.str("op_id") == id || e.Line.str("peeked_id") == id) && e.Line.str("outcome") == "refused" {
			t.Errorf("celld of %s refused the operation %s at %s (pod %s, reason %s), want no refusal", cell, id, e.At.Format(time.RFC3339Nano), e.Pod, e.Line.str("reason"))
		}
	}
	if n := demoLogCount(t, cell, id); n != 1 {
		t.Errorf("demo-log in %s holds %d lines of %s, want 1", cell, n, id)
	}
	if v := opGet(t, id); v.State != "final" || v.Final != op.OutcomeApplied {
		t.Errorf("mgmtd shows the operation %s as state %q final %q, want final applied", id, v.State, v.Final)
	}
	nextID, nextEnvelope := opSign(t, cell, "m5 rotation next "+randomHex(t, 4), 0)
	closer.add(nextID)
	enqueueSigned(t, cell, nextEnvelope, false)
	waitOpReported(t, cell, nextID, opWait)

	conf, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "get", "configmap", "spire-server", "-o", `jsonpath={.data.server\.conf}`)
	if err != nil {
		t.Fatal(err)
	}
	if m := recordKeysLine.FindStringSubmatch(conf); m == nil || strings.Trim(m[1], `" `) != newPub {
		t.Errorf("record_public_keys of the SPIRE server is %v, want [%q]", m, newPub)
	}
	specKey, err := kubectl(t, spireCluster, "", "-n", envdNamespace, "get", "configmap", "mgmt-spec-key", "-o", `jsonpath={.data.spec\.pub}`)
	if err != nil || strings.TrimSpace(specKey) != newPub {
		t.Errorf("mgmt-spec-key holds %q (%v), want the new key", specKey, err)
	}
	waitFor(t, "cell-records signed under the new key at the epoch "+fmt.Sprint(commit.Epoch), 3*time.Minute, func() (bool, string) {
		sp, _, err := readLiveRecords(t)
		if err != nil {
			return false, err.Error()
		}
		return sp.Revision.Epoch == commit.Epoch && sp.Revision.Counter > before.Signed.Counter, fmt.Sprintf("cell-records at %+v", sp.Revision)
	})

	for _, cell := range clustersWith(t, agentCellSet) {
		pod := replaceCelldPod(t, cell)
		waitCelldSVID(t, cell, pod)
	}
	cellVerify(t, mgmtCluster)
	cellVerify(t, spireCluster)

	// The attestation gap of each server: its own container start and the first line of its own plugin with the records of the epoch.
	for _, pod := range mustSpireServerPods(t) {
		start := serverStart(t, pod)
		if start.Before(nodeCommitAt) {
			t.Logf("the spire-server container of %s started at %s, before the commit at %s by the clock of the node, so the planes did not restart it and no attestation gap is measured", pod, start.Format(time.RFC3339), nodeCommitAt.Format(time.RFC3339))
			continue
		}
		logs, err := kubectl(t, spireCluster, "", "-n", spireNamespace, "logs", pod, "-c", "spire-server", spireSinceTime(start.Add(-logMargin)))
		if err != nil {
			t.Fatal(err)
		}
		var first time.Time
		for _, l := range matching(logs, func(l logLine) bool {
			epoch, _ := l["spec_epoch"].(float64)
			records, _ := l["records"].(float64)
			return uint64(epoch) == commit.Epoch && (l.str("msg") == "records reloaded" || (l.str("msg") == "configured" && records > 0))
		}) {
			if at, err := time.Parse(time.RFC3339Nano, l.str("time")); err == nil && (first.IsZero() || at.Before(first)) {
				first = at
			}
		}
		if first.IsZero() {
			t.Errorf("the SPIRE server log of %s holds no line with the records of the epoch %d since %s", pod, commit.Epoch, start.Format(time.RFC3339))
			continue
		}
		t.Logf("ATTESTATION_GAP_SECONDS=%.0f: the spire-server container of %s started at %s and held the records of the epoch %d at %s",
			first.Sub(start).Seconds(), pod, start.Format(time.RFC3339), commit.Epoch, first.Format(time.RFC3339))
	}
}
