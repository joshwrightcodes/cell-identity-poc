//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/gateway"
	"github.com/joshwrightcodes/cell-identity-poc/internal/gwapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

const (
	// m11QueueRestoreWait bounds gw:restore: two scale steps, the Job and the waits for Ready.
	m11QueueRestoreWait = 15 * time.Minute
	// m11QueueSyncWait is the time that envd has to sync the restored gateway, and that the cells have to stream again.
	m11QueueSyncWait = 5 * time.Minute
	// m11QueueApplyWait bounds the apply of the operation that the test queues after the restore.
	m11QueueApplyWait = 5 * time.Minute
	// m11QueueOnceWait is how long the demo log of the cell is watched, above the 60 s lease and the 60 s resend of celld.
	m11QueueOnceWait = 90 * time.Second
	// m11QueueHeldWait is how long the restored gateway stays in the restoring state with envd stopped, for the cells to send hellos.
	m11QueueHeldWait = 60 * time.Second
	// m11QueueHold is the hold of the cut, above the longest run of the test.
	m11QueueHold = 45 * time.Minute
)

// m11GatewayLines returns the lines of the gateway log since the time that carry the message.
func m11GatewayLines(t *testing.T, since time.Time, msg string) []logLine {
	t.Helper()
	logs := m9PodLog(t, spireCluster, gatewayNamespace, gatewayPod, "cellgw", since.Add(-logMargin))
	return matching(logs, func(l logLine) bool { return l.str("msg") == msg })
}

// TestM11QueueRestore backs up the queue store of the gateway, revokes dev-cell-2 on the Mac while dev-cp is cut from management (the entry
// stays held in envd, and the backup lacks it), and restores the backup with gw:restore while envd runs no pod. The restored gateway raises its
// queue epoch and passes no hello while envd is stopped. After envd runs again, the sync reapplies the held revocation, and the gateway serves
// the other cell again. An operation that was done before the backup does not apply again. The cut keeps the revocation an overlay entry of envd
// that mgmtd does not adopt. Gate check 4.
func TestM11QueueRestore(t *testing.T) {
	m11Need(t)
	m9RequireStart(t, m9Cell)
	m9RequireNoEntries(t)
	if gwStatus(t).Restoring {
		t.Fatal("the gateway is in the restoring state before the test, so no envd sync was accepted since its last restore. Read syncedAt in: mise run gw -- status, and the envd log for the line gateway sync failed or the gateway log for sync_refused. If envd has no pod, run: mise run gate:m5:repair")
	}
	m9RestoreCell(t, m9Cell, true)

	doneID, doneEnvelope, err := m9SignOp(m9Witness, "m11 queue done "+randomHex(t, 3), m9OpTTL)
	if err != nil {
		t.Fatal(err)
	}
	if err := m9Enqueue(m9Witness, doneEnvelope); err != nil {
		t.Fatal(err)
	}
	waitOpReported(t, m9Witness, doneID, m11QueueApplyWait)
	if n := demoLogCount(t, m9Witness, doneID); n != 1 {
		t.Fatalf("demo-log of %s holds %d lines of %s before the backup, want 1", m9Witness, n, doneID)
	}

	var backup mgmtapi.BackupResult
	if err := json.Unmarshal([]byte(gwCtl(t, "", "backup")), &backup); err != nil || !gateway.BackupName(backup.Name) {
		t.Fatalf("gw -- backup printed no backup name: %+v (%v)", backup, err)
	}
	t.Logf("backed up the queue store as %s", backup.Name)

	cutLink(t, spireCluster, mgmtCluster, "both", m11QueueHold)
	m9MarkRevoked(t, m9Cell)
	start := m9Now(t)
	out, err := miseRun(t, 5*time.Minute, nil, "revoke", "--", "local", "--cell", m9Cell)
	if err != nil {
		t.Fatalf("mise run revoke -- local --cell %s: %v\n%s", m9Cell, err, out)
	}
	local := lastJSONLine(t, out)
	id, _ := local["id"].(string)
	if local["cell"] != m9Cell || len(id) != 16 {
		t.Fatalf("revoke -- local printed %v, want the cell %s and an entry ID of 16 hex characters", local, m9Cell)
	}
	m9NoteRevocation(t, m9Cell, "entry:"+id)
	waitFor(t, "envd to hold the entry "+id+" of "+m9Cell, m9HeldBound, func() (bool, string) {
		held := m9Held(t)
		return held[m9Cell] == id, fmt.Sprintf("envd holds %v", held)
	})
	m9GatewayHelloRefused(t, m9Cell, start, m9IslandRefuseBound)

	// The cut does not stop the sync of envd to the gateway, because both run in dev-cp. Stopping envd holds the restoring state.
	t.Cleanup(func() {
		setReplicas(t, spireCluster, envdNamespace, "deployment/"+envdDeployment, 1)
		if _, err := kubectl(t, spireCluster, "", "-n", envdNamespace, "rollout", "status", "deployment/"+envdDeployment, "--timeout=300s"); err != nil {
			t.Errorf("cleanup: wait for envd: %v. Run: mise run gate:m4:repair", err)
		}
	})
	setReplicas(t, spireCluster, envdNamespace, "deployment/"+envdDeployment, 0)
	waitFor(t, "no envd pod", 3*time.Minute, func() (bool, string) {
		out, err := kubectl(t, spireCluster, "", "-n", envdNamespace, "get", "pods", "-l", "app.kubernetes.io/name="+envdDeployment, "-o", "name")
		return err == nil && strings.TrimSpace(out) == "", out
	})

	epochBefore := gwStatus(t).Epoch
	restoreAt := m9Now(t)
	out, err = miseRun(t, m11QueueRestoreWait, nil, "gw:restore", "--", "--from", backup.Name)
	if err != nil {
		t.Fatalf("mise run gw:restore -- --from %s: %v\n%s", backup.Name, err, out)
	}
	if res := lastJSONLine(t, out); res["restored"] != true {
		t.Fatalf("gw:restore printed %v, want restored true", res)
	}

	t.Run("restoring_first", func(t *testing.T) {
		var early []string
		waitFor(t, "the gateway to show restoring true and to refuse a hello with the reason restoring", m11QueueHeldWait, func() (bool, string) {
			early = early[:0]
			for _, l := range m11GatewayLines(t, restoreAt, "stream_refused") {
				if l.str("reason") == gwapi.ReasonRestoring {
					early = append(early, l.str("cell"))
				}
			}
			s := gwStatus(t)
			return s.Restoring && len(early) > 0, fmt.Sprintf("restoring %v, refusals %v", s.Restoring, early)
		})
		time.Sleep(m11QueueHeldWait / 2)
		if n := len(m11GatewayLines(t, restoreAt, "stream_open")); n != 0 {
			t.Errorf("the gateway opened %d streams while envd was stopped and the store was restoring", n)
		}
		if n := len(m11GatewayLines(t, restoreAt, "queue_restored")); n != 0 {
			t.Errorf("the gateway logged queue_restored %d times while envd was stopped", n)
		}
		if s := gwStatus(t); !s.Restoring {
			t.Error("the gateway left the restoring state while envd was stopped")
		}
		t.Logf("hellos of %v were refused with the reason restoring while envd was stopped", early)
	})

	setReplicas(t, spireCluster, envdNamespace, "deployment/"+envdDeployment, 1)
	if _, err := kubectl(t, spireCluster, "", "-n", envdNamespace, "rollout", "status", "deployment/"+envdDeployment, "--timeout=300s"); err != nil {
		t.Fatalf("wait for envd: %v", err)
	}
	var restored logLine
	waitFor(t, "the gateway to log queue_restored", m11QueueSyncWait, func() (bool, string) {
		lines := m11GatewayLines(t, restoreAt, "queue_restored")
		if len(lines) == 0 {
			return false, "no queue_restored line"
		}
		restored = lines[0]
		return true, ""
	})
	restoredAt := lineTime(restored)
	t.Logf("queue_restored: oldEpoch %v, newEpoch %v, revocations %v", restored["oldEpoch"], restored["newEpoch"], restored["revocations"])

	t.Run("epoch_raised", func(t *testing.T) {
		opened := m11GatewayLines(t, restoreAt, "queue_restore_opened")
		if len(opened) != 1 {
			t.Fatalf("the gateway log holds %d queue_restore_opened lines after the restore of %s, want one", len(opened), backup.Name)
		}
		copyEpoch, newEpoch := number(opened[0], "oldEpoch"), number(opened[0], "newEpoch")
		if newEpoch <= copyEpoch {
			t.Errorf("the queue epoch of the restored store is %.0f, want it above the epoch %.0f of the copy", newEpoch, copyEpoch)
		}
		if newEpoch <= float64(epochBefore) {
			t.Errorf("the queue epoch of the restored store is %.0f, want it above the epoch %d before the restore", newEpoch, epochBefore)
		}
		if number(restored, "oldEpoch") != copyEpoch || number(restored, "newEpoch") != newEpoch {
			t.Errorf("queue_restored names the epochs %v and %v, want %.0f and %.0f of queue_restore_opened", restored["oldEpoch"], restored["newEpoch"], copyEpoch, newEpoch)
		}
		waitFor(t, "the gateway status to show the new epoch and no restoring state", m11QueueSyncWait, func() (bool, string) {
			s := gwStatus(t)
			return !s.Restoring && float64(s.Epoch) >= newEpoch, fmt.Sprintf("epoch %d, restoring %v", s.Epoch, s.Restoring)
		})
	})

	t.Run("revocation_reapplied", func(t *testing.T) {
		if n := number(restored, "revocations"); n != 1 {
			t.Errorf("queue_restored names %.0f revocations, want 1", n)
		}
		m9GatewayHelloRefused(t, m9Cell, restoredAt, m9IslandRefuseBound)
		// The celld of the revoked cell holds no valid SVID by now, so the hello of the test is the probe and this check is a guard.
		for _, l := range m11GatewayLines(t, restoreAt, "stream_open") {
			if l.str("cell") == m9Cell {
				t.Errorf("the gateway opened a stream of the revoked cell %s at %s", m9Cell, l.str("time"))
			}
		}
		if held := m9Held(t); held[m9Cell] != id {
			t.Errorf("envd holds %v, want the entry %s of %s", held, id, m9Cell)
		}
	})

	t.Run("others_resume", func(t *testing.T) {
		waitFor(t, "the gateway to hold a stream of "+m9Witness+" again", m11QueueSyncWait, func() (bool, string) {
			s := gwStatus(t)
			opened := 0
			for _, l := range m11GatewayLines(t, restoreAt, "stream_open") {
				if l.str("cell") == m9Witness && lineTime(l).After(restoredAt) {
					opened++
				}
			}
			return s.Streams[m9Witness] >= 1 && opened > 0, fmt.Sprintf("streams %v, stream_open lines after queue_restored %d", s.Streams, opened)
		})
		opID, envelope, err := m9SignOp(m9Witness, "m11 queue restore "+randomHex(t, 3), m9OpTTL)
		if err != nil {
			t.Fatal(err)
		}
		if err := m9Enqueue(m9Witness, envelope); err != nil {
			t.Fatal(err)
		}
		waitFor(t, "the operation "+opID+" to apply once in "+m9Witness, m11QueueApplyWait, func() (bool, string) {
			n := demoLogCount(t, m9Witness, opID)
			return n == 1, fmt.Sprintf("demo-log holds %d lines of it", n)
		})
		time.Sleep(m11QueueOnceWait)
		for what, id := range map[string]string{"the operation done before the backup": doneID, "the operation queued after the restore": opID} {
			if n := demoLogCount(t, m9Witness, id); n != 1 {
				t.Errorf("demo-log of %s holds %d lines of %s (%s) after %s, want 1", m9Witness, n, id, what, m11QueueOnceWait)
			}
		}
		if st := opRecordState(t, m9Witness, doneID); st != "reported" {
			t.Errorf("the record op-%s in %s is in the state %q, want reported", doneID, m9Witness, st)
		}
		if st := opRecordState(t, m9Witness, opID); st != "applied" && st != "reported" {
			t.Errorf("the record op-%s in %s is in the state %q", opID, m9Witness, st)
		}
	})
	t.Logf("gate check 4: the restore of the gateway queue store %s ended with the revocation of %s applied", backup.Name, m9Cell)
}
