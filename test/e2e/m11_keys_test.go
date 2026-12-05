//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

const (
	// m11KeysNew is the number of public keys that the test adds, one above the most that one key check accepts.
	m11KeysNew = 3
	// m11KeysHeldWait is the time that the API server has to restart and that mgmtd has to hold the keys.
	m11KeysHeldWait = 5 * time.Minute
)

// m11AddPublicKeys adds m11KeysNew verification keys to the API server of a cell in one edit of the manifest. The keys come from one
// file with one PEM block each, which the repair deletes with the test key. The signing key stays. It returns the key ID that the
// API server published before and the new key IDs. The cleanup runs repairAPIServer.
func m11AddPublicKeys(t *testing.T, cell string) (oldKID string, added []string) {
	t.Helper()
	node := cell + "-control-plane"
	oldKIDs := apiKIDs(t, cell)
	if len(oldKIDs) != 1 {
		t.Fatalf("the API server of %s verifies keys %v, want one key before the test", cell, oldKIDs)
	}
	manifest, err := dockerExec(t, node, "", "cat", apiserverManifest)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(manifest, testKeyPath) {
		t.Fatalf("%s on %s still names %s from an earlier run. %s", apiserverManifest, node, testKeyPath, repairHint)
	}
	if strings.Count(manifest, saVerifyFlag) != 1 {
		t.Fatalf("%s on %s does not hold the service account key flag exactly once", apiserverManifest, node)
	}
	edited := strings.Replace(manifest, saVerifyFlag, saVerifyFlag+"    - --service-account-key-file="+testKeyPath+".pub\n", 1)
	if _, err := dockerExec(t, node, "", "sh", "-c", "umask 077 && test ! -e "+savedManifest+" && cp "+apiserverManifest+" "+savedManifest); err != nil {
		t.Fatalf("save %s on %s to %s, which must not exist yet: %v. %s", apiserverManifest, node, savedManifest, err, repairHint)
	}
	t.Cleanup(func() { repairAPIServer(t) })
	gen := fmt.Sprintf("umask 077 && for i in $(seq %d); do openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 2>/dev/null | openssl pkey -pubout; done > %s.pub",
		m11KeysNew, testKeyPath)
	if _, err := dockerExec(t, node, "", "sh", "-c", gen); err != nil {
		t.Fatalf("make the public keys on %s: %v", node, err)
	}
	writeNodeFile(t, node, apiserverManifest, edited)
	waitFor(t, fmt.Sprintf("the API server of %s to publish %d keys and to sign with the old key", cell, m11KeysNew+1), apiserverWait, func() (bool, string) {
		kids, err := apiKIDsOnce(t, cell)
		if err != nil {
			return false, err.Error()
		}
		signing, err := signingKID(t, cell)
		if err != nil {
			return false, err.Error()
		}
		added = slices.DeleteFunc(slices.Clone(kids), func(k string) bool { return k == oldKIDs[0] })
		return len(kids) == m11KeysNew+1 && slices.Contains(kids, oldKIDs[0]) && signing == oldKIDs[0],
			fmt.Sprintf("keys %v, signing key %s", kids, signing)
	})
	slices.Sort(added)
	return oldKIDs[0], added
}

// m11HeldFor returns the held cluster keys that mgmt -- keys held lists for a cell, and whether it lists any.
func m11HeldFor(t *testing.T, cell string) (mgmtapi.HeldKeysView, approve.KeyChange, bool) {
	t.Helper()
	var held []mgmtapi.HeldKeysView
	if out := mgmtCtl(t, "keys", "held"); json.Unmarshal([]byte(out), &held) != nil {
		t.Fatalf("mgmt -- keys held printed %q, want a list", out)
	}
	for _, h := range held {
		if h.Cell != cell {
			continue
		}
		var stmt approve.KeyChange
		if err := json.Unmarshal(h.Statement, &stmt); err != nil {
			t.Fatalf("the statement of the held keys of %s is no key-change statement: %v", cell, err)
		}
		return h, stmt, true
	}
	return mgmtapi.HeldKeysView{}, approve.KeyChange{}, false
}

// TestM11ManyNewKeysNeedApprover adds three public keys to the API server of dev-cell-1, one above the most that a key check adopts, and
// shows that mgmtd holds them. An approver with the role app cannot release them, and one with the role platform can. The record keeps its
// keys until the approval. The cleanup runs gate-m2-repair.sh, which puts back the API server and the record.
func TestM11ManyNewKeysNeedApprover(t *testing.T) {
	const cell = rejectCell
	m10Need(t)
	const platform, app = "approver-b", "approver-c"
	dir := m10View(t)
	rolesOf := func(id string) []string {
		i := slices.IndexFunc(dir.Approvers, func(a mgmtapi.ApproverView) bool { return a.ID == id })
		if i < 0 {
			t.Fatalf("the directory of mgmtd holds no approver %s. Read it with: mise run mgmt -- approvers get", id)
		}
		return dir.Approvers[i].Roles
	}
	if roles := rolesOf(platform); !slices.Contains(roles, "platform") {
		t.Fatalf("the directory gives %s the roles %v, want platform", platform, roles)
	}
	if roles := rolesOf(app); slices.Contains(roles, "platform") {
		t.Fatalf("the directory gives %s the roles %v, want no platform", app, roles)
	}
	if res := keyCheck(t, cell); res != "unchanged" && res != "rate_limited" {
		t.Fatalf("the first key check of %s answered %q, want unchanged or rate_limited. %s", cell, res, repairHint)
	}
	if _, _, ok := m11HeldFor(t, cell); ok {
		t.Fatalf("mgmtd holds cluster keys of %s before the test. %s", cell, repairHint)
	}
	before := cellStatusOf(t, cell)
	if len(before.Kids) != 1 {
		t.Fatalf("the record of %s lists the key IDs %v, want one", cell, before.Kids)
	}

	if kids := apiKIDs(t, cell); !slices.Equal(before.Kids, kids) {
		t.Fatalf("the record of %s lists %v, and the API server publishes %v before the test", cell, before.Kids, kids)
	}

	_, added := m11AddPublicKeys(t, cell)

	t.Run("held", func(t *testing.T) {
		called := time.Now().Add(-logMargin)
		var res string
		waitFor(t, "the key check of "+cell+" to answer keys_held", m11KeysHeldWait, func() (bool, string) {
			out, err := mgmtCtlErr("keycheck", "--cell", cell)
			if err != nil {
				return false, err.Error()
			}
			var r struct {
				Result string `json:"result"`
			}
			if json.Unmarshal([]byte(out), &r) != nil {
				return false, out
			}
			res = r.Result
			return res == mgmtapi.ReasonKeysHeld, "result " + res
		})
		waitFor(t, "the mgmtd log to hold the key_check line with keys_held for "+cell, 30*time.Second, func() (bool, string) {
			lines, err := keyCheckLinesErr(t, called, cell)
			if err != nil {
				return false, err.Error()
			}
			for _, l := range lines {
				if l.str("result") == mgmtapi.ReasonKeysHeld && l.str("via") == "manual" {
					return true, ""
				}
			}
			return false, fmt.Sprintf("%d key_check lines since the call", len(lines))
		})
		after := cellStatusOf(t, cell)
		if !slices.Equal(after.Kids, before.Kids) || after.Record.Compare(before.Record) != 0 {
			t.Errorf("the record of %s lists %v at %v after the hold, want %v at %v", cell, after.Kids, after.Record, before.Kids, before.Record)
		}
		if after.LastCheck != mgmtapi.ReasonKeysHeld {
			t.Errorf("the status of %s shows lastCheck %q, want %s", cell, after.LastCheck, mgmtapi.ReasonKeysHeld)
		}
		h, stmt, ok := m11HeldFor(t, cell)
		if !ok {
			t.Fatalf("mgmt -- keys held lists no keys of %s", cell)
		}
		got := slices.Clone(stmt.Added)
		slices.Sort(got)
		if !slices.Equal(got, added) || !m11HeldSHA.MatchString(h.JWKSSHA256) || stmt.JWKSSHA256 != h.JWKSSHA256 || stmt.Cell != cell {
			t.Errorf("the hold of %s names the keys %v with digest %s, want the keys %v the API server published", cell, got, h.JWKSSHA256, added)
		}
	})

	t.Run("app_approver_refused", func(t *testing.T) {
		held, _, ok := m11HeldFor(t, cell)
		if !ok {
			t.Skip("no hold to approve, see the held subtest")
		}
		out, err := m8Command(t, m10Bound, "", "run", "approve", "--", "keys", "--cell", cell, "--as", app, "--yes", "--print-only")
		if err != nil {
			t.Fatalf("approve -- keys --print-only as %s: %v\n%s", app, err, out)
		}
		var signed struct {
			Sig string `json:"sig"`
		}
		if err := json.Unmarshal([]byte(m10LastJSON(out)), &signed); err != nil || signed.Sig == "" {
			t.Fatalf("approve -- keys --print-only printed %q, want a signature", out)
		}
		out, err = m8Command(t, m10Bound, signed.Sig, "run", "mgmt", "--", "keys", "approve", "--cell", cell, "--id", app)
		if err == nil {
			t.Fatalf("mgmtd accepted the release of the keys of %s as %s: %s", cell, app, out)
		}
		var refusal struct {
			Reason string `json:"reason"`
			Error  string `json:"error"`
		}
		want := mgmtapi.ReasonApprovalMissing + ": " + approve.DetailRole
		if json.Unmarshal([]byte(m10LastJSON(out)), &refusal) != nil || refusal.Reason != mgmtapi.ReasonApprovalMissing || refusal.Error != want {
			t.Errorf("mgmt -- keys approve as %s printed %q, want the reason %s and the error %q", app, out, mgmtapi.ReasonApprovalMissing, want)
		}
		again, _, ok := m11HeldFor(t, cell)
		if !ok || again.JWKSSHA256 != held.JWKSSHA256 {
			t.Errorf("the hold of %s is %+v after the refusal, want the hold with digest %s", cell, again, held.JWKSSHA256)
		}
		if now := cellStatusOf(t, cell); !slices.Equal(now.Kids, before.Kids) || now.Record.Compare(before.Record) != 0 {
			t.Errorf("the record of %s lists %v at %v after the refusal, want %v at %v", cell, now.Kids, now.Record, before.Kids, before.Record)
		}
	})

	t.Run("platform_approver", func(t *testing.T) {
		if _, _, ok := m11HeldFor(t, cell); !ok {
			t.Skip("no hold to approve, see the held subtest")
		}
		started := time.Now().Add(-logMargin)
		out, err := m8Command(t, m10Bound, "", "run", "approve", "--", "keys", "--cell", cell, "--as", platform, "--yes")
		if err != nil {
			t.Fatalf("approve -- keys as %s: %v\n%s", platform, err, out)
		}
		kids := apiKIDs(t, cell)
		after := cellStatusOf(t, cell)
		slices.Sort(kids)
		got := slices.Clone(after.Kids)
		slices.Sort(got)
		if !slices.Equal(got, kids) || len(got) != m11KeysNew+1 {
			t.Errorf("the record of %s lists %v after the approval, want the %d key IDs %v of the API server", cell, got, m11KeysNew+1, kids)
		}
		if !afterRevision(after.Record, before.Record) || after.LastCheck != "keys_updated" {
			t.Errorf("the record of %s is at %v with lastCheck %q after the approval, want a revision after %v and keys_updated", cell, after.Record, after.LastCheck, before.Record)
		}
		if _, _, ok := m11HeldFor(t, cell); ok {
			t.Errorf("mgmt -- keys held still lists keys of %s after the approval", cell)
		}
		approved := matching(mgmtdLog(t, started), func(l logLine) bool {
			return l.str("msg") == "keys_approved" && l.str("cell") == cell && l.str("approver") == platform
		})
		if len(approved) == 0 {
			t.Errorf("the mgmtd log holds no keys_approved line of %s for %s", platform, cell)
		}
	})
}
