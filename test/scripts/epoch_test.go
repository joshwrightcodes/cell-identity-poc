package scripts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// TestEpochBumpThreeSigners: bump proposes the next epoch, reads the seed of each of three signers in its own pipe, and signs the
// statement that keysetctl built. mgmtd answers quorum for the first two signatures and adopts the epoch at the third. The epoch is
// one above the highest epoch that a component reported.
func TestEpochBumpThreeSigners(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		args     []string
		reported int
		want     []string
	}{
		{"default signers", []string{"bump"}, 0, []string{"recovery-1", "recovery-2", "recovery-3"}},
		{"chosen signers and a reported epoch", []string{"bump", "--signers", "2,3,5"}, 4, []string{"recovery-2", "recovery-3", "recovery-5"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newKsRig(t)
			r.holdGenesis(ksRoot(t))
			ksSetNumber(filepathJoin(r.stub, "mgmt"), "reported-epoch", tc.reported)
			out, errOut, code := r.run("epoch.sh", nil, tc.args...)
			if code != 0 {
				t.Fatalf("bump: exit %d\nstdout %s\nstderr %s", code, out, errOut)
			}
			n := max(tc.reported, 1) + 1
			res := oneJSON(t, out)
			if res["bumped"] != true || res["epoch"] != float64(n) {
				t.Fatalf("bump printed %v, want epoch %d", res, n)
			}
			stmt := mustRead(t, r.mgmtPath("epoch-statement.env"))
			body, sigs, err := record.Signatures(stmt, keyset.EpochPayloadType)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(body), `"epoch":`+itoa(n)) {
				t.Errorf("the statement is %s, want epoch %d", body, n)
			}
			var ids []string
			for _, s := range sigs {
				ids = append(ids, s.KeyID)
			}
			if !slices.Equal(ids, tc.want) {
				t.Errorf("the statement is signed by %v, want %v", ids, tc.want)
			}
			var wantReads []string
			for _, id := range tc.want {
				wantReads = append(wantReads, r.keys[int(id[len(id)-1]-'1')].name)
			}
			if got := r.seedReads(); !slices.Equal(got, wantReads) {
				t.Errorf("seed reads %v, want one for each signer in order: %v", got, wantReads)
			}
			signCalls := callsWith(r.calls(), "mgmt epoch sign ")
			if len(signCalls) != 3 {
				t.Errorf("%d sign calls, want 3: %v", len(signCalls), signCalls)
			}
			if got := callsWith(r.calls(), "mise run keysetctl -- sign "); len(got) != 3 || !strings.Contains(got[0], "--expect") {
				t.Errorf("keysetctl sign calls %v, want three with --expect", got)
			}
		})
	}
}

// TestEpochBumpRefusesTwo: a list of fewer or more than three distinct signers, a repeated index and a bad index stop the bump before
// any seed read and before any proposal. mgmtd is not asked to change anything.
func TestEpochBumpRefusesTwo(t *testing.T) {
	t.Parallel()
	for _, list := range []string{"1,2", "1,2,3,4", "1,1,2", "1,2,6", "1;2;3", ""} {
		t.Run("signers "+list, func(t *testing.T) {
			t.Parallel()
			r := newKsRig(t)
			r.holdGenesis(ksRoot(t))
			args := []string{"bump", "--signers", list}
			if list == "" {
				args = []string{"bump"}
				if err := os.Remove(r.keysEnvPath()); err != nil {
					t.Fatal(err)
				}
			}
			out, _, code := r.run("epoch.sh", nil, args...)
			if code != 1 {
				t.Fatalf("bump: exit %d, %s", code, out)
			}
			oneJSON(t, out)
			if got := r.seedReads(); len(got) != 0 {
				t.Errorf("a refused bump read seeds: %v", got)
			}
			if got := callsWith(r.calls(), "mgmt epoch "); len(got) != 0 {
				t.Errorf("a refused bump called mgmtd: %v", got)
			}
		})
	}
	t.Run("the setting holds two", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		r.holdGenesis(ksRoot(t))
		out, _, code := r.run("epoch.sh", []string{"POC_RECOVERY_SIGNERS=1,2"}, "bump")
		if code != 1 || len(r.seedReads()) != 0 {
			t.Fatalf("bump: exit %d, %s, reads %v", code, out, r.seedReads())
		}
	})
}

// TestEpochBumpSignsOnlyBuiltStatement: a mgmtd that holds another statement than the one that was asked for gets no signature.
// The statement that keysetctl built differs from the pending one, so each keysetctl sign refuses, and no signature reaches mgmtd.
func TestEpochBumpSignsOnlyBuiltStatement(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	out, _, code := r.run("epoch.sh", []string{"STUB_EPOCH_SWAP=1"}, "bump")
	if code != 1 {
		t.Fatalf("bump: exit %d, %s", code, out)
	}
	oneJSON(t, out)
	if got := callsWith(r.calls(), "mgmt epoch sign "); len(got) != 0 {
		t.Fatalf("mgmtd got signatures: %v", got)
	}
	if _, err := os.Stat(r.mgmtPath("epoch-statement.env")); err == nil {
		t.Error("mgmtd holds a statement")
	}
	if got := callsWith(r.calls(), "mise run keysetctl -- sign "); len(got) != 1 || !strings.Contains(got[0], "--expect") {
		t.Errorf("keysetctl sign calls %v, want one refused call with --expect", got)
	}
}

// TestEpochShow: show prints the held epoch, the highest reported epoch and the epoch that a bump proposes, and changes nothing.
func TestEpochShow(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	ksSetNumber(filepathJoin(r.stub, "mgmt"), "reported-epoch", 6)
	out, errOut, code := r.run("epoch.sh", nil, "show")
	if code != 0 {
		t.Fatalf("show: exit %d\n%s\n%s", code, out, errOut)
	}
	res := oneJSON(t, out)
	if res["epoch"] != float64(0) || res["reported"] != float64(6) || res["next"] != float64(7) || res["pending"] != false {
		t.Fatalf("show printed %v", res)
	}
	if got := callsWith(r.calls(), "mgmt epoch propose"); len(got) != 0 || len(r.seedReads()) != 0 {
		t.Errorf("show changed something: %v", r.calls())
	}
}

func filepathJoin(parts ...string) string { return filepath.Join(parts...) }
func itoa(n int) string                   { return strconv.Itoa(n) }

// TestEpochBumpAboveHiddenFloor: the floor of mgmtd is above every reported epoch. A version mark in the status raises the next
// epoch, and a floor that no mark shows is met by a new proposal one epoch higher, three attempts at most.
func TestEpochBumpAboveHiddenFloor(t *testing.T) {
	t.Parallel()
	t.Run("a version mark above the reported epochs", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		r.holdGenesis(ksRoot(t))
		ksSetNumber(filepathJoin(r.stub, "mgmt"), "floor-mark", 8)
		out, errOut, code := r.run("epoch.sh", nil, "bump")
		if code != 0 {
			t.Fatalf("bump: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		if res := oneJSON(t, out); res["epoch"] != float64(9) {
			t.Fatalf("bump printed %v, want epoch 9", res)
		}
		if got := callsWith(r.calls(), "mgmt epoch propose"); len(got) != 1 {
			t.Errorf("proposals %v, want one", got)
		}
	})
	t.Run("a floor that no mark shows", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		r.holdGenesis(ksRoot(t))
		ksSetNumber(filepathJoin(r.stub, "mgmt"), "hidden-floor", 3)
		out, errOut, code := r.run("epoch.sh", nil, "bump")
		if code != 0 {
			t.Fatalf("bump: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		if res := oneJSON(t, out); res["epoch"] != float64(4) {
			t.Fatalf("bump printed %v, want epoch 4", res)
		}
		if got := callsWith(r.calls(), "mgmt epoch propose"); len(got) != 3 {
			t.Errorf("proposals %v, want 3 (epochs 2, 3 and 4)", got)
		}
	})
	t.Run("a floor that stays above three attempts", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		r.holdGenesis(ksRoot(t))
		ksSetNumber(filepathJoin(r.stub, "mgmt"), "hidden-floor", 9)
		out, _, code := r.run("epoch.sh", nil, "bump")
		if code != 1 || len(r.seedReads()) != 0 {
			t.Fatalf("bump: exit %d, %s, reads %v", code, out, r.seedReads())
		}
		if res := oneJSON(t, out); !strings.Contains(res["error"].(string), "below its floor") {
			t.Errorf("bump printed %v", res)
		}
		if got := callsWith(r.calls(), "mgmt epoch propose"); len(got) != 3 {
			t.Errorf("proposals %v, want 3", got)
		}
	})
}

// TestEpochShowPrintsTheFloor: show counts the version marks of the status too.
func TestEpochShowPrintsTheFloor(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	ksSetNumber(filepathJoin(r.stub, "mgmt"), "floor-mark", 8)
	out, errOut, code := r.run("epoch.sh", nil, "show")
	if code != 0 {
		t.Fatalf("show: exit %d\n%s\n%s", code, out, errOut)
	}
	if res := oneJSON(t, out); res["reported"] != float64(8) || res["next"] != float64(9) {
		t.Fatalf("show printed %v", res)
	}
}

// TestEpochBumpReplacesPartialStatement: a statement with one signature stays pending after a failed run. A second bump proposes a
// new statement, signs only that one, and the epoch rises.
func TestEpochBumpReplacesPartialStatement(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	stale, err := json.Marshal(keyset.Statement{Env: recoveryEnv, Epoch: 2, IssuedAt: time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	env, err := record.SignEnvelopeAs(keyset.EpochPayloadType, "mgmtd", stale, r.mgmt)
	if err != nil {
		t.Fatal(err)
	}
	if env, err = record.AddSignature(env, keyset.EpochPayloadType, "recovery-1", r.keys[0].key); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.mgmtPath("epoch-pending.env"), env, 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := r.run("epoch.sh", nil, "bump")
	if code != 0 {
		t.Fatalf("bump: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if res := oneJSON(t, out); res["bumped"] != true || res["epoch"] != float64(2) {
		t.Fatalf("bump printed %v", res)
	}
	_, sigs, err := record.Signatures(mustRead(t, r.mgmtPath("epoch-statement.env")), keyset.EpochPayloadType)
	if err != nil || len(sigs) != 3 {
		t.Fatalf("the statement holds %d signatures, err %v, want 3", len(sigs), err)
	}
	if got := callsWith(r.calls(), "mgmt epoch sign "); len(got) != 3 {
		t.Errorf("sign calls %v, want 3", got)
	}
}

// TestEpochBumpLowerAtSign: a floor that rises after the proposal makes mgmtd refuse the third signature as lower. The bump stops with
// a message that names the floor and does not claim an epoch.
func TestEpochBumpLowerAtSign(t *testing.T) {
	t.Parallel()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	ksSetNumber(filepathJoin(r.stub, "mgmt"), "floor-at-sign", 5)
	out, _, code := r.run("epoch.sh", nil, "bump")
	if code != 1 {
		t.Fatalf("bump: exit %d, %s", code, out)
	}
	if res := oneJSON(t, out); !strings.Contains(res["error"].(string), "below its floor") {
		t.Errorf("bump printed %v", res)
	}
	if _, err := os.Stat(r.mgmtPath("epoch-statement.env")); err == nil {
		t.Error("mgmtd holds a statement")
	}
}
