package scripts

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

// seedChain writes build/keysets/<class>.chain.json with the envelope as its only link.
func seedChain(t *testing.T, build, class string, envelope []byte) string {
	t.Helper()
	dir := filepath.Join(build, "keysets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, class+".chain.json")
	if err := os.WriteFile(file, append(append([]byte("["), envelope...), ']', '\n'), 0o644); err != nil {
		t.Fatal(err)
	}
	return file
}

// chainCounters returns the counter of each link of a chain file, and fails when a link does not name the SHA-256 of the payload before it.
func chainCounters(t *testing.T, file string) []int {
	t.Helper()
	var links []struct {
		Payload string `json:"payload"`
	}
	if err := json.Unmarshal(mustRead(t, file), &links); err != nil {
		t.Fatal(err)
	}
	var counters []int
	prev := ""
	for i, l := range links {
		body, err := base64.StdEncoding.DecodeString(l.Payload)
		if err != nil {
			t.Fatal(err)
		}
		var p struct {
			Version struct{ Counter int }
			Prev    string `json:"previousSHA256"`
		}
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatal(err)
		}
		if i > 0 && p.Prev != prev {
			t.Errorf("link %d names the previous SHA-256 %q, want %q", i, p.Prev, prev)
		}
		sum := sha256.Sum256(body)
		prev = hex.EncodeToString(sum[:])
		counters = append(counters, p.Version.Counter)
	}
	return counters
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// TestKeysetsApproveRecordsChain: the approval that makes mgmtd adopt the planned mgmt-keys set appends it to the chain file and refreshes the
// cache. With no chain file the script writes none.
func TestKeysetsApproveRecordsChain(t *testing.T) {
	t.Parallel()
	for _, seeded := range []bool{true, false} {
		r := newKsRig(t)
		r.holdGenesis(ksRoot(t))
		keys := r.installApprovers()
		r.pendingMgmtKeys("planned")
		file := filepath.Join(r.build, "keysets", "mgmt-keys.chain.json")
		if seeded {
			seedChain(t, r.build, "mgmt-keys", mustRead(t, r.mgmtPath("held-mgmt-keys.env")))
		}
		for _, ak := range keys {
			if out, errOut, code := r.run("keysets.sh", nil, "approve", "--as", ak.id, "--yes"); code != 0 {
				t.Fatalf("approve as %s: exit %d\nstdout %s\nstderr %s", ak.id, code, out, errOut)
			}
			if seeded && ak.id == keys[0].id {
				if got := chainCounters(t, file); !slices.Equal(got, []int{1}) {
					t.Errorf("the first signature changed the chain: %v", got)
				}
			}
		}
		if !seeded {
			if fileExists(file) {
				t.Error("the approval wrote a chain file that did not exist")
			}
			continue
		}
		if got := chainCounters(t, file); !slices.Equal(got, []int{1, 2}) {
			t.Errorf("the chain file holds the counters %v, want 1 and 2", got)
		}
		if got := chainCounters(t, filepath.Join(r.build, "keysets", "mgmt-keys.chain.json")); uint64(got[len(got)-1]) != r.heldClass("mgmt-keys").Set.Version.Counter {
			t.Errorf("the last link %v is not the held set", got)
		}
		if string(mustRead(t, filepath.Join(r.build, "keysets", "mgmt-keys.json"))) == "" {
			t.Error("the cache of the newest set is empty")
		}
	}
}

// TestRotateSigningKeyRecordsChain: a planned rotation appends the staged set and the retire set to the chain file, and an emergency rotation
// appends the quorum set.
func TestRotateSigningKeyRecordsChain(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		args   []string
		env    []string
		seed   bool
		counts []int
	}{
		"planned":   {[]string{"--yes", "--approvers", "approver-a,approver-b"}, nil, true, []int{1, 2, 3}},
		"emergency": {[]string{"--emergency"}, []string{"POC_RECOVERY_SIGNERS=2,4,5"}, true, []int{1, 2}},
		"no file":   {[]string{"--emergency"}, []string{"POC_RECOVERY_SIGNERS=2,4,5"}, false, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRSRig(t)
			r.installApprovers()
			r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
			r.putMgmt("ack-delay", []byte("2"))
			file := filepath.Join(r.build, "keysets", "mgmt-keys.chain.json")
			if tc.seed {
				seedChain(t, r.build, "mgmt-keys", mustRead(t, r.mgmtPath("held-mgmt-keys.env")))
			}
			if out, errOut, code := r.runRotate(tc.env, tc.args...); code != 0 {
				t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
			}
			if !tc.seed {
				if fileExists(file) {
					t.Error("the rotation wrote a chain file that did not exist")
				}
				return
			}
			if got := chainCounters(t, file); !slices.Equal(got, tc.counts) {
				t.Errorf("the chain file holds the counters %v, want %v", got, tc.counts)
			}
		})
	}
}

// TestRotateRootRecordsChain: the add and the retire sets of a root rotation join the env-roots chain file.
func TestRotateRootRecordsChain(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	file := seedChain(t, r.build, "env-roots", mustRead(t, r.mgmtPath("held-env-roots.env")))
	r.runOK(nil)
	if got := chainCounters(t, file); !slices.Equal(got, []int{1, 2, 3}) {
		t.Errorf("the chain file holds the counters %v, want 1, 2 and 3", got)
	}
}

// TestRecoveryKeyRotateRecordsChain: the rotated recovery set joins the recovery chain file.
func TestRecoveryKeyRotateRecordsChain(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	file := seedChain(t, r.build, "recovery", mustRead(t, filepath.Join(r.stub, "mgmt", "held.env")))
	if out, errOut, code := r.run(nil, "rotate", "--index", "2"); code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if got := chainCounters(t, file); !slices.Equal(got, []int{1, 2}) {
		t.Errorf("the chain file holds the counters %v, want 1 and 2", got)
	}
}
