package scripts

import (
	"encoding/base64"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// indexOfCall returns the index of the first call that starts with prefix, at or after from, or -1.
func indexOfCall(calls []string, prefix string, from int) int {
	for i := from; i < len(calls); i++ {
		if strings.HasPrefix(calls[i], prefix) {
			return i
		}
	}
	return -1
}

// TestResumeOrder: resume bumps the epoch, then restores the key sets, then the approver directory, then checks the key of mgmtd, and
// only then polls the status until it shows behind:false. A failed step stops the later steps, and a status that stays behind ends
// the wait with one error line.
func TestResumeOrder(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T) *ksRig {
		r := newKsRig(t)
		gen := r.holdGenesis(ksRoot(t))
		for class, env := range gen {
			r.writeCache(class, env)
		}
		// mgmtd lost its sets: the restore takes them from the cache.
		for _, class := range ksClasses {
			if err := removeFile(r.mgmtPath("held-" + class + ".env")); err != nil {
				t.Fatal(err)
			}
		}
		ksSetNumber(r.stub+"/mgmt", "behind", 2)
		return r
	}
	t.Run("order", func(t *testing.T) {
		t.Parallel()
		r := setup(t)
		out, errOut, code := r.run("mgmt-resume.sh", []string{"STUB_EPOCH_STUB=1"})
		if code != 0 {
			t.Fatalf("resume: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		if res := oneJSON(t, out); res["resumed"] != true || res["behind"] != false {
			t.Fatalf("resume printed %v", res)
		}
		calls := r.calls()
		bump := indexOfCall(calls, "mise run epoch -- bump", 0)
		early := indexOfCall(calls, "mgmt keysets restore", 0)
		if early < 0 || early > bump {
			t.Errorf("mgmtd held no recovery set, so a keysets restore comes before the bump: restore at %d, bump at %d\n%s", early, bump, strings.Join(calls, "\n"))
		}
		restore := indexOfCall(calls, "mise run keysets -- restore", bump+1)
		approvers := indexOfCall(calls, "mise run approvers -- restore", restore+1)
		keyCheck := indexOfCall(calls, "mgmt pubkey", approvers+1)
		status := indexOfCall(calls, "mgmt status", keyCheck+1)
		if bump < 0 || restore < 0 || approvers < 0 || keyCheck < 0 || status < 0 {
			t.Fatalf("the steps are not in order: bump %d, restore %d, approvers %d, key check %d, status %d\n%s", bump, restore, approvers, keyCheck, status, strings.Join(calls, "\n"))
		}
		if got := len(callsWith(calls, "mgmt status")); got != 3 {
			t.Errorf("%d status calls, want 3: two behind and one not behind", got)
		}
		if got := callsWith(calls, "restore "); len(got) != 3 || got[0] != "restore recovery 1.1" {
			t.Errorf("links posted %v, want the recovery set first", got)
		}
		for _, class := range ksClasses {
			if !r.hasHeld(class) {
				t.Errorf("mgmtd holds no %s set after the resume", class)
			}
		}
		if got := callsWith(calls, "mgmt keysets propose"); len(got) != 0 {
			t.Errorf("a key inside the set caused a proposal: %v", got)
		}
	})
	t.Run("a failed step stops the rest", func(t *testing.T) {
		t.Parallel()
		r := setup(t)
		out, _, code := r.run("mgmt-resume.sh", []string{"STUB_EPOCH_STUB=1", "STUB_EPOCH_FAIL=1"})
		if code != 1 {
			t.Fatalf("resume: exit %d, %s", code, out)
		}
		oneJSONLast(t, out)
		calls := r.calls()
		bump := indexOfCall(calls, "mise run epoch -- bump", 0)
		if bump < 0 {
			t.Fatalf("no bump:\n%s", strings.Join(calls, "\n"))
		}
		if got := callsWith(calls[bump+1:], "mgmt "); len(got) != 0 {
			t.Errorf("a step ran after the failed bump: %v", got)
		}
	})
	t.Run("a held recovery set causes no restore before the bump", func(t *testing.T) {
		t.Parallel()
		r := heldRig(t)
		out, errOut, code := r.run("mgmt-resume.sh", []string{"STUB_EPOCH_STUB=1"})
		if code != 0 {
			t.Fatalf("resume: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		calls := r.calls()
		bump := indexOfCall(calls, "mise run epoch -- bump", 0)
		if early := indexOfCall(calls, "mise run keysets -- restore", 0); early >= 0 && early < bump {
			t.Errorf("a keysets restore at %d comes before the bump at %d though mgmtd holds a recovery set\n%s", early, bump, strings.Join(calls, "\n"))
		}
	})
	t.Run("the wait ends", func(t *testing.T) {
		t.Parallel()
		r := setup(t)
		ksSetNumber(r.stub+"/mgmt", "behind", 1000)
		out, _, code := r.run("mgmt-resume.sh", []string{"STUB_EPOCH_STUB=1"}, "--wait", "0")
		if code != 1 || !strings.Contains(out, "still behind") {
			t.Fatalf("resume: exit %d, %s", code, out)
		}
		oneJSON(t, out)
	})
	t.Run("the bump waits for the first reports", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		r.holdGenesis(ksRoot(t))
		ksSetNumber(r.stub+"/mgmt", "no-reports", 2)
		out, errOut, code := r.run("mgmt-resume.sh", []string{"POC_RESUME_WAIT=30"})
		if code != 0 {
			t.Fatalf("resume: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		if got := len(callsWith(r.calls(), "mgmt epoch propose")); got != 3 {
			t.Errorf("%d proposals, want 3: two wait for the reports", got)
		}
		if r.heldEpoch() != 2 {
			t.Errorf("mgmtd holds the epoch %d, want 2", r.heldEpoch())
		}
	})
}

// TestResumeQuorumKeyWhenOutside: when the key of mgmtd is outside the held mgmt-keys set, resume lets the recovery quorum add it
// with an emergency change, and each signer signs only the set that keysetctl built. A key inside the set causes no change and no
// seed read.
func TestResumeQuorumKeyWhenOutside(t *testing.T) {
	t.Parallel()
	t.Run("outside", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		gen := r.holdGenesis(ksRoot(t))
		for class, env := range gen {
			r.writeCache(class, env)
		}
		other, _ := apGen(t)
		set := keyset.Set{Class: keyset.ClassMgmtKeys, Env: recoveryEnv, Version: keyset.Version{Epoch: 1, Counter: 1},
			Keys: []keyset.Key{{ID: keyset.MgmtKeyID(other), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(other)}}}
		env, err := keyset.Sign(set, "recovery-1", r.keys[0].key)
		if err != nil {
			t.Fatal(err)
		}
		env = r.quorumSign(env, 2, 3)
		r.putMgmt("held-mgmt-keys.env", env)
		r.writeCache(keyset.ClassMgmtKeys, env)
		out, errOut, code := r.run("mgmt-resume.sh", []string{"STUB_EPOCH_STUB=1"})
		if code != 0 {
			t.Fatalf("resume: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		calls := r.calls()
		if got := callsWith(calls, "mgmt keysets propose --class mgmt-keys --emergency"); len(got) != 1 {
			t.Fatalf("proposals %v, want one emergency change", got)
		}
		signs := callsWith(calls, "mgmt keysets sign --class mgmt-keys --id ")
		if len(signs) != 3 {
			t.Fatalf("sign calls %v, want three", signs)
		}
		if got := r.seedReads(); !slices.Equal(got, []string{r.keys[0].name, r.keys[1].name, r.keys[2].name}) {
			t.Errorf("seed reads %v, want the seeds of the three signers", got)
		}
		if got := callsWith(calls, "mise run keysetctl -- sign "); len(got) != 3 || !strings.Contains(got[0], "--expect") {
			t.Errorf("keysetctl sign calls %v, want three with --expect", got)
		}
		h := r.heldClass(keyset.ClassMgmtKeys)
		if h.Set.Version.Counter != 2 || len(h.Set.Keys) != 2 || !slices.ContainsFunc(h.Set.Keys, func(k keyset.Key) bool { return k.Data == base64.StdEncoding.EncodeToString(r.mgmtPub()) }) {
			t.Errorf("the mgmt-keys set is %+v, want version 2 with the key of mgmtd", h.Set)
		}
	})
	t.Run("inside", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		gen := r.holdGenesis(ksRoot(t))
		for class, env := range gen {
			r.writeCache(class, env)
		}
		out, errOut, code := r.run("mgmt-resume.sh", []string{"STUB_EPOCH_STUB=1"})
		if code != 0 {
			t.Fatalf("resume: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		if got := callsWith(r.calls(), "mgmt keysets propose"); len(got) != 0 {
			t.Errorf("proposals %v, want none", got)
		}
		if got := r.seedReads(); len(got) != 0 {
			t.Errorf("seed reads %v, want none", got)
		}
	})
	t.Run("a signer that cannot sign leaves a pending set and stops", func(t *testing.T) {
		t.Parallel()
		r := newKsRig(t)
		gen := r.holdGenesis(ksRoot(t))
		for class, env := range gen {
			r.writeCache(class, env)
		}
		other, _ := apGen(t)
		set := keyset.Set{Class: keyset.ClassMgmtKeys, Env: recoveryEnv, Version: keyset.Version{Epoch: 1, Counter: 1},
			Keys: []keyset.Key{{ID: keyset.MgmtKeyID(other), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(other)}}}
		env, _ := keyset.Sign(set, "recovery-1", r.keys[0].key)
		r.putMgmt("held-mgmt-keys.env", r.quorumSign(env, 2, 3))
		out, _, code := r.run("mgmt-resume.sh", []string{"STUB_EPOCH_STUB=1", "STUB_READ_FAIL=1"})
		if code != 1 {
			t.Fatalf("resume: exit %d, %s", code, out)
		}
		if got := callsWith(r.calls(), "mgmt keysets sign "); len(got) != 0 {
			t.Errorf("a signature reached mgmtd: %v", got)
		}
	})
}

func removeFile(p string) error { return os.Remove(p) }

// oneJSONLast parses the last line of the output as one JSON object.
func oneJSONLast(t *testing.T, out string) {
	t.Helper()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	oneJSON(t, lines[len(lines)-1])
}

func (r *ksRig) heldEpoch() int { return ksNumber(r.stub+"/mgmt", "epoch") }

// heldRig is a rig whose mgmtd holds the genesis sets.
func heldRig(t *testing.T) *ksRig {
	t.Helper()
	r := newKsRig(t)
	r.holdGenesis(ksRoot(t))
	return r
}
