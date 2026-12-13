package scripts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// apKubectl answers `get configmap approval-state` for the live cells of restore: $STUB_DIR/cells/<cell>.json is the directory envelope that
// the approval-state of that cell holds.
const apKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
ctx=""
for ((i = 1; i <= $#; i++)); do [[ "${!i}" == --context ]] && { j=$((i + 1)); ctx="${!j}"; }; done
[[ " $* " == *" get configmap approval-state "* ]] || exit 0
cat "$STUB_DIR/cells/${ctx#kind-}.json" 2>/dev/null || true
`

func (r *apRig) withKubectl() {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Join(r.stub, "cells"), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.bin, "kubectl"), []byte(apKubectl), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

func (r *apRig) noDirectory() {
	r.t.Helper()
	if err := os.Remove(filepath.Join(r.stub, "mgmt", "held.env")); err != nil {
		r.t.Fatal(err)
	}
}

func (r *apRig) heldEnvelope() []byte {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.stub, "mgmt", "held.env"))
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

func (r *apRig) cache() string {
	b, err := os.ReadFile(filepath.Join(r.build, "approvers", "directory.json"))
	if err != nil {
		return ""
	}
	return compact(r.t, b)
}

// compact returns the JSON value in the canonical key order of encoding/json, so two texts of one value compare equal.
func compact(t *testing.T, b []byte) string {
	t.Helper()
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(v)
	return string(out)
}

// TestApproversInitSignsEach: init makes the genesis from keys.env, reads each seed once, lets each approver sign, and posts it. mgmtd adopts
// the directory, and the cache holds the envelope. A second init and a keys.env with one approver both refuse before any seed read.
func TestApproversInitSignsEach(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	r.noDirectory()
	out, errOut, code := r.runS("approvers.sh", nil, "init")
	if code != 0 {
		t.Fatalf("init: exit %d\n%s\n%s", code, out, errOut)
	}
	reads := r.callsOf("secret-read")
	if len(reads) != 3 {
		t.Fatalf("%d seed reads, want one for each of the three approvers: %v", len(reads), reads)
	}
	for _, k := range r.keys {
		if !slices.Contains(reads, "secret-read "+k.name) {
			t.Errorf("no read of %s: %v", k.name, reads)
		}
	}
	held := r.held()
	if held.Directory.Version != (approve.Version{Epoch: 1, Counter: 1}) || len(held.Directory.Approvers) != 3 {
		t.Fatalf("mgmtd holds %+v, want the genesis of three approvers", held.Directory)
	}
	for i, a := range held.Directory.Approvers {
		if !a.PublicKey.Equal(r.keys[i].key.Public()) || !slices.Equal(a.Roles, r.keys[i].roles) {
			t.Errorf("approver %s: key or roles differ from keys.env", a.ID)
		}
	}
	if got := r.cache(); got != compact(t, r.heldEnvelope()) {
		t.Errorf("directory.json holds %q, want the adopted envelope", got)
	}
	if !strings.Contains(out, `"initialized":true`) {
		t.Errorf("init printed %q", out)
	}
	before := len(r.callsOf("secret-read"))
	if out, _, code := r.runS("approvers.sh", nil, "init"); code == 0 || !strings.Contains(out, "holds a directory") {
		t.Errorf("a second init: exit %d, output %q, want a refusal", code, out)
	}
	if len(r.callsOf("secret-read")) != before {
		t.Error("a refused init read a seed")
	}

	t.Run("one approver is too few", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.noDirectory()
		keys := r.keysEnv()
		lines := strings.Split(strings.TrimSpace(keys), "\n")
		if err := os.WriteFile(filepath.Join(r.build, "approvers", "keys.env"), []byte(strings.Join(lines[:4], "\n")+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, _, code := r.runS("approvers.sh", nil, "init"); code == 0 || len(r.callsOf("secret-read")) != 0 {
			t.Errorf("exit %d, output %q, reads %v, want a refusal before any read", code, out, r.callsOf("secret-read"))
		}
	})
}

// TestApproversProposeTwoSigners: a proposal is signed by POC_APPROVER and one other approver of the directory, never by the approver that the
// change removes. mgmtd adopts it and the cache follows. Each refusal comes before a seed read.
func TestApproversProposeTwoSigners(t *testing.T) {
	t.Parallel()
	newKey := apPubB64(t)
	t.Run("add", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		out, errOut, code := r.runS("approvers.sh", []string{"POC_APPROVER=approver-b"}, "propose", "--add", "approver-d:app:"+newKey)
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
		h := r.held()
		if h.Directory.Version.Counter != 2 || len(h.Directory.Approvers) != 4 || h.Directory.Approvers[3].ID != "approver-d" {
			t.Fatalf("mgmtd holds %+v, want version 2 with approver-d", h.Directory)
		}
		reads := r.callsOf("secret-read")
		want := []string{"secret-read " + r.keys[1].name, "secret-read " + r.keys[0].name}
		if !slices.Equal(reads, want) {
			t.Errorf("reads %v, want the seeds of approver-b and approver-a only: %v", reads, want)
		}
		for _, id := range []string{"approver-b", "approver-a"} {
			if firstCall(r.calls(), "mgmt approvers approve --id "+id) < 0 {
				t.Errorf("no approval of %s", id)
			}
		}
		if got := r.cache(); got != compact(t, r.heldEnvelope()) {
			t.Errorf("directory.json holds %q, want the adopted envelope", got)
		}
	})
	t.Run("remove never takes the signature of the removed approver", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		out, errOut, code := r.runS("approvers.sh", []string{"POC_APPROVER=approver-a"}, "propose", "--remove", "approver-b")
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
		h := r.held()
		if len(h.Directory.Approvers) != 2 || h.Directory.Approvers[0].ID != "approver-a" || h.Directory.Approvers[1].ID != "approver-c" {
			t.Fatalf("mgmtd holds %+v, want approver-a and approver-c", h.Directory.Approvers)
		}
		if reads := r.callsOf("secret-read"); !slices.Equal(reads, []string{"secret-read " + r.keys[0].name, "secret-read " + r.keys[2].name}) {
			t.Errorf("reads %v, want approver-a and approver-c", reads)
		}
	})
	t.Run("role", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		out, errOut, code := r.runS("approvers.sh", []string{"POC_APPROVER=approver-a"}, "propose", "--role", "approver-c:platform")
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
		h := r.held()
		if h.Directory.Version.Counter != 2 || !slices.Equal(h.Directory.Approvers[2].Roles, []string{"platform"}) || !h.Directory.Approvers[2].PublicKey.Equal(r.keys[2].key.Public()) {
			t.Fatalf("mgmtd holds %+v, want approver-c with the role platform and the same key", h.Directory)
		}
	})
	t.Run("a pending directory that differs from the proposal is signed by nobody", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		out, _, code := r.runS("approvers.sh", []string{"POC_APPROVER=approver-a", "STUB_PROPOSE_OTHER=1"}, "propose", "--add", "approver-d:app:"+newKey)
		if code == 0 || !strings.Contains(out, "not the directory that this run proposed") {
			t.Fatalf("exit %d, output %q, want a refusal", code, out)
		}
		if reads := r.callsOf("secret-read"); len(reads) != 0 {
			t.Errorf("a seed was read for a directory that nobody proposed: %v", reads)
		}
		if firstCall(r.calls(), "approvers approve") >= 0 {
			t.Errorf("an approval reached mgmtd:\n%s", strings.Join(r.calls(), "\n"))
		}
	})
	refuse := func(name string, prep func(r *apRig), env []string, args ...string) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newApRig(t)
			r.install()
			if prep != nil {
				prep(r)
			}
			out, _, code := r.runS("approvers.sh", env, append([]string{"propose"}, args...)...)
			if code == 0 {
				t.Fatalf("exit 0, output %q, want a refusal", out)
			}
			if reads := r.callsOf("secret-read"); len(reads) != 0 {
				t.Errorf("a refused proposal read the secret manager: %v", reads)
			}
			if firstCall(r.calls(), "approvers propose") >= 0 {
				t.Errorf("a refused proposal reached mgmtd:\n%s", strings.Join(r.calls(), "\n"))
			}
		})
	}
	refuse("the removed approver is POC_APPROVER", nil, []string{"POC_APPROVER=approver-c"}, "--remove", "approver-c")
	refuse("an unknown approver", nil, []string{"POC_APPROVER=approver-a"}, "--remove", "approver-z")
	refuse("POC_APPROVER is no approver of the directory", nil, []string{"POC_APPROVER=approver-z"}, "--add", "approver-d:app:"+newKey)
	refuse("two changes at once", nil, []string{"POC_APPROVER=approver-a"}, "--remove", "approver-c", "--role", "approver-b:app")
	refuse("a bad key", nil, []string{"POC_APPROVER=approver-a"}, "--add", "approver-d:app:AAAA")
	refuse("a pending change", func(r *apRig) {
		held := r.heldEnvelope()
		if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "pending.env"), held, 0o644); err != nil {
			t.Fatal(err)
		}
	}, []string{"POC_APPROVER=approver-a"}, "--remove", "approver-c")
}

// TestApproversCacheHoldsVerifiedDirectories: the restore cache takes only a directory that this run built or proposed. show never writes it, a
// forced directory never reaches it, and an adopted payload that differs from the proposal is not cached. The approvers refuse a pending
// payload that has the same value as the proposal in other bytes.
func TestApproversCacheHoldsVerifiedDirectories(t *testing.T) {
	t.Parallel()
	t.Run("show writes nothing, and a forced directory is not restored", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		h := r.held()
		next := h.Directory
		next.Version.Counter, next.PreviousSHA256 = 2, h.PayloadSHA256
		evil, _ := apGen(t)
		next.Approvers = append(next.Approvers, approve.Approver{ID: "zz-evil", Roles: []string{"platform"}, PublicKey: evil})
		forced, err := approve.SignDirectory(next, approve.KeyIDMgmt, r.mgmt)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "held.env"), forced, 0o644); err != nil {
			t.Fatal(err)
		}
		if out, errOut, code := r.runS("approvers.sh", nil, "show"); code != 0 {
			t.Fatalf("show: exit %d\n%s\n%s", code, out, errOut)
		}
		if _, err := os.Stat(filepath.Join(r.build, "approvers", "directory.json")); err == nil {
			t.Fatal("show wrote the cache")
		}
		r.withKubectl()
		r.noDirectory()
		if out, _, code := r.runS("approvers.sh", nil, "restore"); code == 0 {
			t.Fatalf("restore took a directory from the cache of a forced view: %s", out)
		}
	})
	t.Run("an adopted payload that differs from the proposal is not cached", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		out, _, code := r.runS("approvers.sh", []string{"POC_APPROVER=approver-b", "STUB_ADOPT_REORDER=1"}, "propose", "--add", "approver-d:app:"+apPubB64(t))
		if code == 0 || !strings.Contains(out, "not the one this run proposed") {
			t.Fatalf("exit %d, output %q, want a refusal", code, out)
		}
		if _, err := os.Stat(filepath.Join(r.build, "approvers", "directory.json")); err == nil {
			t.Error("the cache holds a directory that this run did not propose")
		}
	})
	t.Run("a pending payload with other bytes is signed by nobody", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		out, _, code := r.runS("approvers.sh", []string{"POC_APPROVER=approver-b", "STUB_PROPOSE_REORDER=1"}, "propose", "--add", "approver-d:app:"+apPubB64(t))
		if code == 0 {
			t.Fatalf("exit 0, output %q, want a refusal", out)
		}
		if firstCall(r.calls(), "approvers approve") >= 0 {
			t.Errorf("an approval reached mgmtd:\n%s", strings.Join(r.calls(), "\n"))
		}
	})
}

// TestApproversRestoreFromCache: restore puts the cached directory back into a mgmtd that lost its state, with no cluster read. Without a cache it
// takes the directory of the live cell with the highest version, and without both it stops.
func TestApproversRestoreFromCache(t *testing.T) {
	t.Parallel()
	t.Run("cache", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.withKubectl()
		env := r.heldEnvelope()
		if err := os.MkdirAll(filepath.Join(r.build, "approvers"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.build, "approvers", "directory.json"), append([]byte(compact(t, env)), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		r.noDirectory()
		out, errOut, code := r.runS("approvers.sh", nil, "restore")
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
		if got := compact(t, r.heldEnvelope()); got != compact(t, env) {
			t.Errorf("mgmtd holds %s, want the cached envelope", got)
		}
		if firstCall(r.calls(), "kubectl") >= 0 || len(r.callsOf("secret-read")) != 0 {
			t.Errorf("restore from the cache read a cluster or a seed:\n%s", strings.Join(r.calls(), "\n"))
		}
		// Restore twice changes nothing and still succeeds.
		if _, _, code := r.runS("approvers.sh", nil, "restore"); code != 0 {
			t.Errorf("the second restore failed: exit %d", code)
		}
	})
	t.Run("live cell", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.withKubectl()
		v1 := r.heldEnvelope()
		h := r.held()
		next := h.Directory
		next.Version.Counter, next.PreviousSHA256 = 2, h.PayloadSHA256
		v2, err := approve.SignDirectory(next, approve.KeyIDMgmt, r.mgmt)
		if err != nil {
			t.Fatal(err)
		}
		for _, k := range r.keys[:2] {
			if v2, err = record.AddSignature(v2, approve.DirectoryPayloadType, k.id, k.key); err != nil {
				t.Fatal(err)
			}
		}
		for cell, env := range map[string][]byte{"dev-cell-1": v1, "dev-cell-2": v2} {
			if err := os.WriteFile(filepath.Join(r.stub, "cells", cell+".json"), env, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r.noDirectory()
		out, errOut, code := r.runS("approvers.sh", nil, "restore")
		if code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
		if got := r.held(); got.Directory.Version.Counter != 2 {
			t.Errorf("mgmtd holds version %d, want 2 from dev-cell-2", got.Directory.Version.Counter)
		}
		if r.cache() != compact(t, v2) {
			t.Errorf("directory.json does not hold the restored envelope: %q", r.cache())
		}
	})
	t.Run("a higher epoch wins over a higher counter", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.withKubectl()
		h := r.held()
		low := h.Directory
		low.Version = approve.Version{Epoch: 1, Counter: 9}
		hi := h.Directory
		hi.Version = approve.Version{Epoch: 2, Counter: 1}
		for cell, d := range map[string]approve.Directory{"dev-cell-1": low, "dev-cell-2": hi} {
			env, err := approve.SignDirectory(d, approve.KeyIDMgmt, r.mgmt)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(r.stub, "cells", cell+".json"), env, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		r.noDirectory()
		if out, errOut, code := r.runS("approvers.sh", nil, "restore"); code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
		if got := r.held().Directory.Version; got.Epoch != 2 {
			t.Errorf("mgmtd holds version %+v, want epoch 2 from dev-cell-2", got)
		}
	})
	t.Run("nothing to restore", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.withKubectl()
		r.noDirectory()
		out, _, code := r.runS("approvers.sh", nil, "restore")
		if code == 0 || !strings.Contains(out, "nothing can be restored") {
			t.Errorf("exit %d, output %q, want a refusal", code, out)
		}
		if _, err := os.Stat(filepath.Join(r.stub, "mgmt", "held.env")); err == nil {
			t.Error("mgmtd holds a directory after a refused restore")
		}
	})
}

// quorumRig adds the five recovery keys of build/recovery/keys.env and the held recovery set to an approver rig, and returns the keys.
func (r *apRig) quorumRig() []rcKey {
	r.t.Helper()
	set := keyset.Set{Class: keyset.ClassRecovery, Env: fakeEnv, Version: keyset.Version{Epoch: 1, Counter: 1}}
	var keys []rcKey
	var b strings.Builder
	for i := 1; i <= 5; i++ {
		_, k := apGen(r.t)
		rk := rcKey{index: i, key: k, name: fmt.Sprintf("poc-recovery/recovery-%d/%s", i, recoveryOldTime)}
		keys = append(keys, rk)
		if err := os.WriteFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(rk.name, "/", "_")), []byte(rcSeedLine(k)), 0o600); err != nil {
			r.t.Fatal(err)
		}
		set.Keys = append(set.Keys, keyset.Key{ID: rk.id(), Kind: keyset.KindEd25519, Data: rk.pub()})
		fmt.Fprintf(&b, "RECOVERY_%d_NAME=%s\nRECOVERY_%d_SHA256=%s\nRECOVERY_%d_PUB=%s\n", i, rk.name, i, rk.sha(), i, rk.pub())
	}
	if err := os.MkdirAll(filepath.Join(r.build, "recovery"), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.build, "recovery", "keys.env"), []byte(b.String()), 0o644); err != nil {
		r.t.Fatal(err)
	}
	env, err := keyset.Sign(set, "recovery-1", keys[0].key)
	if err != nil {
		r.t.Fatal(err)
	}
	r.writeMgmt("recovery.env", env)
	return keys
}

// TestApproversRemoveByTwo: a removal needs two approvers and no signature of mgmtd. With the key of mgmtd outside the held mgmt-keys set,
// two approvers still adopt the removal, and a change that adds an approver stays pending. The removed approver never signs.
func TestApproversRemoveByTwo(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	out, errOut, code := r.runS("approvers.sh", []string{"POC_APPROVER=approver-a", "STUB_MGMT_KEY_OUTSIDE=1"}, "propose", "--remove", "approver-b")
	if code != 0 {
		t.Fatalf("remove: exit %d\n%s\n%s", code, out, errOut)
	}
	h := r.held()
	if len(h.Directory.Approvers) != 2 || h.Directory.Approvers[0].ID != "approver-a" || h.Directory.Approvers[1].ID != "approver-c" {
		t.Fatalf("mgmtd holds %+v, want approver-a and approver-c", h.Directory.Approvers)
	}
	_, sigs, err := approve.ParseDirectory(r.heldEnvelope())
	if err != nil {
		t.Fatal(err)
	}
	var ids []string
	for _, s := range sigs {
		ids = append(ids, s.KeyID)
	}
	slices.Sort(ids)
	if !slices.Contains(ids, "approver-a") || !slices.Contains(ids, "approver-c") || slices.Contains(ids, "approver-b") {
		t.Errorf("the adopted directory is signed by %v, want approver-a and approver-c", ids)
	}
	if reads := r.callsOf("secret-read"); !slices.Equal(reads, []string{"secret-read " + r.keys[0].name, "secret-read " + r.keys[2].name}) {
		t.Errorf("reads %v, want the seeds of approver-a and approver-c only", reads)
	}
	if firstCall(r.calls(), "--force") >= 0 {
		t.Error("the removal used --force")
	}
	if !strings.Contains(out, `"signedBy":["approver-a","approver-c"]`) {
		t.Errorf("remove printed %q", out)
	}

	// A change that does more than remove needs the signature of mgmtd, so two approvers leave it pending.
	r2 := newApRig(t)
	r2.install()
	out, _, code = r2.runS("approvers.sh", []string{"POC_APPROVER=approver-a", "STUB_MGMT_KEY_OUTSIDE=1"}, "propose", "--add", "approver-d:app:"+apPubB64(t))
	if code == 0 || !strings.Contains(out, "still pending") {
		t.Fatalf("add with the key of mgmtd outside: exit %d, output %q, want the directory to stay pending", code, out)
	}
}

// TestApproversQuorumSigns: with --quorum three recovery keys sign, each in its own pipe over the payload that approverctl built, and no
// approver signs. mgmtd adopts the change at the third signature with no signature of mgmtd. A list of two signers refuses before a read.
func TestApproversQuorumSigns(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	keys := r.quorumRig()
	out, errOut, code := r.runS("approvers.sh", []string{"STUB_MGMT_KEY_OUTSIDE=1"}, "propose", "--remove", "approver-b", "--quorum")
	if code != 0 {
		t.Fatalf("quorum remove: exit %d\n%s\n%s", code, out, errOut)
	}
	if h := r.held(); len(h.Directory.Approvers) != 2 {
		t.Fatalf("mgmtd holds %+v, want two approvers", h.Directory.Approvers)
	}
	if reads := r.callsOf("secret-read"); !slices.Equal(reads, []string{"secret-read " + keys[0].name, "secret-read " + keys[1].name, "secret-read " + keys[2].name}) {
		t.Errorf("reads %v, want the three recovery seeds only", reads)
	}
	for _, id := range []string{"recovery-1", "recovery-2", "recovery-3"} {
		if firstCall(r.calls(), "mgmt approvers approve --id "+id) < 0 {
			t.Errorf("no approval of %s", id)
		}
	}
	if got := r.callsOf("mise run keysetctl -- sign "); len(got) != 3 || !strings.Contains(got[0], "--expect") {
		t.Errorf("keysetctl sign calls %v, want three with --expect", got)
	}
	if !strings.Contains(out, `"signedBy":["recovery-1","recovery-2","recovery-3"]`) {
		t.Errorf("quorum remove printed %q", out)
	}

	r2 := newApRig(t)
	r2.install()
	r2.quorumRig()
	out, _, code = r2.runS("approvers.sh", nil, "propose", "--remove", "approver-b", "--quorum", "--signers", "1,2")
	if code != 1 || len(r2.callsOf("secret-read")) != 0 || firstCall(r2.calls(), "approvers propose") >= 0 {
		t.Fatalf("two signers: exit %d, output %q, reads %v", code, out, r2.callsOf("secret-read"))
	}
}
