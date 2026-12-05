package scripts

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// rsMise stands in for mise for mgmt-rotate-key.sh with a held mgmt-keys set: keysetctl and approverctl run the real programs, mgmt
// runs the test binary as the fake mgmtd, keysets runs the real script, and each cell or host service command is logged.
const rsMise = `#!/usr/bin/env bash
set -euo pipefail
echo "mise $*" >>"$STUB_DIR/calls"
[[ "${1:-}" == run ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
task="$2"; shift 2
[[ "${1:-}" != -- ]] || shift
case "$task" in
  keysetctl) exec "$STUB_KEYSETCTL" "$@" ;;
  mgmt) KEYSETS_FAKE_MGMT=1 exec "$STUB_TESTBIN" "$@" ;;
  keysets) exec "$STUB_SCRIPTS/keysets.sh" "$@" ;;
  approverctl) exec "$STUB_APPROVERCTL" "$@" ;;
  hostsvc:serve)
    echo "hostsvc $*" >>"$STUB_DIR/events"
    [[ "${1:-}" != stages ]] || true ;;
  cell:up|cell:link|cell:verify)
    echo "$task CELL=${CELL:-} HARNESS_ONLY=${HARNESS_ONLY:-}" >>"$STUB_DIR/events" ;;
  *) echo "unexpected mise task: $task" >&2; exit 2 ;;
esac
`

// rsKubectl answers the reads of ConfigMap mgmt-signing-pub from the fake mgmtd, and logs any other call.
const rsKubectl = `#!/usr/bin/env bash
case "$*" in
  *"get configmap mgmt-signing-pub -o jsonpath={.data.next\.pub}"*) KEYSETS_FAKE_MGMT=1 exec "$STUB_TESTBIN" configmap next ;;
  *"get configmap mgmt-signing-pub -o jsonpath={.data.spec\.pub}"*) KEYSETS_FAKE_MGMT=1 exec "$STUB_TESTBIN" configmap spec ;;
  *) echo "kubectl $*" >>"$STUB_DIR/events" ;;
esac
`

func newRSRig(t *testing.T) *ksRig {
	t.Helper()
	r := newKsRig(t)
	for name, body := range map[string]string{"mise": rsMise, "kubectl": rsKubectl} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.holdGenesis(ksRoot(t))
	return r
}

func (r *ksRig) eventLines() []string {
	r.t.Helper()
	b, _ := os.ReadFile(filepath.Join(r.stub, "events"))
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (r *ksRig) runRotate(env []string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	return r.run("mgmt-rotate-key.sh", append([]string{"MGMT_ROTATE_KEY_WAIT=10", "ROTATE_POLL=0.05"}, env...), args...)
}

func mgmtKeyDatas(h keyset.Held) []string {
	var out []string
	for _, k := range h.Set.Keys {
		out = append(out, k.Data)
	}
	return out
}

// TestRotateSigningKeyNoCellPass: with a mgmt-keys set held, the rotation takes the new key to the cells through the set. Two platform
// approvers sign the staged set, the cells acknowledge it, the commit proposes the retire set, and two approvers sign that. The run
// renders the planes only, runs no cell pass, no rollout wait and no verify, and the held set ends with the new key alone.
func TestRotateSigningKeyNoCellPass(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	keys := r.installApprovers()
	r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
	r.putMgmt("ack-delay", []byte("2"))
	oldPub := base64.StdEncoding.EncodeToString(r.mgmtPub())
	out, errOut, code := r.runRotate(nil, "--yes", "--approvers", "approver-a,approver-b")
	if code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	res := oneJSON(t, out)
	if res["rotated"] != true {
		t.Errorf("result %v, want rotated true", res)
	}
	newPub := base64.StdEncoding.EncodeToString(r.mgmtPub())
	if newPub == oldPub {
		t.Fatal("the key of mgmtd did not change")
	}
	if got := mgmtKeyDatas(r.heldClass(keyset.ClassMgmtKeys)); !slices.Equal(got, []string{newPub}) {
		t.Errorf("the held mgmt-keys set holds %v, want the new key alone", got)
	}
	ev := r.eventLines()
	for _, e := range ev {
		if strings.HasPrefix(e, "cell:verify") || strings.HasPrefix(e, "kubectl") {
			t.Errorf("event %q: the run has no verify and no rollout wait", e)
		}
		if strings.HasPrefix(e, "cell:up CELL=dev-cell") {
			t.Errorf("event %q: a cell pass ran", e)
		}
	}
	for _, want := range []string{"cell:up CELL=dev-cp HARNESS_ONLY=envd", "cell:up CELL=dev-cp HARNESS_ONLY=cell-controller", "cell:up CELL=dev-cp HARNESS_ONLY=", "cell:link CELL=management HARNESS_ONLY="} {
		if !slices.Contains(ev, want) {
			t.Errorf("events %v lack %q", ev, want)
		}
	}
	if got, want := r.seedReads(), []string{keys[0].name, keys[1].name, keys[0].name, keys[1].name}; !slices.Equal(got, want) {
		t.Errorf("seed reads %v, want %v (each approver signs the staged and the retire set)", got, want)
	}
	if got := callsWith(r.calls(), "mise run mgmt -- rotate-key "); len(got) != 2 || !strings.HasSuffix(got[0], "--stage") || !strings.HasSuffix(got[1], "--commit") {
		t.Errorf("rotate-key calls %v, want --stage then --commit", got)
	}
}

// TestRotateSigningKeyEmergencyQuorum: with a held set, --emergency stages a key and has mgmtd propose the quorum set with that key
// alone. The answer has no spec.pub and the script accepts it. Exactly three recovery signers sign, each seed is read once, the run
// waits for no acknowledgement although the cells owe one, and mgmtd signs with the new key at the end.
func TestRotateSigningKeyEmergencyQuorum(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
	r.putMgmt("ack-delay", []byte("100000"))
	oldPub := base64.StdEncoding.EncodeToString(r.mgmtPub())
	out, errOut, code := r.runRotate([]string{"POC_RECOVERY_SIGNERS=2,4,5"}, "--emergency")
	if code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if res := oneJSON(t, out); res["rotated"] != true {
		t.Errorf("result %v, want rotated true", res)
	}
	newPub := base64.StdEncoding.EncodeToString(r.mgmtPub())
	if newPub == oldPub {
		t.Fatal("the key of mgmtd did not change")
	}
	if got := mgmtKeyDatas(r.heldClass(keyset.ClassMgmtKeys)); !slices.Equal(got, []string{newPub}) {
		t.Errorf("the held mgmt-keys set holds %v, want the new key alone", got)
	}
	want := []string{r.keys[1].name, r.keys[3].name, r.keys[4].name}
	if got := r.seedReads(); !slices.Equal(got, want) {
		t.Errorf("seed reads %v, want each of %v once", got, want)
	}
	for _, e := range r.eventLines() {
		if strings.HasPrefix(e, "cell:verify") || strings.HasPrefix(e, "cell:up CELL=dev-cell") {
			t.Errorf("event %q: the emergency run has no cell pass and no verify", e)
		}
	}
	if _, err := os.Stat(r.mgmtPath("pending-mgmt-keys.env")); err == nil {
		t.Error("the quorum set stays pending")
	}
}

// TestRotateSigningKeyEmergencyBlocked: a plane whose held set lacks its signing key answers signing_key_not_in_set. The run stops
// before it reads a seed, and the error line names mise run mgmt:resume.
func TestRotateSigningKeyEmergencyBlocked(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.putMgmt("signing-blocked", []byte("1"))
	out, _, code := r.runRotate(nil, "--emergency")
	if code != 1 || len(r.seedReads()) != 0 {
		t.Fatalf("rotate: exit %d, seed reads %v, stdout %s", code, r.seedReads(), out)
	}
	if res := oneJSON(t, out); !strings.Contains(res["error"].(string), "mise run mgmt:resume") || res["step"] != "emergency" {
		t.Errorf("result %v, want the step emergency and the advice mise run mgmt:resume", res)
	}
}
