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
  gw)
    [[ -z "${STUB_GW_FAIL:-}" ]] || { echo '{"error":"gateway down"}'; exit 1; }
    if [[ -e "$STUB_DIR/dev-cp-rendered" && -n "${STUB_GW_AFTER_RENDER:-}" ]]; then printf '%s\n' "$STUB_GW_AFTER_RENDER"; exit 0; fi
    if [[ -e "$STUB_DIR/dev-cp-rendered" && -n "${STUB_GW_WARM:-}" ]]; then
      n="$(cat "$STUB_DIR/gw-n" 2>/dev/null || echo 0)"; echo $((n + 1)) >"$STUB_DIR/gw-n"
      if ((n < STUB_GW_WARM)); then echo '{"streams":{}}'; exit 0; fi
      echo '{"streams":{"dev-cell-1":1,"dev-cell-2":1}}'; exit 0
    fi
    if [[ -n "${STUB_GW_STATUS:-}" ]]; then printf '%s\n' "$STUB_GW_STATUS"; else echo '{"streams":{"dev-cell-1":1}}'; fi ;;
  cell:up|cell:link|cell:verify)
    [[ "${CELL:-} $task" != "dev-cp cell:up" || -n "${HARNESS_ONLY:-}" ]] || touch "$STUB_DIR/dev-cp-rendered"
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
	writeLiveStubs(t, r.bin)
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
	return r.run("mgmt-rotate-key.sh", append([]string{"MGMT_ROTATE_KEY_WAIT=10", "ROTATE_POLL=0.05", "ISLAND_WAIT=1", "ISLAND_POLL=0.2"}, env...), args...)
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
		if strings.HasPrefix(e, "cell:up CELL=dev-cell") && strings.HasSuffix(e, "HARNESS_ONLY=") {
			t.Errorf("event %q: a plain cell pass ran", e)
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

func (r *ksRig) cellEvents(from int) []string {
	var out []string
	for _, e := range r.eventLines()[from:] {
		if strings.HasPrefix(e, "cell:up CELL=dev-cell") {
			out = append(out, strings.TrimPrefix(e, "cell:up CELL="))
		}
	}
	return out
}

// TestRotateSigningKeyPlanesRenderCells: with a held set, the planes step renders each harness component of each live cell that is not
// an island with HARNESS_ONLY, after dev-cp and the link of management, and runs no plain cell:up of a cell. A cell in an island is
// skipped and its commands are printed. A gateway that does not answer fails the step with the commands.
func TestRotateSigningKeyPlanesRenderCells(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, env []string) (*ksRig, string, int) {
		r := newRSRig(t)
		r.installApprovers()
		r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("2"))
		_, errOut, code := r.runRotate(env, "--yes", "--approvers", "approver-a,approver-b")
		return r, errOut, code
	}
	comps := []string{"cell-identity", "argocd-agent", "otel-uplink", "mesh-view"}
	t.Run("every connected cell", func(t *testing.T) {
		t.Parallel()
		r, errOut, code := run(t, []string{`STUB_GW_STATUS={"streams":{"dev-cell-1":1,"dev-cell-2":1}}`})
		if code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		var want []string
		for _, c := range []string{"dev-cell-1", "dev-cell-2"} {
			for _, comp := range comps {
				want = append(want, c+" HARNESS_ONLY="+comp)
			}
		}
		if got := r.cellEvents(0); !slices.Equal(got, want) {
			t.Errorf("cell renders %v, want %v", got, want)
		}
		ev := r.eventLines()
		if slices.Index(ev, "cell:up CELL=dev-cell-1 HARNESS_ONLY=cell-identity") < slices.Index(ev, "cell:link CELL=management HARNESS_ONLY=") {
			t.Errorf("the cells render before the link of management: %v", ev)
		}
	})
	t.Run("an island is skipped and its commands are printed", func(t *testing.T) {
		t.Parallel()
		r, errOut, code := run(t, nil)
		if code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		for _, e := range r.cellEvents(0) {
			if strings.HasPrefix(e, "dev-cell-2 ") {
				t.Errorf("the island was rendered: %q", e)
			}
		}
		if !strings.Contains(errOut, "dev-cell-2 is an island") || !strings.Contains(errOut, "CELL=dev-cell-2 HARNESS_ONLY=cell-identity mise run cell:up && CELL=dev-cell-2 HARNESS_ONLY=argocd-agent mise run cell:up") {
			t.Errorf("stderr %q lacks the island commands", errOut)
		}
		if len(r.cellEvents(0)) != len(comps) {
			t.Errorf("cell renders %v, want the 4 components of dev-cell-1", r.cellEvents(0))
		}
	})
	t.Run("an unreadable gateway fails the step", func(t *testing.T) {
		t.Parallel()
		r, errOut, code := run(t, []string{"STUB_GW_FAIL=1"})
		if code == 0 || !strings.Contains(errOut, "CELL=dev-cell-1 HARNESS_ONLY=cell-identity mise run cell:up") || !strings.Contains(errOut, "mise run mgmt -- rotate-signing-key --step planes") || len(r.cellEvents(0)) != 0 {
			t.Errorf("exit %d, stderr %q, renders %v; want a failure with the commands and no cell render", code, errOut, r.cellEvents(0))
		}
	})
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
		if strings.HasPrefix(e, "cell:verify") || (strings.HasPrefix(e, "cell:up CELL=dev-cell") && strings.HasSuffix(e, "HARNESS_ONLY=")) {
			t.Errorf("event %q: the emergency run has no plain cell pass and no verify", e)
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

// pendingSameKeys makes a pending mgmt-keys set with the keys of the held set at the held counter plus bump, signed by mgmtd, as a
// retire set looks when the held set holds the signing key alone.
func (r *ksRig) pendingSameKeys(bump uint64) []byte {
	r.t.Helper()
	held := r.heldClass(keyset.ClassMgmtKeys)
	next := held.Set
	next.Version.Counter += bump
	next.PreviousSHA256 = held.PayloadSHA256
	env, err := keyset.Sign(next, "mgmtd", r.mgmt)
	if err != nil {
		r.t.Fatal(err)
	}
	return env
}

// TestRotateSigningKeyApprovalSignsTheCheckedPayload: the run checks one fetch of the pending set and has the approver sign exactly that
// payload. A set that mgmtd swaps for another one between the check and the approval gets no signature, with or without --yes.
func TestRotateSigningKeyApprovalSignsTheCheckedPayload(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	r.putMgmt("pending-mgmt-keys.env", r.pendingSameKeys(1))
	r.putMgmt("mode-mgmt-keys", []byte("planned"))
	r.putMgmt("swap-pending.env", r.pendingSameKeys(2))
	r.putMgmt("swap-at", []byte("3"))
	out, errOut, code := r.runRotate(nil, "--step", "retire", "--approvers", "approver-a,approver-b", "--yes")
	if code != 1 {
		t.Fatalf("exit %d, want a refusal\nstdout %s\nstderr %s", code, out, errOut)
	}
	if got := callsWith(r.calls(), "mgmt keysets sign"); len(got) != 0 {
		t.Errorf("signatures reached mgmtd: %v", got)
	}
}

// TestRotateSigningKeyApprovalResumes: when the held set already holds the keys of the step, the approvals sign nothing and the run goes
// on to the wait for the acknowledgements.
func TestRotateSigningKeyApprovalResumes(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	r.putMgmt("unacked-mgmt-keys.txt", []byte("dev-cell-1\n"))
	r.putMgmt("ack-gets", []byte("2"))
	out, errOut, code := r.runRotate(nil, "--step", "retire", "--approvers", "approver-a,approver-b", "--yes")
	if code != 0 {
		t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if len(r.seedReads()) != 0 || len(callsWith(r.calls(), "mgmt keysets sign")) != 0 {
		t.Errorf("seed reads %v, signatures %v; want none", r.seedReads(), callsWith(r.calls(), "mgmt keysets sign"))
	}
	if _, err := os.Stat(r.mgmtPath("unacked-mgmt-keys.txt")); err == nil {
		t.Error("the run did not wait for the acknowledgement")
	}
}
