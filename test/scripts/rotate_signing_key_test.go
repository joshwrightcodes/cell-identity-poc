package scripts

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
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
  cell:hydrate) echo "cell:hydrate CELL=${CELL:-}" >>"$STUB_DIR/events" ;;
  bundle)
    [[ "${1:-}" == publish ]] || { echo "unexpected bundle call: $*" >&2; exit 2; }
    echo "bundle $*" >>"$STUB_DIR/events"
    [[ "${2:-}" == --target ]] || exit 2
    if [[ -e "$STUB_DIR/publish-fail-$3" ]]; then echo "mgmtd refused the set" >&2; exit 1; fi
    pub="$(KEYSETS_FAKE_MGMT=1 "$STUB_TESTBIN" pubkey | jq -r '."spec.pub"')"
    fp="$(printf '%s' "$pub" | base64 -d | shasum -a 256 | cut -d' ' -f1)"
    printf '{"source":"signed","keySHA256":"%s","state":"healthy","root":{"digest":"sha256:r"},"good":[{"root":{"digest":"sha256:r"}}]}' "$fp" >"$STUB_DIR/state-$3.json" ;;
  cell:up|cell:link|cell:verify)
    echo "$task CELL=${CELL:-} HARNESS_ONLY=${HARNESS_ONLY:-}" >>"$STUB_DIR/events"
    [[ "$task" != cell:link ]] || echo "${CELL:-} ${LINK_ISLANDS_OK:-unset}" >>"$STUB_DIR/link-islands" ;;
  *) echo "unexpected mise task: $task" >&2; exit 2 ;;
esac
`

// rsKubectl answers the reads of ConfigMap mgmt-signing-pub from the fake mgmtd, and logs any other call.
const rsKubectl = `#!/usr/bin/env bash
case "$*" in
  *"get configmap bundle-state "*)
    cluster="${2#kind-}"
    [[ ! -e "$STUB_DIR/state-$cluster.json" ]] || cat "$STUB_DIR/state-$cluster.json" ;;
  *"get configmap mgmt-signing-pub -o jsonpath={.data.next\.pub}"*) KEYSETS_FAKE_MGMT=1 exec "$STUB_TESTBIN" configmap next ;;
  *"get configmap mgmt-signing-pub -o jsonpath={.data.spec\.pub}"*) KEYSETS_FAKE_MGMT=1 exec "$STUB_TESTBIN" configmap spec ;;
  *) echo "kubectl $*" >>"$STUB_DIR/events" ;;
esac
`

const rsKind = "#!/usr/bin/env bash\nprintf 'management\\ndev-cp\\ndev-cell-1\\ndev-cell-2\\nrogue\\n'\n"

func newRSRig(t *testing.T) *ksRig {
	t.Helper()
	r := newKsRig(t)
	for name, body := range map[string]string{"mise": rsMise, "kubectl": rsKubectl, "kind": rsKind} {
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
	return r.run("mgmt-rotate-key.sh", append([]string{"MGMT_ROTATE_KEY_WAIT=10", "ROTATE_POLL=0.05", "POC_APPROVER=approver-a", "POC_ENVRC_LOCAL=/dev/null"}, env...), args...)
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

// TestRotateSigningKeyLinkAllowsIslands: the link phase of management runs with LINK_ISLANDS_OK=1, so a cell in an island does not stop it.
func TestRotateSigningKeyLinkAllowsIslands(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
	r.putMgmt("ack-delay", []byte("2"))
	if out, errOut, code := r.runRotate(nil, "--yes", "--approvers", "approver-a,approver-b"); code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	b, err := os.ReadFile(filepath.Join(r.stub, "link-islands"))
	if err != nil {
		t.Fatalf("no management link ran: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "management 1" {
			t.Errorf("link run %q, want %q", line, "management 1")
		}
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

// TestRotateSigningKeyEmergencyRepublish: after an emergency rotation, the result lists one publish command for each live cell, because the removed key signed
// their roots. The run publishes nothing (the stub of mise refuses a bundle task). A planned rotation prints no such field.
func TestRotateSigningKeyEmergencyRepublish(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		args []string
		env  []string
		want []string
	}{
		"emergency": {[]string{"--emergency"}, []string{"POC_RECOVERY_SIGNERS=2,4,5"},
			[]string{"mise run bundle -- publish --target dev-cp --wait", "mise run bundle -- publish --target dev-cell-1 --wait", "mise run bundle -- publish --target dev-cell-2 --wait"}},
		"planned": {[]string{"--yes", "--approvers", "approver-a,approver-b"}, nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRSRig(t)
			for n, body := range map[string]string{
				"kind":   "#!/usr/bin/env bash\nprintf 'dev-cell-1\\ndev-cell-2\\nmanagement\\ndev-cp\\nrogue\\n'\n",
				"docker": "#!/usr/bin/env bash\necho 172.18.0.5\n",
			} {
				if err := os.WriteFile(filepath.Join(r.bin, n), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			r.installApprovers()
			r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
			r.putMgmt("ack-delay", []byte("2"))
			out, errOut, code := r.runRotate(tc.env, tc.args...)
			if code != 0 {
				t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
			}
			var res struct {
				Republish []string `json:"republish"`
			}
			if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &res); err != nil {
				t.Fatalf("result %q: %v", out, err)
			}
			if !slices.Equal(res.Republish, tc.want) {
				t.Errorf("republish %v, want %v", res.Republish, tc.want)
			}
			for _, c := range tc.want {
				if !strings.Contains(errOut, c) {
					t.Errorf("stderr lacks %q:\n%s", c, errOut)
				}
			}
			for _, e := range r.eventLines() {
				if strings.Contains(e, "bundle") && name == "emergency" {
					t.Errorf("event %q: the run publishes nothing", e)
				}
			}
		})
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

// setState writes the bundle state that the stub kubectl answers for a cluster.
func (r *ksRig) setState(cluster, state string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.stub, "state-"+cluster+".json"), []byte(state), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *ksRig) publishEvents() []string {
	var out []string
	for _, e := range r.eventLines() {
		if strings.HasPrefix(e, "bundle ") || strings.HasPrefix(e, "cell:hydrate ") {
			out = append(out, e)
		}
	}
	return out
}

// TestRotateSigningKeyRepublishesSignedSets: a planned rotation with a held set publishes the signed set again under the new key for
// dev-cp and each cell whose bundle state has source signed, with a hydrate before each publish. A cell with source bootstrap gets
// nothing, and rogue, a kind cluster with no components, gets no step and stops nothing. A rerun of the retire step publishes nothing.
func TestRotateSigningKeyRepublishesSignedSets(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
	r.putMgmt("ack-delay", []byte("2"))
	r.setState("dev-cell-1", `{"source":"signed","keySHA256":"00"}`)
	r.setState("dev-cp", `{"source":"signed","keySHA256":"00"}`)
	r.setState("dev-cell-2", `{"source":"bootstrap","keySHA256":""}`)
	out, errOut, code := r.runRotate(nil, "--yes", "--approvers", "approver-a,approver-b")
	if code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	want := []string{
		"cell:hydrate CELL=dev-cp", "bundle publish --target dev-cp --wait",
		"cell:hydrate CELL=dev-cell-1", "bundle publish --target dev-cell-1 --wait",
	}
	if got := r.publishEvents(); !slices.Equal(got, want) {
		t.Fatalf("publish events %v, want %v", got, want)
	}
	again, errOut, code := r.runRotate(nil, "--step", "retire", "--yes", "--approvers", "approver-a,approver-b")
	if code != 0 {
		t.Fatalf("second run: exit %d\nstdout %s\nstderr %s", code, again, errOut)
	}
	if got := r.publishEvents(); !slices.Equal(got, want) {
		t.Errorf("a rerun published again: %v", got)
	}
}

// TestRotateSigningKeyRepublishFollowsRetireAcks: each publish comes after the commit and after the last read of the key sets, which is
// the wait for the acknowledgements of the retire set. The publish waits for celld, and a test holds celld down until mgmtd holds that set.
func TestRotateSigningKeyRepublishFollowsRetireAcks(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"default": {"--yes", "--approvers", "approver-a,approver-b"},
		"retire":  {"--step", "retire", "--yes", "--approvers", "approver-a,approver-b"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newRSRig(t)
			r.installApprovers()
			r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
			r.putMgmt("ack-delay", []byte("2"))
			r.setState("dev-cell-1", `{"source":"signed","keySHA256":"00"}`)
			if out, errOut, code := r.runRotate(nil, args...); code != 0 {
				t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
			}
			lastView, pub, commit := -1, -1, -1
			for i, c := range r.calls() {
				switch {
				case strings.HasSuffix(c, "mgmt -- keysets get"):
					lastView = i
				case strings.HasSuffix(c, "rotate-key --commit"):
					commit = i
				case strings.HasSuffix(c, "publish --target dev-cell-1 --wait"):
					pub = i
				}
			}
			if pub < 0 || lastView < 0 || pub < lastView || (name == "default" && pub < commit) {
				t.Fatalf("publish at %d, last key set read at %d, commit at %d; want the publish last\n%v", pub, lastView, commit, r.calls())
			}
		})
	}
}

// TestRotateSigningKeyRepublishesRolledBackSet: a rollback keeps the current key in the state, and moves the root back to the old good
// root. Only the state tells it from a healthy set, so the retire step publishes it again.
func TestRotateSigningKeyRepublishesRolledBackSet(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	fp := sha256.Sum256(r.mgmtPub())
	r.setState("dev-cell-1", fmt.Sprintf(`{"source":"signed","keySHA256":"%s","state":"rolled_back","root":{"digest":"sha256:old"},"good":[{"root":{"digest":"sha256:old"}}]}`, hex.EncodeToString(fp[:])))
	out, errOut, code := r.runRotate(nil, "--step", "retire", "--yes", "--approvers", "approver-a,approver-b")
	if code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if res := oneJSON(t, out); res["rotated"] != true {
		t.Errorf("result %v, want rotated true after the commit", res)
	}
	if got, want := r.publishEvents(), []string{"cell:hydrate CELL=dev-cell-1", "bundle publish --target dev-cell-1 --wait"}; !slices.Equal(got, want) {
		t.Errorf("publish events %v, want %v", got, want)
	}
}

// TestRotateSigningKeyRepublishFailureStops: a failed publish stops the run. The error says that the key rotated, names the rerun of the
// retire step once, and gives the hydrate and the publish of that cell for a person.
func TestRotateSigningKeyRepublishFailureStops(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	r.setState("dev-cell-1", `{"source":"signed","keySHA256":"00"}`)
	r.setState("dev-cp", `{"source":"signed","keySHA256":"00"}`)
	if err := os.WriteFile(filepath.Join(r.stub, "publish-fail-dev-cp"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := r.runRotate(nil, "--step", "retire", "--yes", "--approvers", "approver-a,approver-b")
	if code == 0 {
		t.Fatalf("exit 0, want a stop\nstdout %s\nstderr %s", out, errOut)
	}
	rerun := "mise run mgmt -- rotate-signing-key --yes --step retire --approvers approver-a,approver-b"
	for _, want := range []string{rerun, "the publish of the signed set of dev-cp failed. By hand: CELL=dev-cp mise run cell:hydrate, then mise run bundle -- publish --target dev-cp --wait", "the signing key rotated, but"} {
		if !strings.Contains(errOut, want) {
			t.Errorf("stderr lacks %q:\n%s", want, errOut)
		}
	}
	if n := strings.Count(errOut, rerun); n != 1 {
		t.Errorf("stderr names the rerun %d times, want once:\n%s", n, errOut)
	}
	if res := oneJSON(t, out); res["rotated"] != true {
		t.Errorf("result %v, want rotated true", res)
	}
}

// TestRotateSigningKeyRepublishNeedsApprover: a cell with a signed set and no POC_APPROVER stops the run before the first step.
func TestRotateSigningKeyRepublishNeedsApprover(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	r.setState("dev-cell-1", `{"source":"signed","keySHA256":"00"}`)
	out, errOut, code := r.runRotate([]string{"POC_APPROVER="}, "--step", "retire", "--yes", "--approvers", "approver-a,approver-b")
	if code == 0 || !strings.Contains(out+errOut, "POC_APPROVER") {
		t.Fatalf("exit %d, want a stop that names POC_APPROVER\nstdout %s\nstderr %s", code, out, errOut)
	}
	if got := r.publishEvents(); len(got) != 0 {
		t.Errorf("publish events %v, want none", got)
	}
}

// TestRotateSigningKeyRoleReadErrorStops: an unreadable topology is not a cluster with no role, so the plan stops and names the cluster.
func TestRotateSigningKeyRoleReadErrorStops(t *testing.T) {
	t.Parallel()
	r := newRSRig(t)
	r.installApprovers()
	r.setState("dev-cell-1", `{"source":"signed","keySHA256":"00"}`)
	out, errOut, code := r.runRotate([]string{"BUNDLE_ROLE_TOPOLOGY=" + filepath.Join(r.stub, "absent.yaml")}, "--step", "retire", "--yes", "--approvers", "approver-a,approver-b")
	if code == 0 || !strings.Contains(out+errOut, "could not read the bundle role of") || len(r.publishEvents()) != 0 {
		t.Fatalf("exit %d, want a stop on the role read\nstdout %s\nstderr %s", code, out, errOut)
	}
}
