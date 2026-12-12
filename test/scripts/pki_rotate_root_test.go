package scripts

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// rrMise stands in for mise: keysetctl and pkigen run the real programs, mgmt runs the test binary as the fake mgmtd, and a render
// logs the cluster and the task.
const rrMise = `#!/usr/bin/env bash
set -euo pipefail
echo "mise $*" >>"$STUB_DIR/calls"
[[ "${1:-}" == run ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
task="$2"; shift 2
[[ "${1:-}" != -- ]] || shift
case "$task" in
  keysetctl) exec "$STUB_KEYSETCTL" "$@" ;;
  mgmt) KEYSETS_FAKE_MGMT=1 exec "$STUB_TESTBIN" "$@" ;;
  pki)
    if [[ -n "${STUB_PKI_FAIL:-}" && "${1:-}" == "$STUB_PKI_FAIL" ]]; then cat >/dev/null; echo "pkigen $1 failed" >&2; exit 1; fi
    exec "$STUB_PKIGEN" "$@" ;;
  gw)
    [[ -z "${STUB_GW_FAIL:-}" ]] || { echo '{"error":"gateway down"}'; exit 1; }
    if [[ -n "${STUB_GW_STATUS:-}" ]]; then printf '%s\n' "$STUB_GW_STATUS"; else echo '{"streams":{"dev-cell-1":1}}'; fi ;;
  cell:up|cell:link)
    echo "render ${CELL:-} $task" >>"$STUB_DIR/calls"
    [[ "$task" != cell:link ]] || echo "${CELL:-} ${LINK_ISLANDS_OK:-unset}" >>"$STUB_DIR/link-islands"
    [[ -z "${STUB_RENDER_FAIL:-}" ]] || exit 1 ;;
  *) echo "unexpected mise task: $task" >&2; exit 2 ;;
esac
`

// rrKubectl plays the cluster dev-cp for secrets:connect, the restarts and the SPIRE server pods spire-server-<n>. Key
// intermediate-cert-<n> of Secret spire-upstream shows the file that the write command stored for ordinal n. A restart of pod
// spire-server-<n> makes its active upstream authority the intermediate of ordinal n in the store, and adds each root of root-cert that the
// shared bundle lacks, as the disk upstream authority and SPIRE do. It keeps every root already in the bundle. With STUB_DISK_STALE the
// restart changes nothing, as a disk plugin that failed to reload keeps its cached CA with no log. STUB_DISK_STALE_POD does the same for
// one pod.
const rrKubectl = `#!/usr/bin/env bash
set -euo pipefail
echo "kubectl $*" >>"$STUB_DIR/kubectl.log"
st="$STUB_DIR/spire"
store="$STUB_DIR/secrets"
case " $* " in
  *" config get-contexts "*) echo kind-dev-cp ;;
  *" get configmap spire-server "*)
    [[ -z "${STUB_LIVE_FAIL:-}" && -n "${STUB_LIVE_TTL:-}" ]] || exit 1
    printf 'server {\n  agent_ttl = "%s"\n}\n' "$STUB_LIVE_TTL" ;;
  *" localauthority x509 show "*)
    pod="$(printf '%s\n' "$*" | sed -n 's/.* exec \(spire-server-[0-9]\) .*/\1/p')"
    echo "spire-ski-check $pod" >>"$STUB_DIR/calls"
    echo "{\"active\":{\"authority_id\":\"x\",\"upstream_authority_subject_key_id\":\"$(cat "$st/active-ski-$pod")\"}}" ;;
  *" bundle show -format pem "*) cat "$st/bundle.pem" ;;
  *" upstreamauthority "*) echo "spire-upstreamauthority" >>"$STUB_DIR/calls" ;;
  *" get secret spire-upstream -o jsonpath={.data.intermediate-cert-"*)
    n="$(printf '%s\n' "$*" | sed -n 's/.*{\.data\.intermediate-cert-\([0-9]\)}.*/\1/p')"
    base64 <"$store/dev-cp_spire-server-${n}_intermediate-cert" ;;
  *" get secret spire-upstream -o jsonpath={.data.root-cert} "*) base64 <"$store/dev-cp_spire-server_root-cert" ;;
  *" get pod spire-server-"*" -o jsonpath={.metadata.uid} "*) echo old-uid ;;
  *" get pod spire-server-"*" -o json "*)
    echo '{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}' ;;
  *" delete pod spire-server-"*)
    pod="$(printf '%s\n' "$*" | sed -n 's/.* delete pod \(spire-server-[0-9]\) .*/\1/p')"
    echo "spire-restart $pod" >>"$STUB_DIR/calls"
    if [[ -z "${STUB_DISK_STALE:-}" && "${STUB_DISK_STALE_POD:-}" != "$pod" ]]; then
      "$STUB_PKIGEN" info <"$store/dev-cp_${pod}_intermediate-cert" | jq -r .subject_key_id >"$st/active-ski-$pod"
      awk '/BEGIN/ { b = ""; next } /END/ { print b; next } { b = b $0 }' "$st/bundle.pem" >"$st/bodies"
      awk 'NR == FNR { seen[$0] = 1; next }
        /BEGIN/ { blk = $0 "\n"; body = ""; next } /END/ { blk = blk $0 "\n"; if (!(body in seen)) printf "%s", blk; next } { blk = blk $0 "\n"; body = body $0 }' \
        "$st/bodies" "$store/dev-cp_spire-server_root-cert" >>"$st/bundle.pem"
    fi
    echo deleted ;;
  *" delete pods "*) echo "harness-restart" >>"$STUB_DIR/calls"; echo deleted ;;
  *" apply "*) cat >/dev/null; echo applied ;;
  *" wait "*) echo "condition met" ;;
  *" -n external-secrets get deployment external-secrets -o json "*)
    echo '{"metadata":{"generation":1},"spec":{"replicas":1,"template":{"spec":{"containers":[{"args":["--namespace=spire-system"]}]}}},"status":{"observedGeneration":1,"replicas":1,"updatedReplicas":1,"availableReplicas":1}}' ;;
  *" get externalsecrets.external-secrets.io -o json "*)
    echo '{"items":[{"metadata":{"name":"spire-upstream"},"spec":{"secretStoreRef":{"kind":"SecretStore","name":"poc-secrets"},"target":{"name":"spire-upstream"}}}]}' ;;
  *" annotate "*) echo annotated ;;
  *" get externalsecret spire-upstream -o json "*)
    echo "{\"status\":{\"refreshTime\":\"$(date -u -v+5S +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -d '+5 seconds' +%Y-%m-%dT%H:%M:%SZ)\",\"conditions\":[{\"type\":\"Ready\",\"status\":\"True\"}]}}" ;;
  *" get pods -l app.kubernetes.io/name=spire-server -o jsonpath="*) echo old-uid ;;
  *" get pods -l app.kubernetes.io/name=spire-server -o json "*)
    echo '{"items":[{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
  *" get deployments,statefulsets -l cell.poc.internal/harness="*)
    for c in otel-uplink cell-controller envd cell-gateway; do
      case " $* " in *"harness=$c "*) if [[ "$c" == cell-gateway ]]; then echo "statefulset.apps/$c"; else echo "deployment.apps/$c"; fi ;; esac
    done ;;
  *" get deployment.apps/"*" -o json "*|*" get statefulset.apps/"*" -o json "*)
    name="$(printf '%s\n' "$*" | sed -n 's/.* get [a-z]*\.apps\/\([a-z-]*\) .*/\1/p')"
    echo "{\"spec\":{\"selector\":{\"matchLabels\":{\"app.kubernetes.io/name\":\"$name\"}}}}" ;;
  *" get pods -l app.kubernetes.io/name="*" -o jsonpath="*) echo old-uid ;;
  *" get pods -l app.kubernetes.io/name="*" -o json "*)
    echo '{"items":[{"metadata":{"uid":"new-uid"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
  *" rollout status "*) echo "rolled out" ;;
  *" get "*) echo found ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// rrSecretWrite stores standard input at the remote key, and fails for the name in STUB_WRITE_FAIL_FOR.
const rrSecretWrite = `#!/usr/bin/env bash
set -euo pipefail
echo "secret-write $*" >>"$STUB_DIR/calls"
(($# == 1)) || { echo "secret-write takes one remote key" >&2; exit 2; }
if [[ "$1" == "${STUB_WRITE_FAIL_FOR:-}" ]]; then cat >/dev/null; echo "the write was refused" >&2; exit 1; fi
mkdir -p "$STUB_DIR/secrets"
if [[ -n "${STUB_WRITE_EXCLUSIVE:-}" ]]; then
  if ! mkdir "$STUB_DIR/writing" 2>/dev/null; then cat >/dev/null; echo "(409) Conflict, Internal server conflict." >&2; exit 1; fi
  sleep 0.1
  cat >"$STUB_DIR/secrets/$(printf '%s' "$1" | tr / _)"
  rmdir "$STUB_DIR/writing"
  exit 0
fi
cat >"$STUB_DIR/secrets/$(printf '%s' "$1" | tr / _)"
`

// rrServers are the SPIRE server pods of dev-cp, one for each ordinal of SPIRE_SERVER_REPLICAS.
var rrServers = []string{"spire-server-0", "spire-server-1"}

// rrRig holds the secret store, the key sets and the SPIRE server of a dev-cp whose root is the old root.
type rrRig struct {
	*ksRig
	oldPEM, oldDER []byte
	oldKeyPEM      []byte
	sha            string
}

func rrPkigen(t *testing.T, stdin []byte, args ...string) []byte {
	t.Helper()
	cmd := exec.Command(pkigen(t), args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pkigen %v: %v", args, err)
	}
	return out
}

func certDER(t *testing.T, pemText []byte) []byte {
	t.Helper()
	b, _ := pem.Decode(pemText)
	if b == nil {
		t.Fatal("no PEM block")
	}
	return b.Bytes
}

func newRRRig(t *testing.T) *rrRig {
	t.Helper()
	r := &rrRig{ksRig: newKsRig(t)}
	for name, body := range map[string]string{"mise": rrMise, "kubectl": rrKubectl, "secret-write": rrSecretWrite} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	bundle := rrPkigen(t, nil, "root")
	r.oldKeyPEM = rrPkigen(t, bundle, "key")
	r.oldPEM = rrPkigen(t, bundle, "cert")
	r.oldDER = certDER(t, r.oldPEM)
	sum := sha256.Sum256(r.oldDER)
	r.sha = hex.EncodeToString(sum[:])
	secrets := map[string][]byte{
		"vault_root-ca_key":             r.oldKeyPEM,
		"vault_root-ca_cert":            r.oldPEM,
		"dev-cp_spire-server_root-cert": r.oldPEM,
	}
	// Each server pod of dev-cp has an intermediate of its own under dev-cp/spire-server-<n>.
	for _, pod := range rrServers {
		inter := rrPkigen(t, bundle, "intermediate", "--days", "30")
		secrets["dev-cp_"+pod+"_intermediate-key"] = rrPkigen(t, inter, "key")
		secrets["dev-cp_"+pod+"_intermediate-cert"] = rrPkigen(t, inter, "cert")
	}
	for name, b := range secrets {
		if err := os.WriteFile(filepath.Join(r.stub, "secrets", name), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.holdGenesis(r.oldDER)
	spire := filepath.Join(r.stub, "spire")
	if err := os.MkdirAll(spire, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{"bundle.pem": r.oldPEM}
	for _, pod := range rrServers {
		ski := rrPkigen(t, secrets["dev-cp_"+pod+"_intermediate-cert"], "info")
		var info struct {
			SKI string `json:"subject_key_id"`
		}
		if err := json.Unmarshal(ski, &info); err != nil {
			t.Fatal(err)
		}
		files["active-ski-"+pod] = []byte(info.SKI + "\n")
	}
	for name, b := range files {
		if err := os.WriteFile(filepath.Join(spire, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	r.bundles()
	return r
}

// bundles makes the rendered bundles that the restart of the harness reads.
func (r *rrRig) bundles() {
	r.t.Helper()
	for name, ns := range map[string]string{"otel-uplink": "observability-system", "cell-controller": "cell-controller-system", "envd": "envd-system", "cell-gateway": "gateway-system"} {
		kind := "Deployment"
		if name == "cell-gateway" {
			kind = "StatefulSet"
		}
		dir := filepath.Join(r.build, "dev-cp", "bundles", name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "manifests.yaml"), []byte("apiVersion: apps/v1\nkind: "+kind+"\nmetadata:\n  name: "+name+"\n  namespace: "+ns+"\n"), 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
	admission := filepath.Join(r.build, "dev-cp", "bundles", "admission")
	if err := os.MkdirAll(admission, 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(admission, "manifests.yaml"), []byte("apiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny\n  namespace: kube-system\n"), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// cellsOwe makes the cells acknowledge each adopted set only after n reads of the key sets.
func (r *rrRig) cellsOwe(n int) {
	r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
	r.putMgmt("ack-delay", []byte(fmt.Sprint(n)))
}

func (r *rrRig) runRoot(env []string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	env = append([]string{"STUB_PKIGEN=" + pkigen(r.t), "POC_ROOT_CA=vault/root-ca", "POC_ROOT_CA_ITEM=vault", "POC_SECRET_TOKEN_CMD=printf %s " + token,
		"POC_SECRET_STORE_PROVIDER=" + provider, "ROTATE_POLL=0.05", "PKI_ROTATE_CHECK_WAIT=2", "PKI_ROTATE_ACK_WAIT=3", "PKI_ROTATE_SVID_TTL=1"}, env...)
	cmd := exec.Command("bash", append([]string{filepath.Join(r.scripts, "pki-rotate-root.sh")}, args...)...)
	cmd.Env = r.env(append([]string{"STUB_SCRIPTS=" + r.scripts, "STUB_APPROVERCTL=" + approverctlBinary(r.t)}, env...)...)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	r.assertNoKeys(out.String(), errBuf.String())
	return out.String(), errBuf.String(), code
}

// assertNoKeys fails when the body of a private key or the text of a recovery seed from the secret store is in an output or in any file
// outside the secret store: the build root, the temporary directory, the call log and the state of the fake mgmtd.
func (r *rrRig) assertNoKeys(outputs ...string) {
	r.t.Helper()
	var bad []string
	entries, err := os.ReadDir(filepath.Join(r.stub, "secrets"))
	if err != nil {
		r.t.Fatal(err)
	}
	for _, e := range entries {
		b := mustRead(r.t, filepath.Join(r.stub, "secrets", e.Name()))
		switch {
		case strings.Contains(string(b), "PRIVATE KEY"):
			blk, _ := pem.Decode(b)
			if blk != nil {
				bad = append(bad, base64.StdEncoding.EncodeToString(blk.Bytes)[:40])
			}
		case strings.HasPrefix(string(b), recoverySeedPrefix):
			bad = append(bad, strings.TrimSpace(strings.TrimPrefix(string(b), recoverySeedPrefix)))
		}
	}
	for i, o := range outputs {
		for _, s := range bad {
			if strings.Contains(o, s) {
				r.t.Fatalf("output %d holds a key", i)
			}
		}
	}
	secrets := filepath.Join(r.stub, "secrets")
	err = filepath.WalkDir(r.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p == secrets {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b := strings.ReplaceAll(string(mustRead(r.t, p)), "\n", "")
		for _, s := range bad {
			if strings.Contains(b, s) {
				r.t.Fatalf("the file %s holds a key", p)
			}
		}
		return nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *rrRig) secret(name string) []byte {
	r.t.Helper()
	return mustRead(r.t, filepath.Join(r.stub, "secrets", strings.ReplaceAll(name, "/", "_")))
}

func (r *rrRig) hasSecret(name string) bool {
	_, err := os.Stat(filepath.Join(r.stub, "secrets", strings.ReplaceAll(name, "/", "_")))
	return err == nil
}

func (r *rrRig) pkiFile(name string) string {
	b, err := os.ReadFile(filepath.Join(r.build, "pki", name))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func envValue(text, name string) string {
	for _, line := range strings.Split(text, "\n") {
		if v, ok := strings.CutPrefix(line, name+"="); ok {
			return v
		}
	}
	return ""
}

// events reduces the call log to the events that the root rotation orders: remote key writes, proposals and signatures of env-roots, the
// restarts, the renders and the checks.
func (r *rrRig) events() []string {
	var out []string
	for _, c := range r.calls() {
		switch {
		case strings.HasPrefix(c, "secret-write "):
			out = append(out, "write "+strings.TrimPrefix(c, "secret-write "))
		case strings.HasPrefix(c, "mise run mgmt -- keysets propose --class env-roots"):
			out = append(out, "propose")
		case strings.HasPrefix(c, "mise run mgmt -- keysets sign --class env-roots"):
			out = append(out, "sign")
		case c == "mise run mgmt -- keysets get":
			out = append(out, "get")
		case strings.HasPrefix(c, "render "), strings.HasPrefix(c, "spire-restart "), strings.HasPrefix(c, "spire-ski-check "), c == "spire-upstreamauthority", c == "harness-restart":
			out = append(out, c)
		}
	}
	return out
}

func (r *rrRig) heldRoots() []string {
	var out []string
	for _, k := range r.heldClass(keyset.ClassEnvRoots).Set.Keys {
		out = append(out, k.Data)
	}
	return out
}

func b64(der []byte) string { return base64.StdEncoding.EncodeToString(der) }

func rootCerts(t *testing.T, pemText []byte) []string {
	t.Helper()
	var out []string
	for rest := pemText; ; {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		out = append(out, b64(b.Bytes))
	}
}

// resultOf parses the one JSON line of a successful run.
func resultOf(t *testing.T, out string) map[string]any {
	t.Helper()
	return oneJSON(t, out)
}

func sortedCopy(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// addAndSwitch runs --step add and --step switch, and fails the test when either fails.
func (r *rrRig) runOK(env []string, args ...string) map[string]any {
	r.t.Helper()
	out, errOut, code := r.runRoot(env, args...)
	if code != 0 {
		r.t.Fatalf("pki-rotate-root %v: exit %d\nstdout %s\nstderr %s", args, code, out, errOut)
	}
	return resultOf(r.t, out)
}

// TestRotateRootStepOrder: the default run adds the new root, switches the intermediate and retires the old root, and in each step the
// writes, the quorum, the restart and the renders come in the order of the plan.
func TestRotateRootStepOrder(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	res := r.runOK(nil)
	if res["old_root_sha256"] != r.sha || res["new_root_sha256"] == "" || res["new_root_sha256"] == r.sha || res["emergency"] != false {
		t.Errorf("result %v, want the old digest %s and another new one", res, r.sha)
	}
	for _, key := range []string{"env_roots", "seconds"} {
		m, _ := res[key].(map[string]any)
		for _, step := range []string{"add", "switch", "retire"} {
			if key == "env_roots" && step == "switch" {
				continue
			}
			if _, ok := m[step]; !ok {
				t.Errorf("result %s lacks %s: %v", key, step, res)
			}
		}
	}
	if v := res["env_roots"].(map[string]any); v["add"] != "1.2" || v["retire"] != "1.3" {
		t.Errorf("versions %v, want add 1.2 and retire 1.3", v)
	}
	ev := r.events()
	for _, e := range ev {
		if strings.HasPrefix(e, "render dev-cell-") {
			t.Errorf("the rotation rendered a cell (%q): %v", e, ev)
		}
	}
	// Each milestone must come after the one before it.
	// The switch copies the staged pair of each ordinal, then restarts and checks one server pod at a time.
	milestones := []string{"propose", "sign", "write dev-cp/spire-server/root-cert", "spire-restart spire-server-0", "spire-restart spire-server-1",
		"render dev-cp cell:up", "render management cell:link",
		"write dev-cp/spire-server-0/intermediate-key", "write dev-cp/spire-server-0/intermediate-cert",
		"write dev-cp/spire-server-1/intermediate-key", "write dev-cp/spire-server-1/intermediate-cert",
		"spire-restart spire-server-0", "spire-ski-check spire-server-0", "spire-restart spire-server-1", "spire-ski-check spire-server-1", "harness-restart",
		"propose", "sign", "write dev-cp/spire-server/root-cert", "render dev-cp cell:up", "render management cell:link"}
	at := 0
	for _, m := range milestones {
		i := slices.Index(ev[at:], m)
		if i < 0 {
			t.Fatalf("event %q does not follow its predecessor in %v", m, ev)
		}
		at += i + 1
	}
	if n := strings.Count(strings.Join(ev, "\n"), "\nsign"); n != 6 {
		t.Errorf("%d signatures, want three for each of the two sets: %v", n, ev)
	}
	// The six writes of the new root and the staged intermediate of each server come before the first proposal.
	first := slices.Index(ev, "propose")
	var early []string
	for _, e := range ev[:first] {
		if strings.HasPrefix(e, "write ") {
			early = append(early, e)
		}
	}
	if len(early) != 6 {
		t.Errorf("writes before the first proposal: %v, want six", early)
	}
	if got := r.heldRoots(); len(got) != 1 || got[0] == b64(r.oldDER) {
		t.Errorf("the held set holds %d roots, want the new root alone", len(got))
	}
	reads := map[string]int{}
	for _, n := range r.seedReads() {
		reads[n]++
	}
	for _, i := range []int{1, 2, 3} {
		if n := reads[r.keys[i-1].name]; n != 2 {
			t.Errorf("recovery-%d was read %d times, want once for each of the two sets", i, n)
		}
	}
	if reads[r.keys[3].name] != 0 || reads[r.keys[4].name] != 0 {
		t.Errorf("a seed outside POC_RECOVERY_SIGNERS was read: %v", reads)
	}
}

// TestRotateRootWaitsForAck: the cells acknowledge each adopted set only after several reads, and the next step proposes only after
// the last read. A cell that never acknowledges stops the run at the step, with the commands that are left.
func TestRotateRootWaitsForAck(t *testing.T) {
	t.Parallel()
	t.Run("acks arrive", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.cellsOwe(5)
		r.runOK(nil)
		ev := r.events()
		props := 0
		reads := 0
		for _, e := range ev {
			switch e {
			case "propose":
				props++
				if props == 2 && reads < 5 {
					t.Errorf("the second proposal came after %d reads, want the 5 that the cells needed: %v", reads, ev)
				}
				reads = 0
			case "get":
				reads++
			}
		}
		if props != 2 {
			t.Errorf("%d proposals, want 2", props)
		}
	})
	t.Run("a cell never acknowledges", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.cellsOwe(100000)
		out, _, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"})
		var line struct {
			Error     string   `json:"error"`
			Step      string   `json:"step"`
			Remaining []string `json:"remaining"`
		}
		if code != 1 || json.Unmarshal([]byte(out), &line) != nil || !strings.Contains(line.Error, "did not acknowledge") || line.Step != "add" {
			t.Fatalf("exit %d, stdout %q; want one error line for the step add", code, out)
		}
		if want := []string{"mise run pki:rotate-root -- --step add", "mise run pki:rotate-root -- --step switch", "mise run pki:rotate-root -- --step retire"}; !slices.Equal(line.Remaining, want) {
			t.Errorf("remaining %v, want %v", line.Remaining, want)
		}
		if slices.Contains(r.events(), "write dev-cp/spire-server-0/intermediate-key") {
			t.Error("the switch started before the cells acknowledged the set")
		}
		if slices.Contains(r.events(), "spire-ski-check spire-server-0") {
			t.Error("a later step ran")
		}
	})
}

// TestRotateRootEmergencySkipsWait: --emergency proposes each set as an emergency change and waits for no acknowledgement, so a cell that
// never acknowledges does not stop the run.
func TestRotateRootEmergencySkipsWait(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.cellsOwe(100000)
	res := r.runOK(nil, "--emergency")
	if res["emergency"] != true {
		t.Errorf("result %v, want emergency true", res)
	}
	props := callsWith(r.calls(), "mise run mgmt -- keysets propose --class env-roots")
	if len(props) != 2 {
		t.Fatalf("proposals %v, want two", props)
	}
	for _, p := range props {
		if !strings.HasSuffix(p, "--emergency") {
			t.Errorf("proposal %q lacks --emergency", p)
		}
	}
	if got := r.heldRoots(); len(got) != 1 {
		t.Errorf("the held set holds %d roots, want the new root alone", len(got))
	}
}

// TestRotateRootResumesAfterSwitch: a run that finds the root switched skips add and switch and runs retire. An add that stopped at the
// renders goes on from the renders: it makes no new root, proposes nothing again and restarts no server.
func TestRotateRootResumesAfterSwitch(t *testing.T) {
	t.Parallel()
	t.Run("retire after switch", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		before := len(callsWith(r.calls(), "secret-write vault/"))
		res := r.runOK(nil)
		skipped, _ := res["skipped"].([]any)
		if len(skipped) != 2 || skipped[0] != "add" || skipped[1] != "switch" {
			t.Errorf("skipped %v, want add and switch", skipped)
		}
		if n := len(callsWith(r.calls(), "secret-write vault/")); n != before || before != 2 {
			t.Errorf("%d writes under the root item (%d before the resume), want the two of the first add only", n, before)
		}
		if got := r.heldRoots(); len(got) != 1 {
			t.Errorf("the held set holds %d roots, want one", len(got))
		}
		if !strings.Contains(r.pkiFile("retired-roots.env"), "ROOT_SHA256="+r.sha+" ") {
			t.Errorf("retired-roots.env is %q, want the old root", r.pkiFile("retired-roots.env"))
		}
	})
	t.Run("add after a failed render", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		if _, _, code := r.runRoot([]string{"STUB_RENDER_FAIL=1"}, "--step", "add"); code != 1 {
			t.Fatalf("exit %d, want the render to fail the step", code)
		}
		roots := len(callsWith(r.calls(), "secret-write vault/"))
		restarts := len(callsWith(r.calls(), "spire-restart"))
		props := len(callsWith(r.calls(), "mise run mgmt -- keysets propose"))
		r.runOK(nil, "--step", "add")
		if n := len(callsWith(r.calls(), "secret-write vault/")); n != roots || roots != 2 {
			t.Errorf("%d writes under the root item, want 2 and no new root on the second run", n)
		}
		if n := len(callsWith(r.calls(), "spire-restart")); n != restarts {
			t.Errorf("the server restarted again (%d, then %d)", restarts, n)
		}
		if n := len(callsWith(r.calls(), "mise run mgmt -- keysets propose")); n != props || props != 1 {
			t.Errorf("%d proposals, want 1", n)
		}
		if got := r.heldRoots(); len(got) != 2 {
			t.Errorf("the held set holds %d roots, want both", len(got))
		}
	})
}

// TestRotateRootReadsNoRootKey: no read names a field under POC_ROOT_CA or POC_ROOT_CA_ITEM, and no name ends in /key. The reads are the
// seeds of the signers, the fields under dev-cp/spire-server and the fields under dev-cp/spire-server-<n> of each server pod.
func TestRotateRootReadsNoRootKey(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK(nil)
	perServer := regexp.MustCompile(`^dev-cp/spire-server-[01]/`)
	for _, name := range r.seedReads() {
		if strings.HasSuffix(name, "/key") || strings.HasPrefix(name, "vault/") {
			t.Errorf("the run read %s", name)
		}
		if !strings.HasPrefix(name, "poc-recovery/recovery-") && !strings.HasPrefix(name, "dev-cp/spire-server/") && !perServer.MatchString(name) {
			t.Errorf("the run read the unexpected name %s", name)
		}
	}
}

// TestRotateRootStagesIntermediate: add writes the root and a staged intermediate for each server pod from one root, each staged
// certificate chains to the new root, each key matches its certificate, the pods get distinct keys, and the active intermediate-key
// and intermediate-cert of each pod stay as they were.
func TestRotateRootStagesIntermediate(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	oldKeys, oldCerts := map[string][]byte{}, map[string][]byte{}
	for _, pod := range rrServers {
		oldKeys[pod], oldCerts[pod] = r.secret("dev-cp/"+pod+"/intermediate-key"), r.secret("dev-cp/"+pod+"/intermediate-cert")
	}
	r.runOK(nil, "--step", "add")
	next := r.pkiFile("root-next.env")
	rootCA := envValue(next, "ROOT_CA")
	if !regexp.MustCompile(`^vault/root-[0-9]{8}T[0-9]{6}Z$`).MatchString(rootCA) {
		t.Fatalf("ROOT_CA is %q, want vault/root-<UTC>", rootCA)
	}
	rootCert, err := x509.ParseCertificate(certDER(t, r.secret(rootCA+"/cert")))
	if err != nil {
		t.Fatal(err)
	}
	rootKey, err := x509.ParseECPrivateKey(certDER(t, r.secret(rootCA+"/key")))
	if err != nil {
		t.Fatal(err)
	}
	if !rootKey.PublicKey.Equal(rootCert.PublicKey.(*ecdsa.PublicKey)) {
		t.Error("the written root key does not match the written root certificate")
	}
	sum := sha256.Sum256(rootCert.Raw)
	if envValue(next, "ROOT_SHA256") != hex.EncodeToString(sum[:]) || envValue(next, "OLD_ROOT_SHA256") != r.sha {
		t.Errorf("root-next.env is %q, want the digests of the new and the old root", next)
	}
	var skis []string
	for _, pod := range rrServers {
		staged, err := x509.ParseCertificate(certDER(t, r.secret("dev-cp/"+pod+"/next-intermediate-cert")))
		if err != nil {
			t.Fatal(err)
		}
		if err := staged.CheckSignatureFrom(rootCert); err != nil {
			t.Errorf("the staged intermediate of %s is not signed by the new root: %v", pod, err)
		}
		stagedKey, err := x509.ParseECPrivateKey(certDER(t, r.secret("dev-cp/"+pod+"/next-intermediate-key")))
		if err != nil {
			t.Fatal(err)
		}
		if !stagedKey.PublicKey.Equal(staged.PublicKey.(*ecdsa.PublicKey)) {
			t.Errorf("the staged key of %s does not match its staged certificate", pod)
		}
		if !bytes.Equal(r.secret("dev-cp/"+pod+"/intermediate-key"), oldKeys[pod]) || !bytes.Equal(r.secret("dev-cp/"+pod+"/intermediate-cert"), oldCerts[pod]) {
			t.Errorf("add changed intermediate-key or intermediate-cert of %s", pod)
		}
		if got := envValue(next, "NEXT_INTERMEDIATE_SKI_"+strings.TrimPrefix(pod, "spire-server-")); got != hex.EncodeToString(staged.SubjectKeyId) {
			t.Errorf("root-next.env names the staged key ID %q for %s, want %x", got, pod, staged.SubjectKeyId)
		}
		skis = append(skis, string(staged.SubjectKeyId))
	}
	if skis[0] == skis[1] {
		t.Error("both server pods got the same staged intermediate")
	}
	both := sortedCopy([]string{b64(r.oldDER), b64(rootCert.Raw)})
	if got := sortedCopy(r.heldRoots()); !slices.Equal(got, both) {
		t.Errorf("the held set holds %v, want both roots", got)
	}
	if got := sortedCopy(rootCerts(t, r.secret("dev-cp/spire-server/root-cert"))); !slices.Equal(got, both) {
		t.Errorf("root-cert holds %v, want both roots", got)
	}
	if got := sortedCopy(rootCerts(t, mustRead(t, filepath.Join(r.stub, "spire", "bundle.pem")))); !slices.Equal(got, both) {
		t.Errorf("the server bundle holds %v, want both roots", got)
	}
}

// TestRotateRootAddFailureNamesWrittenKeys: a write that fails after the others stops add before any proposal, and the error line names
// the remote keys that hold a value, so that the owner can delete them. No root-next.env stays.
func TestRotateRootAddFailureNamesWrittenKeys(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	out, errOut, code := r.runRoot([]string{"STUB_WRITE_FAIL_FOR=dev-cp/spire-server-1/next-intermediate-cert"}, "--step", "add")
	var line struct {
		Error string `json:"error"`
	}
	if code != 1 || json.Unmarshal([]byte(out), &line) != nil {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	for _, want := range []string{"the owner can delete them", "dev-cp/spire-server-1/next-intermediate-key", "dev-cp/spire-server-0/next-intermediate-cert", "/key"} {
		if !strings.Contains(line.Error, want) {
			t.Errorf("error %q lacks %q", line.Error, want)
		}
	}
	if strings.Contains(line.Error, "spire-server-1/next-intermediate-cert") {
		t.Errorf("error %q names the failed write as written", line.Error)
	}
	if r.pkiFile("root-next.env") != "" {
		t.Error("root-next.env stays after a failed add")
	}
	if slices.Contains(r.events(), "propose") {
		t.Error("a proposal followed a failed write")
	}
}

// TestRotateRootAddBranchFailureDoesNotHang: a value branch that fails still opens its output fifo, so add stops with exit 1 inside the
// bound, names the keys that hold a value, and leaves no root-next.env and no proposal.
func TestRotateRootAddBranchFailureDoesNotHang(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	type result struct {
		out, errOut string
		code        int
	}
	done := make(chan result, 1)
	go func() {
		out, errOut, code := r.runRoot([]string{"STUB_PKI_FAIL=key"}, "--step", "add")
		done <- result{out, errOut, code}
	}()
	var res result
	select {
	case res = <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("add did not stop within 60 seconds")
	}
	var line struct {
		Error string `json:"error"`
	}
	if res.code != 1 || json.Unmarshal([]byte(res.out), &line) != nil {
		t.Fatalf("exit %d, stdout %q, stderr %q", res.code, res.out, res.errOut)
	}
	for _, want := range []string{"the owner can delete them", "/cert", "dev-cp/spire-server-0/next-intermediate-cert", "dev-cp/spire-server-1/next-intermediate-cert"} {
		if !strings.Contains(line.Error, want) {
			t.Errorf("error %q lacks %q", line.Error, want)
		}
	}
	if strings.Contains(line.Error, "/key") || strings.Contains(line.Error, "next-intermediate-key") {
		t.Errorf("error %q names a key as written", line.Error)
	}
	if r.pkiFile("root-next.env") != "" {
		t.Error("root-next.env stays after a failed add")
	}
	if slices.Contains(r.events(), "propose") {
		t.Error("a proposal followed a failed branch")
	}
}

// TestRotateRootAddWritesOneAtATime: a store that refuses a write while another is in progress still takes the six writes of add, and
// each value arrives complete with one final newline.
func TestRotateRootAddWritesOneAtATime(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK([]string{"STUB_WRITE_EXCLUSIVE=1"}, "--step", "add")
	rootCA := envValue(r.pkiFile("root-next.env"), "ROOT_CA")
	for _, name := range []string{rootCA + "/key", rootCA + "/cert", "dev-cp/spire-server-0/next-intermediate-key", "dev-cp/spire-server-0/next-intermediate-cert",
		"dev-cp/spire-server-1/next-intermediate-key", "dev-cp/spire-server-1/next-intermediate-cert"} {
		got := r.secret(name)
		if !bytes.HasPrefix(got, []byte("-----BEGIN ")) || !bytes.HasSuffix(got, []byte("-----\n")) || bytes.HasSuffix(got, []byte("\n\n")) {
			t.Errorf("%s is not one complete PEM block that ends in one newline", name)
		}
		if block, rest := pem.Decode(got); block == nil || len(rest) != 0 {
			t.Errorf("%s does not decode as exactly one PEM block", name)
		}
	}
}

// TestRotateRootSwitchChecksStagedChain: a staged certificate of another root for the second server pod stops switch before any write,
// also the copy of the first pod, and before the marker.
func TestRotateRootSwitchChecksStagedChain(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK(nil, "--step", "add")
	other := rrPkigen(t, nil, "root")
	foreign := rrPkigen(t, rrPkigen(t, other, "intermediate", "--days", "30"), "cert")
	if err := os.WriteFile(filepath.Join(r.stub, "secrets", "dev-cp_spire-server-1_next-intermediate-cert"), foreign, 0o600); err != nil {
		t.Fatal(err)
	}
	writes := len(callsWith(r.calls(), "secret-write "))
	out, _, code := r.runRoot(nil, "--step", "switch")
	if code != 1 || !strings.Contains(out, "does not chain to the new root") {
		t.Fatalf("exit %d, stdout %q; want a refusal that names the chain", code, out)
	}
	if n := len(callsWith(r.calls(), "secret-write ")); n != writes {
		t.Errorf("%d writes after the refusal, want none", n-writes)
	}
	if _, err := os.Stat(filepath.Join(r.build, "pki", "intermediate-rotating")); err == nil {
		t.Error("a refused switch left the marker")
	}
	if r.pkiFile("root-next.env") == "" || r.pkiFile("root.env") != "" {
		t.Error("a refused switch changed root-next.env or root.env")
	}
}

// TestRotateRootSwitchChecksActiveSKI: after the restart the script compares the subject key ID of the upstream authority of the active
// X.509 authority with the staged certificate. With the old authority, switch exits 1, root-next.env stays and the harness does not
// restart. With the new one, root.env names the new root and the harness restarts.
func TestRotateRootSwitchChecksActiveSKI(t *testing.T) {
	t.Parallel()
	t.Run("old_ski", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		out, _, code := r.runRoot([]string{"STUB_DISK_STALE=1"}, "--step", "switch")
		if code != 1 || !strings.Contains(out, "has the upstream authority") {
			t.Fatalf("exit %d, stdout %q; want a failure that names the upstream authority", code, out)
		}
		if r.pkiFile("root-next.env") == "" || r.pkiFile("root.env") != "" {
			t.Error("root-next.env must stay and root.env must not exist")
		}
		if slices.Contains(r.events(), "harness-restart") {
			t.Error("the harness restarted after a failed check")
		}
		if _, err := os.Stat(filepath.Join(r.build, "pki", "intermediate-rotating")); err != nil {
			t.Error("the marker went although the check failed")
		}
	})
	t.Run("new_ski", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		next := r.pkiFile("root-next.env")
		r.runOK(nil, "--step", "switch")
		root := r.pkiFile("root.env")
		if envValue(root, "ROOT_CA") != envValue(next, "ROOT_CA") || envValue(root, "ROOT_SHA256") != envValue(next, "ROOT_SHA256") || r.pkiFile("root-next.env") != "" {
			t.Errorf("root.env is %q after the switch, want the new root of %q", root, next)
		}
		ev := r.events()
		if i, j := slices.Index(ev, "spire-ski-check spire-server-1"), slices.Index(ev, "harness-restart"); i < 0 || j < i {
			t.Errorf("events %v, want the check of each server before the harness restart", ev)
		}
		if _, err := os.Stat(filepath.Join(r.build, "pki", "intermediate-rotating")); err == nil {
			t.Error("the marker stays after the check")
		}
		for _, pod := range rrServers {
			if !bytes.Equal(r.secret("dev-cp/"+pod+"/intermediate-cert"), r.secret("dev-cp/"+pod+"/next-intermediate-cert")) ||
				!bytes.Equal(r.secret("dev-cp/"+pod+"/intermediate-key"), r.secret("dev-cp/"+pod+"/next-intermediate-key")) {
				t.Errorf("the intermediate of %s is not its staged one", pod)
			}
			w := callsWith(r.calls(), "secret-write dev-cp/"+pod+"/intermediate-")
			if len(w) != 2 || !strings.HasSuffix(w[0], "intermediate-key") || !strings.HasSuffix(w[1], "intermediate-cert") {
				t.Errorf("copies %v of %s, want the key and then the certificate", w, pod)
			}
		}
	})
	t.Run("harness restart fails", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		if err := os.RemoveAll(filepath.Join(r.build, "dev-cp")); err != nil {
			t.Fatal(err)
		}
		out, _, code := r.runRoot(nil, "--step", "switch")
		if code != 1 || !strings.Contains(out, "CELL=dev-cp mise run cell:restart") || !strings.Contains(out, "worktree that rendered the harness") {
			t.Fatalf("exit %d, stdout %q; want the restart command and the worktree", code, out)
		}
		if r.pkiFile("root.env") == "" || r.pkiFile("root-next.env") != "" {
			t.Error("the check passed, so root.env must name the new root")
		}
	})
}

// TestRotateRootRetireKeepsServerBundle: retire runs no upstreamauthority command and restarts no server, root-cert and the held set hold
// the new root alone, retired-roots.env names the old root with its end time, and the bundle of the server still holds both roots.
func TestRotateRootRetireKeepsServerBundle(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK(nil, "--step", "add")
	r.runOK(nil, "--step", "switch")
	restarts := len(callsWith(r.calls(), "spire-restart"))
	next := envValue(r.pkiFile("root.env"), "ROOT_CERT_B64")
	r.runOK(nil, "--step", "retire")
	if got := callsWith(r.calls(), "spire-upstreamauthority"); len(got) != 0 {
		t.Errorf("an upstreamauthority command ran: %v", got)
	}
	for _, c := range callsWith(r.calls(), "kubectl ") {
		if strings.Contains(c, "upstreamauthority") {
			t.Errorf("kubectl ran %q", c)
		}
	}
	if n := len(callsWith(r.calls(), "spire-restart")); n != restarts {
		t.Error("retire restarted the server")
	}
	if got := rootCerts(t, r.secret("dev-cp/spire-server/root-cert")); len(got) != 1 || got[0] != next {
		t.Errorf("root-cert holds %v, want the new root alone", got)
	}
	if got := r.heldRoots(); len(got) != 1 || got[0] != next {
		t.Errorf("the held set holds %v, want the new root alone", got)
	}
	retired := r.pkiFile("retired-roots.env")
	old, _ := x509.ParseCertificate(r.oldDER)
	if !strings.Contains(retired, "ROOT_SHA256="+r.sha+" NOT_AFTER="+old.NotAfter.UTC().Format("2006-01-02T15:04:05Z")+" ") {
		t.Errorf("retired-roots.env is %q, want the old root with its end time", retired)
	}
	if got := rootCerts(t, mustRead(t, filepath.Join(r.stub, "spire", "bundle.pem"))); len(got) != 2 {
		t.Errorf("the server bundle holds %d roots, want both", len(got))
	}
	ev := r.events()
	if j := slices.Index(ev, "harness-restart"); j < 0 || !slices.Contains(ev[j:], "write dev-cp/spire-server/root-cert") {
		t.Errorf("events %v, want the root-cert write of retire after the switch", ev)
	}
}

// TestRotateRootNamesHaveThreeParts: every name that reaches the read or write command has three parts with no empty part, no space and
// no extra slash, and a new root lives at <POC_ROOT_CA_ITEM>/root-<UTC>.
func TestRotateRootNamesHaveThreeParts(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK(nil)
	names := r.seedReads()
	for _, c := range callsWith(r.calls(), "secret-write ") {
		names = append(names, strings.TrimPrefix(c, "secret-write "))
	}
	if len(names) < 10 {
		t.Fatalf("only %d names reached the commands: %v", len(names), names)
	}
	for _, n := range names {
		parts := strings.Split(n, "/")
		if len(parts) != 3 || slices.Contains(parts, "") || strings.ContainsAny(n, " \t") {
			t.Errorf("the name %q does not have three parts", n)
		}
	}
}

// TestRotateRootKeepsRootInPipes: the script never assigns a read of a secret that is not a certificate, builds no here-string, heredoc,
// temporary file or trace, pipes the new root from one pkigen call into one tee, and writes every secret through the write command in a pipe.
func TestRotateRootKeepsRootInPipes(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../scripts/pki-rotate-root.sh")
	if err != nil {
		t.Fatal(err)
	}
	certRead := regexp.MustCompile(`read_secret "\$(trusted_name|next_cert_name|inter_cert_name)"[^|]*\| pem_bodies`)
	keyCopy := regexp.MustCompile(`^\s*read_secret "\$next_(key|cert)_name" \| bash -c "\$POC_SECRET_WRITE_CMD" _ "\$inter_(key|cert)_name" \\$`)
	publicHere := regexp.MustCompile(`<<<\s*"?\$\{?(\w+)`)
	roots := 0
	for i, line := range strings.Split(string(b), "\n") {
		code, _, _ := strings.Cut(strings.TrimSpace(line), " || fail")
		if strings.HasPrefix(code, "#") {
			continue
		}
		if strings.Contains(code, "pki root") {
			roots++
			if !strings.Contains(code, `| tee "$d/rk" "$d/rc" >"$d/ri"`) {
				t.Errorf("line %d makes the root outside one pipe into tee: %s", i+1, line)
			}
		}
		if strings.Contains(code, "POC_SECRET_READ_CMD") && !strings.HasPrefix(code, "need_settings") && !strings.HasPrefix(code, "load_local_settings") && !strings.HasPrefix(code, "read_secret()") {
			t.Errorf("line %d reads the secret manager outside read_secret: %s", i+1, line)
		}
		if strings.Contains(code, "read_secret") && !strings.HasPrefix(code, "read_secret()") && !certRead.MatchString(code) && !keyCopy.MatchString(code) {
			t.Errorf("line %d uses read_secret outside the pinned forms: %s", i+1, line)
		}
		for _, m := range publicHere.FindAllStringSubmatch(code, -1) {
			if !slices.Contains([]string{"roots", "bodies"}, m[1]) {
				t.Errorf("line %d has a here-string of $%s: %s", i+1, m[1], line)
			}
		}
		for _, bad := range []*regexp.Regexp{regexp.MustCompile(`\bmktemp\b`), regexp.MustCompile(`\bset\s+-[a-wyz]*x`), regexp.MustCompile(`xtrace`), regexp.MustCompile(`BASH_XTRACEFD`),
			regexp.MustCompile(`<<-?\s*['"]?[A-Za-z_]`), regexp.MustCompile(`=\s*["']?\$?\{?POC_SECRET_(READ|WRITE)_CMD`), regexp.MustCompile(`pki_root_bundle`), regexp.MustCompile(`\bkeygen\b`)} {
			if bad.MatchString(code) {
				t.Errorf("line %d has %q: %s", i+1, bad, line)
			}
		}
	}
	if roots != 1 {
		t.Errorf("the script makes a root in %d places, want one", roots)
	}
	r := newRRRig(t)
	res := r.runOK([]string{"SHELLOPTS=xtrace"})
	if res["old_root_sha256"] != r.sha {
		t.Errorf("result %v", res)
	}
	if _, errOut, _ := r.runRoot([]string{"SHELLOPTS=xtrace"}, "--step", "retire"); errOut == "" {
		t.Error("the trace run printed nothing")
	}
}

// TestRotateRootRetireWaitsForIsland: a cell that does not acknowledge the retire set stops the step with status 4, one JSON line that names the
// cell, the version and the resume command, and no RETIRE_ACKED. The same command after the acknowledgement signs and renders nothing again and
// writes RETIRE_ACKED. Any other failure of the step exits with status 1.
func TestRotateRootRetireWaitsForIsland(t *testing.T) {
	t.Parallel()
	t.Run("timeout then resume", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		out, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "retire")
		var line struct {
			Step    string   `json:"step"`
			Version string   `json:"version"`
			Unacked []string `json:"unacked"`
			Resume  string   `json:"resume"`
		}
		if code != 4 || json.Unmarshal([]byte(strings.TrimSpace(out)), &line) != nil {
			t.Fatalf("exit %d, stdout %q, stderr %q; want status 4 and one JSON line", code, out, errOut)
		}
		if line.Step != "retire" || line.Version != "1.3" || !slices.Equal(line.Unacked, []string{"dev-cell-2"}) || line.Resume != "mise run pki:rotate-root -- --step retire" {
			t.Errorf("line %+v, want the retire step, version 1.3, the cell dev-cell-2 and the resume command", line)
		}
		if got := envValue(r.pkiFile("root.env"), "RETIRE_ACKED"); got != "" {
			t.Errorf("RETIRE_ACKED is %q after the timeout, want none", got)
		}
		proposals := len(callsWith(r.calls(), "mise run mgmt -- keysets propose"))
		renders := len(callsWith(r.calls(), "render "))
		if err := os.Remove(r.mgmtPath("unacked-env-roots.txt")); err != nil {
			t.Fatal(err)
		}
		r.putMgmt("ack-gets", []byte("0"))
		r.runOK(nil, "--step", "retire")
		if got := envValue(r.pkiFile("root.env"), "RETIRE_ACKED"); got != "1.3" {
			t.Errorf("RETIRE_ACKED is %q after the resume, want 1.3", got)
		}
		if n := len(callsWith(r.calls(), "mise run mgmt -- keysets propose")); n != proposals {
			t.Errorf("%d proposals after the resume, want the %d before", n, proposals)
		}
		if n := len(callsWith(r.calls(), "render ")); n != renders {
			t.Errorf("%d renders after the resume, want the %d before", n, renders)
		}
	})
	t.Run("a connected cell that did not acknowledge exits 1", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-1 dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		out, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1", `STUB_GW_STATUS={"streams":{"dev-cell-1":0,"dev-cell-2":2}}`}, "--step", "retire")
		if code != 1 || strings.Contains(out, "waits for acknowledgements") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want status 1 and no waiting line", code, out, errOut)
		}
		if !strings.Contains(errOut, "dev-cell-2") || strings.Contains(errOut, "(dev-cell-1") || !strings.Contains(errOut, "mise run keysets -- show") {
			t.Errorf("stderr %q, want the connected cell dev-cell-2 only and the keysets show command", errOut)
		}
		if got := envValue(r.pkiFile("root.env"), "RETIRE_ACKED"); got != "" {
			t.Errorf("RETIRE_ACKED is %q, want none", got)
		}
	})
	t.Run("a gateway that does not answer exits 1", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		if _, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1", "STUB_GW_FAIL=1"}, "--step", "retire"); code != 1 || !strings.Contains(errOut, "dev-cell-2") {
			t.Errorf("exit %d, stderr %q, want status 1 and the cell", code, errOut)
		}
	})
	t.Run("an empty unacked list at the second read exits 1", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		// Each read takes longer than the wait of 1 s, so the wait makes one read and the check after it makes the second.
		r.putMgmt("get-sleep-ms", []byte("1100"))
		env := []string{"PKI_ROTATE_ACK_WAIT=1"}
		if _, errOut, code := r.runRoot(env, "--step", "retire"); code != 4 {
			t.Fatalf("exit %d, stderr %q, want status 4", code, errOut)
		}
		gets := func() int {
			b, err := os.ReadFile(r.mgmtPath("gets"))
			if err != nil {
				t.Fatal(err)
			}
			n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
			return n
		}
		before := gets()
		if _, errOut, code := r.runRoot(env, "--step", "retire"); code != 4 {
			t.Fatalf("exit %d, stderr %q, want status 4 for the resume", code, errOut)
		}
		reads := gets() - before
		r.putMgmt("ack-gets", []byte(strconv.Itoa(reads)))
		out, errOut, code := r.runRoot(env, "--step", "retire")
		if code != 1 || strings.Contains(out, "waits for acknowledgements") || !strings.Contains(errOut, "mise run keysets -- show") {
			t.Errorf("exit %d, stdout %q, stderr %q; want status 1, no waiting line and the keysets show command", code, out, errOut)
		}
	})
	t.Run("a held set below the awaited one redoes the step", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		if _, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "retire"); code != 4 {
			t.Fatalf("exit %d, stderr %q, want status 4", code, errOut)
		}
		root := r.pkiFile("root.env")
		if err := os.WriteFile(filepath.Join(r.build, "pki", "root.env"), []byte(strings.ReplaceAll(root, "RETIRE_SET=1.3", "RETIRE_SET=1.9")), 0o644); err != nil {
			t.Fatal(err)
		}
		renders := len(callsWith(r.calls(), "render "))
		_, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "retire")
		if code != 4 {
			t.Fatalf("exit %d, stderr %q, want status 4 after the redo", code, errOut)
		}
		if n := len(callsWith(r.calls(), "render ")); n <= renders {
			t.Errorf("%d renders, want more than the %d before: the step must redo the renders", n, renders)
		}
		if got := envValue(r.pkiFile("root.env"), "RETIRE_SET"); got != "1.3" {
			t.Errorf("RETIRE_SET is %q after the redo, want 1.3", got)
		}
	})
	t.Run("an emergency rerun keeps the emergency prefix", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		if _, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "retire"); code != 4 {
			t.Fatalf("exit %d, stderr %q, want status 4", code, errOut)
		}
		r.runOK(nil, "--step", "retire", "--emergency")
		if got := envValue(r.pkiFile("root.env"), "RETIRE_ACKED"); got != "emergency-1.3" {
			t.Errorf("RETIRE_ACKED is %q, want emergency-1.3", got)
		}
	})
	t.Run("another failure exits 1", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		if _, _, code := r.runRoot([]string{"STUB_RENDER_FAIL=1"}, "--step", "retire"); code != 1 {
			t.Errorf("exit %d, want 1 for a failed render", code)
		}
		if got := envValue(r.pkiFile("root.env"), "RETIRE_SET"); got != "" {
			t.Errorf("RETIRE_SET is %q after a failed render, want none", got)
		}
	})
}

// TestRotateRootSwitchRefusesAnotherServerCount: a root-next.env of a rotation of one server (M11) and one of another server count stop
// switch before any write and before the marker, with a message that names the cause. The M11 message does not tell the owner to delete
// the file.
func TestRotateRootSwitchRefusesAnotherServerCount(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, want, deny string
		edit             func(lines []string) []string
	}{
		{name: "M11", want: "comes from a rotation of one server (M11)", deny: "Delete it", edit: func(lines []string) []string {
			var out []string
			for _, l := range lines {
				if v, ok := strings.CutPrefix(l, "NEXT_INTERMEDIATE_SKI_0="); ok {
					out = append(out, "NEXT_INTERMEDIATE_SKI="+v)
				} else if !strings.HasPrefix(l, "NEXT_INTERMEDIATE_SKI_") {
					out = append(out, l)
				}
			}
			return out
		}},
		{name: "another count", want: "stages an intermediate for 1 servers, and dev-cp runs 2", edit: func(lines []string) []string {
			var out []string
			for _, l := range lines {
				if !strings.HasPrefix(l, "NEXT_INTERMEDIATE_SKI_1=") {
					out = append(out, l)
				}
			}
			return out
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRRRig(t)
			r.runOK(nil, "--step", "add")
			path := filepath.Join(r.build, "pki", "root-next.env")
			lines := strings.Split(strings.TrimRight(r.pkiFile("root-next.env"), "\n"), "\n")
			if err := os.WriteFile(path, []byte(strings.Join(tc.edit(lines), "\n")+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
			writes := len(callsWith(r.calls(), "secret-write "))
			out, _, code := r.runRoot(nil, "--step", "switch")
			if code != 1 || !strings.Contains(out, tc.want) || (tc.deny != "" && strings.Contains(out, tc.deny)) {
				t.Fatalf("exit %d, stdout %q; want a refusal with %q", code, out, tc.want)
			}
			if n := len(callsWith(r.calls(), "secret-write ")); n != writes {
				t.Errorf("%d writes after the refusal, want none", n-writes)
			}
			if _, err := os.Stat(filepath.Join(r.build, "pki", "intermediate-rotating")); err == nil {
				t.Error("a refused switch left the marker")
			}
		})
	}
}
