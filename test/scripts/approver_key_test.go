package scripts

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyseed"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// The test binary plays mgmtd for the approver scripts. The stub mise runs it with APPROVER_FAKE_MGMT=1 and the arguments of
// mgmt, and it keeps the directory of mgmtd in $STUB_DIR/mgmt: held.env, pending.env and key (the 32-byte seed of the key of mgmtd).
func init() {
	if os.Getenv("APPROVER_FAKE_MGMT") == "1" {
		os.Exit(fakeMgmt(os.Args[1:], os.Stdin, os.Stdout))
	}
}

const fakeEnv = "dev"

func fakeMgmtKey(dir string) (ed25519.PrivateKey, error) {
	seed, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil {
		return nil, err
	}
	return ed25519.NewKeyFromSeed(seed), nil
}

func fakeFail(out io.Writer, msg string) int {
	b, _ := json.Marshal(map[string]string{"level": "ERROR", "msg": "mgmtd failed", "error": msg})
	fmt.Fprintf(out, "%s\n", b)
	return 1
}

// fakeReorder returns the directory envelope with the same value in other bytes: the keys of the payload in alphabetical order, signed
// by the key of mgmtd. The approver signatures do not carry over.
func fakeReorder(env []byte, key ed25519.PrivateKey) []byte {
	body, _, err := record.Signatures(env, approve.DirectoryPayloadType)
	if err != nil {
		return env
	}
	var v map[string]any
	if json.Unmarshal(body, &v) != nil {
		return env
	}
	b, _ := json.Marshal(v)
	out, err := record.SignEnvelopeAs(approve.DirectoryPayloadType, approve.KeyIDMgmt, b, key)
	if err != nil {
		return env
	}
	return out
}

// fakeMgmt answers `approvers get`, `approvers propose` and `approvers approve --id <id>` as mgmtd does.
func fakeMgmt(args []string, in io.Reader, out io.Writer) int {
	dir := filepath.Join(os.Getenv("STUB_DIR"), "mgmt")
	if f, err := os.OpenFile(filepath.Join(os.Getenv("STUB_DIR"), "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintf(f, "mgmt %s\n", strings.Join(args, " "))
		f.Close()
	}
	if len(args) >= 2 && args[0] == "bundle" {
		return fakeBundle(dir, args, in, out)
	}
	if len(args) >= 2 && args[0] == "keys" {
		return fakeKeys(dir, args, in, out)
	}
	key, err := fakeMgmtKey(dir)
	if err != nil || len(args) < 2 || args[0] != "approvers" {
		return fakeFail(out, "unexpected mgmt call")
	}
	held, err := os.ReadFile(filepath.Join(dir, "held.env"))
	switch args[1] {
	case "init":
		if err == nil {
			return fakeFail(out, "approvers_exist")
		}
		body, _ := io.ReadAll(in)
		if _, verr := approve.VerifyGenesis(body, fakeEnv); verr != nil {
			return fakeFail(out, "approvers_invalid "+approve.RefusalDetail(verr))
		}
		_ = os.WriteFile(filepath.Join(dir, "held.env"), body, 0o644)
		held, err = body, nil
		args = []string{"approvers", "get"}
	case "restore":
		body, _ := io.ReadAll(in)
		next, _, nerr := approve.ParseDirectory(body)
		if nerr != nil {
			return fakeFail(out, "approvers_invalid decode")
		}
		if cur, _, cerr := approve.ParseDirectory(held); err == nil && (cerr != nil || next.Directory.Version.Counter < cur.Directory.Version.Counter) {
			return fakeFail(out, "approvers_invalid version")
		}
		_ = os.WriteFile(filepath.Join(dir, "held.env"), body, 0o644)
		held, err = body, nil
		args = []string{"approvers", "get"}
	}
	if err != nil {
		return fakeFail(out, "approvers: no_directory")
	}
	pending, _ := os.ReadFile(filepath.Join(dir, "pending.env"))
	recovery := fakeRecoveryKeys(dir)
	view := func() int {
		h, _, err := approve.ParseDirectory(held)
		if err != nil {
			return fakeFail(out, "held directory unreadable")
		}
		v := mgmtapi.ApproversView{Version: h.Directory.Version, Envelope: held, Approvers: []mgmtapi.ApproverView{}}
		for _, a := range h.Directory.Approvers {
			v.Approvers = append(v.Approvers, mgmtapi.ApproverView{ID: a.ID, Roles: a.Roles, PublicKey: a.PublicKey})
		}
		if len(pending) > 0 {
			v.Pending = pending
		}
		b, _ := json.Marshal(v)
		fmt.Fprintf(out, "%s\n", b)
		return 0
	}
	cur, _, err := approve.ParseDirectory(held)
	if err != nil {
		return fakeFail(out, "held directory unreadable")
	}
	switch args[1] {
	case "get":
		if os.Getenv("STUB_MGMT_FAIL") != "" {
			return fakeFail(out, "boom")
		}
		return view()
	case "propose":
		body, _ := io.ReadAll(in)
		var next approve.Directory
		if record.DecodeStrict(body, &next) != nil {
			return fakeFail(out, "approvers_invalid decode")
		}
		if next.Version.Counter != cur.Directory.Version.Counter+1 || next.PreviousSHA256 != cur.PayloadSHA256 {
			return fakeFail(out, "approvers_invalid version")
		}
		if os.Getenv("STUB_PROPOSE_OTHER") != "" && len(next.Approvers) > 0 {
			// A mgmtd that holds another directory than the one it was given.
			next.Approvers[len(next.Approvers)-1].Roles = []string{"platform"}
		}
		if os.Getenv("STUB_MGMT_EVIL") != "" {
			_, evil := apGen2()
			next.Approvers = append(next.Approvers, approve.Approver{ID: "zz-evil", Roles: []string{"platform"}, PublicKey: evil.Public().(ed25519.PublicKey)})
		}
		env, err := approve.SignDirectory(next, approve.KeyIDMgmt, key)
		if err != nil {
			return fakeFail(out, "approvers_invalid shape")
		}
		if os.Getenv("STUB_PROPOSE_REORDER") != "" {
			env = fakeReorder(env, key)
		}
		pending = env
		_ = os.WriteFile(filepath.Join(dir, "pending.env"), env, 0o644)
		return view()
	case "approve":
		if len(args) != 4 || args[2] != "--id" {
			return fakeFail(out, "approve needs --id")
		}
		id := args[3]
		body, _ := io.ReadAll(in)
		if len(pending) == 0 {
			return fakeFail(out, "payload_invalid no_pending")
		}
		pbody, psigs, _ := record.Signatures(pending, approve.DirectoryPayloadType)
		if os.Getenv("STUB_APPROVE_FAIL_SECOND") != "" && len(psigs) >= 2 {
			// mgmtd holds the first approval, and it refuses the second.
			return fakeFail(out, "approvers_invalid boom")
		}
		abody, asigs, err := record.Signatures(body, approve.DirectoryPayloadType)
		if err != nil || !bytes.Equal(pbody, abody) {
			return fakeFail(out, "approvers_invalid payload")
		}
		i := slices.IndexFunc(asigs, func(s record.Signature) bool { return s.KeyID == id })
		j := slices.IndexFunc(cur.Directory.Approvers, func(a approve.Approver) bool { return a.ID == id })
		var signerKey ed25519.PublicKey
		if j >= 0 {
			signerKey = cur.Directory.Approvers[j].PublicKey
		} else if k, ok := recovery[id]; ok {
			signerKey = k
		}
		if i < 0 || signerKey == nil || !record.VerifySignature(approve.DirectoryPayloadType, abody, asigs[i], signerKey) {
			return fakeFail(out, "approvers_invalid signature")
		}
		merged, err := record.AppendSignature(pending, approve.DirectoryPayloadType, asigs[i])
		if err != nil {
			return fakeFail(out, "too_many_approvals")
		}
		signers := approve.Signers{MgmtKeys: []ed25519.PublicKey{key.Public().(ed25519.PublicKey)}, Recovery: recovery}
		if os.Getenv("STUB_MGMT_KEY_OUTSIDE") != "" {
			// The key of mgmtd is not in the held mgmt-keys set, so its signature counts for nothing.
			other, _, _ := ed25519.GenerateKey(rand.Reader)
			signers.MgmtKeys = []ed25519.PublicKey{other}
		}
		if _, changed, err := approve.Adopt(&cur, merged, fakeEnv, signers); err == nil && changed {
			held, pending = merged, nil
			if os.Getenv("STUB_ADOPT_REORDER") != "" {
				held = fakeReorder(merged, key)
			}
			_ = os.WriteFile(filepath.Join(dir, "held.env"), held, 0o644)
			_ = os.Remove(filepath.Join(dir, "pending.env"))
		} else {
			pending = merged
			_ = os.WriteFile(filepath.Join(dir, "pending.env"), merged, 0o644)
		}
		return view()
	}
	return fakeFail(out, "unexpected mgmt call")
}

var (
	approverctlOnce sync.Once
	approverctlPath string
	approverctlErr  error
)

func approverctlBinary(t *testing.T) string {
	t.Helper()
	approverctlOnce.Do(func() {
		dir, err := os.MkdirTemp("", "approverctl")
		if err != nil {
			approverctlErr = err
			return
		}
		approverctlPath = filepath.Join(dir, "approverctl")
		if out, err := exec.Command("go", "build", "-o", approverctlPath, "../../cmd/approverctl").CombinedOutput(); err != nil {
			approverctlErr = fmt.Errorf("go build cmd/approverctl: %v: %s", err, out)
		}
	})
	if approverctlErr != nil {
		t.Fatal(approverctlErr)
	}
	return approverctlPath
}

// apMise stands in for mise: approverctl runs the real binary, and mgmt runs the test binary as the fake mgmtd.
const apMise = `#!/usr/bin/env bash
set -euo pipefail
echo "mise $*" >>"$STUB_DIR/calls"
[[ "${1:-}" == run ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
task="$2"; shift 2
[[ "${1:-}" != -- ]] || shift
case "$task" in
  approverctl) exec "$STUB_APPROVERCTL" "$@" ;;
  keysetctl) exec "$STUB_KEYSETCTL" "$@" ;;
  mgmt) APPROVER_FAKE_MGMT=1 exec "$STUB_TESTBIN" "$@" ;;
  *) echo "unexpected mise task: $task" >&2; exit 2 ;;
esac
`

const apOldTime = "20260101T000000Z"

type apKey struct {
	id    string
	roles []string
	key   ed25519.PrivateKey
	name  string
}

func (k apKey) pub() string {
	return base64.StdEncoding.EncodeToString(k.key.Public().(ed25519.PublicKey))
}
func (k apKey) sha() string {
	sum := sha256.Sum256(k.key.Public().(ed25519.PublicKey))
	return hex.EncodeToString(sum[:])
}

type apRig struct {
	t                    *testing.T
	root, bin, stub, tmp string
	build                string
	keys                 []apKey
	mgmt                 ed25519.PrivateKey
}

func newApRig(t *testing.T) *apRig {
	t.Helper()
	testtool.Need(t, "jq", "bash")
	root := t.TempDir()
	r := &apRig{t: t, root: root, bin: filepath.Join(root, "bin"), stub: filepath.Join(root, "stub"), tmp: filepath.Join(root, "tmp"), build: filepath.Join(root, "build")}
	for _, d := range []string{r.bin, r.stub, r.tmp, filepath.Join(r.stub, "secrets"), filepath.Join(r.stub, "mgmt")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"mise": apMise, "secret-read": opSecretRead, "secret-write": opSecretWrite} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, r.mgmt = apGen(t)
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "key"), r.mgmt.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	_, otherKey := apGen(t)
	if err := os.WriteFile(filepath.Join(r.stub, "secrets", "other"), []byte(apSeedLine(otherKey)), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

func apGen2() (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, k, _ := ed25519.GenerateKey(rand.Reader)
	return pub, k
}

func apGen(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, k
}

func apSeedLine(k ed25519.PrivateKey) string { return keyseed.Format(approve.SeedPrefix, k) + "\n" }

// install sets up three approvers as create and the genesis made them: the seeds in the secret manager, keys.env, and the genesis
// directory in mgmtd.
func (r *apRig) install() {
	r.t.Helper()
	roles := [][]string{{"platform"}, {"platform"}, {"app"}}
	var d approve.Directory
	d.Env, d.Version = fakeEnv, approve.Version{Epoch: 1, Counter: 1}
	for i, id := range []string{"approver-a", "approver-b", "approver-c"} {
		_, k := apGen(r.t)
		ak := apKey{id: id, roles: roles[i], key: k, name: "poc/approver/" + id + "/" + apOldTime}
		r.keys = append(r.keys, ak)
		d.Approvers = append(d.Approvers, approve.Approver{ID: id, Roles: ak.roles, PublicKey: k.Public().(ed25519.PublicKey)})
		r.putSecret(ak.name, k)
	}
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, r.mgmt)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, ak := range r.keys {
		if env, err = record.AddSignature(env, approve.DirectoryPayloadType, ak.id, ak.key); err != nil {
			r.t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "held.env"), env, 0o644); err != nil {
		r.t.Fatal(err)
	}
	var b strings.Builder
	for _, ak := range r.keys {
		v := strings.ToUpper(strings.ReplaceAll(ak.id, "-", "_"))
		fmt.Fprintf(&b, "APPROVER_%s_NAME=%s\nAPPROVER_%s_SHA256=%s\nAPPROVER_%s_PUB=%s\nAPPROVER_%s_ROLES=%s\n", v, ak.name, v, ak.sha(), v, ak.pub(), v, strings.Join(ak.roles, ","))
	}
	if err := os.MkdirAll(filepath.Join(r.build, "approvers"), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.build, "approvers", "keys.env"), []byte(b.String()), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *apRig) putSecret(name string, k ed25519.PrivateKey) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(name, "/", "_")), []byte(apSeedLine(k)), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *apRig) env(extra ...string) []string {
	exe, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	return append([]string{"PATH=" + r.bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"POC_BUILD_ROOT=" + r.build, "TMPDIR=" + r.tmp, "POC_ENVRC_LOCAL=/dev/null", "STUB_DIR=" + r.stub, "STUB_TESTBIN=" + exe,
		"STUB_APPROVERCTL=" + approverctlBinary(r.t), "STUB_KEYSETCTL=" + keysetctlBinary(r.t), `POC_SECRET_READ_CMD=secret-read "$1"`, `POC_SECRET_WRITE_CMD=secret-write "$1"`,
		"POC_APPROVER_KEY=poc/approver"}, extra...)
}

func (r *apRig) run(env []string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	path, err := filepath.Abs("../../scripts/approver-key.sh")
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{path}, args...)...)
	cmd.Env = r.env(env...)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	r.assertNoSeed(out.String(), errBuf.String())
	return out.String(), errBuf.String(), code
}

func (r *apRig) seeds() []string {
	r.t.Helper()
	entries, err := os.ReadDir(filepath.Join(r.stub, "secrets"))
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(r.stub, "secrets", e.Name()))
		if err != nil {
			r.t.Fatal(err)
		}
		if body := strings.TrimPrefix(strings.TrimSpace(string(b)), approve.SeedPrefix); body != "" {
			out = append(out, body)
		}
	}
	return out
}

// assertNoSeed fails when a seed of the secret manager, or the seed prefix, is in an output or in any file under the run directory
// other than the stub secret manager: the build root, TMPDIR, the call log and the state of the fake mgmtd.
func (r *apRig) assertNoSeed(outputs ...string) {
	r.t.Helper()
	bad := append(r.seeds(), approve.SeedPrefix)
	for i, o := range outputs {
		for _, s := range bad {
			if strings.Contains(o, s) {
				r.t.Fatalf("output %d holds the seed or its prefix", i)
			}
		}
	}
	secrets := filepath.Join(r.stub, "secrets")
	err := filepath.WalkDir(r.root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p == secrets {
			return filepath.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, s := range bad {
			if bytes.Contains(b, []byte(s)) {
				r.t.Fatalf("the file %s holds the seed or its prefix", p)
			}
		}
		return nil
	})
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *apRig) calls() []string {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.stub, "calls"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.Split(strings.TrimRight(string(b), "\n"), "\n")
}

func (r *apRig) keysEnv() string {
	b, err := os.ReadFile(filepath.Join(r.build, "approvers", "keys.env"))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func (r *apRig) held() approve.Held {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.stub, "mgmt", "held.env"))
	if err != nil {
		r.t.Fatal(err)
	}
	h, _, err := approve.ParseDirectory(b)
	if err != nil {
		r.t.Fatal(err)
	}
	return h
}

var apKeyNameRE = regexp.MustCompile(`^poc/approver/approver-a/[0-9]{8}T[0-9]{6}Z$`)

func TestApproverKeyCreateThroughPipe(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	out, errOut, code := r.run(nil, "create", "--id", "approver-a", "--role", "platform")
	if code != 0 {
		t.Fatalf("create: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	res := oneJSON(t, out)
	name, _ := res["keyName"].(string)
	if !apKeyNameRE.MatchString(name) || res["created"] != true || res["id"] != "approver-a" {
		t.Fatalf("create printed %v", res)
	}
	b, err := os.ReadFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(name, "/", "_")))
	if err != nil {
		t.Fatalf("the secret manager holds no key at %s: %v", name, err)
	}
	k, err := keyseed.Parse(approve.SeedPrefix, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("the secret manager holds no approver seed line: %v", err)
	}
	ak := apKey{key: k}
	if res["keySHA256"] != ak.sha() {
		t.Fatalf("keySHA256 %v, want %s", res["keySHA256"], ak.sha())
	}
	want := "APPROVER_APPROVER_A_NAME=" + name + "\nAPPROVER_APPROVER_A_SHA256=" + ak.sha() + "\nAPPROVER_APPROVER_A_PUB=" + ak.pub() + "\nAPPROVER_APPROVER_A_ROLES=platform\n"
	if r.keysEnv() != want {
		t.Fatalf("keys.env holds %q, want %q", r.keysEnv(), want)
	}
	entries, _ := os.ReadDir(filepath.Join(r.build, "approvers"))
	if len(entries) != 1 {
		t.Fatalf("build/approvers holds %d files, want keys.env only", len(entries))
	}
	calls := r.calls()
	idx := func(prefix string) int {
		return slices.IndexFunc(calls, func(c string) bool { return strings.HasPrefix(c, prefix) })
	}
	keygen, write, read, derive := idx("mise run approverctl -- keygen --public-file "), idx("secret-write "+name), idx("secret-read "+name), idx("mise run approverctl -- pub")
	if keygen < 0 || write < 0 || read < 0 || derive < 0 || read < write {
		t.Fatalf("calls %q: want keygen into the write command, then the read into pub", calls)
	}
	// A second create of the same ID, and a bad ID, change nothing.
	if _, _, code := r.run(nil, "create", "--id", "approver-a", "--role", "app"); code != 1 {
		t.Errorf("a second create of approver-a exited %d, want 1", code)
	}
	if _, _, code := r.run(nil, "create", "--id", "mgmtd", "--role", "app"); code != 1 {
		t.Errorf("create of mgmtd exited %d, want 1", code)
	}
	if r.keysEnv() != want {
		t.Errorf("a refused create changed keys.env: %q", r.keysEnv())
	}
}

func TestApproverKeyCreateNoCacheOnFailedWrite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		env  string
	}{{"write refused", "STUB_WRITE_FAIL=1"}, {"read refused", "STUB_READ_FAIL=1"}, {"read back gives another seed", "STUB_READ_OTHER=1"}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newApRig(t)
			out, errOut, code := r.run([]string{tc.env}, "create", "--id", "approver-a", "--role", "platform")
			if code != 1 {
				t.Fatalf("exit %d, want 1\nstdout %s\nstderr %s", code, out, errOut)
			}
			oneJSON(t, out)
			if got := r.keysEnv(); got != "" {
				t.Fatalf("a failed create left keys.env: %q", got)
			}
			if entries, _ := os.ReadDir(filepath.Join(r.build, "approvers")); len(entries) != 0 {
				t.Fatalf("a failed create left %d files in build/approvers", len(entries))
			}
		})
	}
}

func TestApproverKeyCheckFindsSwappedKey(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	out, errOut, code := r.run(nil, "check")
	if code != 0 {
		t.Fatalf("check: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if res := oneJSON(t, out); res["match"] != true {
		t.Fatalf("check printed %v, want match true", res)
	}

	// The seed of approver-b changed in the secret manager.
	_, swapped := apGen(t)
	r.putSecret(r.keys[1].name, swapped)
	out, errOut, code = r.run(nil, "check")
	if code != 1 {
		t.Fatalf("check of a swapped seed: exit %d, want 1\nstdout %s\nstderr %s", code, out, errOut)
	}
	res := oneJSON(t, out)
	mm, _ := res["mismatch"].([]any)
	if res["match"] != false || fmt.Sprint(mm) != "[approver-b keys.env approver-b directory]" {
		t.Fatalf("check printed %v, want approver-b to differ in keys.env and in the directory", res)
	}

	// keys.env agrees with the secret manager, and mgmtd holds another key.
	r.putSecret(r.keys[1].name, r.keys[1].key)
	b, _ := os.ReadFile(filepath.Join(r.stub, "mgmt", "held.env"))
	dir := r.held().Directory
	_, k := apGen(t)
	dir.Approvers[2].PublicKey = k.Public().(ed25519.PublicKey)
	dir.Version.Counter = 1
	env, err := approve.SignDirectory(dir, approve.KeyIDMgmt, r.mgmt)
	if err != nil || len(b) == 0 {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "held.env"), env, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, code = r.run(nil, "check")
	res = oneJSON(t, out)
	mm, _ = res["mismatch"].([]any)
	if code != 1 || fmt.Sprint(mm) != "[approver-c directory]" {
		t.Fatalf("check: exit %d, %v; want only approver-c in the directory to differ", code, res)
	}

	// mgmtd holds no directory.
	if err := os.Remove(filepath.Join(r.stub, "mgmt", "held.env")); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = r.run(nil, "check")
	if res = oneJSON(t, out); code != 0 || res["match"] != true || !strings.Contains(out, `"directory":"not_applicable"`) {
		t.Fatalf("check with no directory: exit %d, %s\n%s", code, out, errOut)
	}
}

func TestApproverKeyRotateUsesTwoOthers(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"overlap", "emergency"} {
		t.Run(mode, func(t *testing.T) {
			r := newApRig(t)
			r.install()
			args := []string{"rotate", "--id", "approver-a"}
			if mode == "emergency" {
				args = append(args, "--emergency")
			}
			oldHeld := r.held()
			out, errOut, code := r.run(nil, args...)
			if code != 0 {
				t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
			}
			res := oneJSON(t, out)
			newName, _ := res["newKeyName"].(string)
			if res["rotated"] != true || !apKeyNameRE.MatchString(newName) || res["mode"] != mode {
				t.Fatalf("rotate printed %v", res)
			}
			signed := fmt.Sprint(res["signedBy"])
			if signed != "[approver-b approver-c]" {
				t.Fatalf("signedBy %s, want the two other approvers", signed)
			}
			b, err := os.ReadFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(newName, "/", "_")))
			if err != nil {
				t.Fatal(err)
			}
			nk, err := keyseed.Parse(approve.SeedPrefix, bytes.NewReader(b))
			if err != nil {
				t.Fatal(err)
			}
			h := r.held()
			if h.Directory.Version.Counter != 2 || h.Directory.PreviousSHA256 != oldHeld.PayloadSHA256 || !h.Directory.Approvers[0].PublicKey.Equal(nk.Public().(ed25519.PublicKey)) ||
				!h.Directory.Approvers[1].PublicKey.Equal(oldHeld.Directory.Approvers[1].PublicKey) {
				t.Fatalf("mgmtd holds %+v, want version 2 with the new key of approver-a only", h.Directory)
			}
			ak := apKey{key: nk}
			env := r.keysEnv()
			for _, want := range []string{"APPROVER_APPROVER_A_NAME=" + newName + "\n", "APPROVER_APPROVER_A_SHA256=" + ak.sha() + "\n", "APPROVER_APPROVER_A_PUB=" + ak.pub() + "\n",
				"APPROVER_APPROVER_A_ROLES=platform\n", "APPROVER_APPROVER_B_NAME=" + r.keys[1].name + "\n"} {
				if !strings.Contains(env, want) {
					t.Errorf("keys.env lacks %q:\n%s", want, env)
				}
			}
			cache, err := os.ReadFile(filepath.Join(r.build, "approvers", "directory.json"))
			if err != nil || !bytes.Equal(bytes.TrimSpace(cache), bytes.TrimSpace(mustRead(t, filepath.Join(r.stub, "mgmt", "held.env")))) {
				t.Errorf("directory.json is not the adopted envelope: %v", err)
			}
			if strings.Count(env, "APPROVER_APPROVER_A_NAME=") != 1 {
				t.Errorf("keys.env holds more than one line for approver-a:\n%s", env)
			}
			calls := r.calls()
			reads := map[string]bool{}
			for _, c := range calls {
				if n, ok := strings.CutPrefix(c, "secret-read "); ok {
					reads[n] = true
				}
			}
			if !reads[r.keys[1].name] || !reads[r.keys[2].name] || reads[r.keys[0].name] != (mode == "overlap") {
				t.Errorf("secret reads %v: want approver-b and approver-c, and the old key of approver-a only in the overlap mode", reads)
			}
			for _, w := range []string{"mgmt approvers propose", "mgmt approvers approve --id approver-b", "mgmt approvers approve --id approver-c"} {
				if !slices.Contains(calls, w) {
					t.Errorf("calls %q lack %q", calls, w)
				}
			}
			if r.keysEnv() == "" {
				t.Error("no keys.env")
			}
			if _, err := os.Stat(filepath.Join(r.build, "approvers", "rotate")); err == nil {
				t.Error("the working directory build/approvers/rotate remains")
			}
		})
	}
}

func TestApproverKeyRotateRefusesBeforeSecretRead(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	// A pending directory in mgmtd.
	held := r.held()
	next := held.Directory
	next.Version.Counter, next.PreviousSHA256 = 2, held.PayloadSHA256
	env, err := approve.SignDirectory(next, approve.KeyIDMgmt, r.mgmt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "pending.env"), env, 0o644); err != nil {
		t.Fatal(err)
	}
	before := r.keysEnv()
	for _, args := range [][]string{{"rotate", "--id", "approver-a"}, {"rotate", "--id", "approver-a", "--emergency"}} {
		out, errOut, code := r.run(nil, args...)
		if code != 1 || !strings.Contains(out, "pending directory") {
			t.Fatalf("%v: exit %d\nstdout %s\nstderr %s", args, code, out, errOut)
		}
	}
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "secret-") || strings.Contains(c, "approverctl") || strings.Contains(c, "propose") {
			t.Fatalf("the refused rotation reached %q", c)
		}
	}
	if r.keysEnv() != before {
		t.Error("a refused rotation changed keys.env")
	}
	// An ID that the directory lacks is refused too.
	if err := os.Remove(filepath.Join(r.stub, "mgmt", "pending.env")); err != nil {
		t.Fatal(err)
	}
	if _, _, code := r.run(nil, "rotate", "--id", "approver-z"); code != 1 {
		t.Errorf("rotate of an unknown approver exited %d, want 1", code)
	}
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "secret-") {
			t.Fatalf("a refused rotation reached %q", c)
		}
	}
}

// TestApproverScriptsKeepSeedInPipes: no line of the approver scripts reads or writes the secret manager outside a pipe with approverctl, no
// line holds a seed in a variable, a here-string, a heredoc or a temporary file, and a run under xtrace leaks no seed.
func TestApproverScriptsKeepSeedInPipes(t *testing.T) {
	t.Parallel()
	readLine := regexp.MustCompile(`^\s*.*bash -c "\$POC_SECRET_READ_CMD" _ "\$name" \| mise run approverctl -- (pub|"\$@")`)
	keygenLine := regexp.MustCompile(`^\s*(if ! )?mise run approverctl -- keygen --public-file "\$[a-z_]+" \| bash -c "\$POC_SECRET_WRITE_CMD" _ "\$name"`)
	settingsLine := regexp.MustCompile(`^\s*(load_local_settings|need_settings) |^\s*for name in`)
	for _, f := range []string{"../../scripts/approver-key.sh", "../../scripts/approver-seed.sh"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, bad := range []*regexp.Regexp{regexp.MustCompile(`<<<`), regexp.MustCompile(`<<-?\s*['"]?[A-Za-z_]`), regexp.MustCompile(`\bmktemp\b`),
				regexp.MustCompile(`\bset\s+-[a-wyz]*x`), regexp.MustCompile(`xtrace`), regexp.MustCompile(`\bBASH_XTRACEFD\b`),
				regexp.MustCompile(`bash\s+-c\s+["']?\$\{!`), regexp.MustCompile(`=\s*["']?\$?\{?POC_SECRET_(READ|WRITE)_CMD`)} {
				if bad.MatchString(line) {
					t.Errorf("%s line %d has %q: %s", filepath.Base(f), i+1, bad, line)
				}
			}
			if (strings.Contains(line, "$POC_SECRET_READ_CMD") || strings.Contains(line, "{POC_SECRET_READ_CMD")) && !settingsLine.MatchString(line) && !readLine.MatchString(line) {
				t.Errorf("%s line %d uses the read command outside a pipe into approverctl: %s", filepath.Base(f), i+1, line)
			}
			if strings.Contains(line, "approverctl -- keygen") && !keygenLine.MatchString(line) {
				t.Errorf("%s line %d runs keygen outside a pipe into the write command: %s", filepath.Base(f), i+1, line)
			}
			if (strings.Contains(line, "$POC_SECRET_WRITE_CMD") || strings.Contains(line, "{POC_SECRET_WRITE_CMD")) && !settingsLine.MatchString(line) && !keygenLine.MatchString(line) {
				t.Errorf("%s line %d uses the write command outside the keygen pipe: %s", filepath.Base(f), i+1, line)
			}
		}
	}

	r := newApRig(t)
	trace := "SHELLOPTS=xtrace"
	for _, args := range [][]string{{"create", "--id", "approver-d", "--role", "app"}} {
		out, errOut, code := r.run([]string{trace}, args...)
		if code != 0 || !strings.Contains(errOut, "+ ") {
			t.Fatalf("%v under xtrace: exit %d, traced %v\nstdout %s\nstderr %s", args, code, strings.Contains(errOut, "+ "), out, errOut)
		}
	}
	r2 := newApRig(t)
	r2.install()
	for _, args := range [][]string{{"check"}, {"rotate", "--id", "approver-a"}, {"rotate", "--id", "approver-b", "--emergency"}, {"check"}} {
		out, errOut, code := r2.run([]string{trace}, args...)
		if code != 0 || !strings.Contains(errOut, "+ ") {
			t.Fatalf("%v under xtrace: exit %d, traced %v\nstdout %s\nstderr %s", args, code, strings.Contains(errOut, "+ "), out, errOut)
		}
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestApproverKeyRotateFailureAfterAnApprovalKeepsTheSeed: mgmtd takes the first approval and refuses the second. The new key can be in the
// directory by then, so the advice is to look, and never to delete the new seed.
func TestApproverKeyRotateFailureAfterAnApprovalKeepsTheSeed(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	before := r.keysEnv()
	out, errOut, code := r.run([]string{"STUB_APPROVE_FAIL_SECOND=1"}, "rotate", "--id", "approver-a")
	if code != 1 {
		t.Fatalf("rotate: exit %d, want 1\nstdout %s\nstderr %s", code, out, errOut)
	}
	if text := out + errOut; !strings.Contains(text, "do not delete") || strings.Contains(text, "Delete the value") {
		t.Errorf("the advice after a posted approval is wrong:\n%s", text)
	}
	if r.keysEnv() != before {
		t.Error("a failed rotation changed keys.env")
	}
}

// TestApproverKeyRotateRefusesForeignPending: mgmtd adds an approver to the proposal. rotate signs nothing and posts no approval.
func TestApproverKeyRotateRefusesForeignPending(t *testing.T) {
	t.Parallel()
	for _, mode := range []string{"overlap", "emergency"} {
		t.Run(mode, func(t *testing.T) {
			r := newApRig(t)
			r.install()
			before := r.keysEnv()
			args := []string{"rotate", "--id", "approver-a"}
			if mode == "emergency" {
				args = append(args, "--emergency")
			}
			out, errOut, code := r.run([]string{"STUB_MGMT_EVIL=1"}, args...)
			if code != 1 {
				t.Fatalf("rotate: exit %d, want 1\nstdout %s\nstderr %s", code, out, errOut)
			}
			oneJSON(t, out)
			if text := out + errOut; !strings.Contains(text, "not the proposed change") || !strings.Contains(text, "mise run approvers -- show") {
				t.Errorf("the error does not name a foreign pending directory:\n%s", text)
			}
			calls := r.calls()
			for _, c := range calls {
				if strings.Contains(c, "approvers approve") {
					t.Fatalf("an approval was posted: %q", c)
				}
			}
			if got := len(r.held().Directory.Approvers); got != 3 {
				t.Errorf("mgmtd holds %d approvers, want 3", got)
			}
			if r.keysEnv() != before {
				t.Error("a refused rotation changed keys.env")
			}
			if _, err := os.Stat(filepath.Join(r.build, "approvers", "directory.json")); err == nil {
				t.Error("a refused rotation wrote directory.json")
			}
		})
	}
}

// TestApproverKeyCheckFindsForeignApprover: the directory holds an approver that keys.env lacks, or other roles than keys.env.
func TestApproverKeyCheckFindsForeignApprover(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	held := r.held()
	extra := held.Directory
	_, k := apGen(t)
	extra.Approvers = append(extra.Approvers, approve.Approver{ID: "zz-evil", Roles: []string{"platform"}, PublicKey: k.Public().(ed25519.PublicKey)})
	extra.Approvers[0].Roles = []string{"platform", "app"}
	env, err := approve.SignDirectory(extra, approve.KeyIDMgmt, r.mgmt)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "held.env"), env, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, code := r.run(nil, "check")
	res := oneJSON(t, out)
	mm, _ := res["mismatch"].([]any)
	if code != 1 || res["match"] != false || fmt.Sprint(mm) != "[approver-a roles zz-evil unknown]" {
		t.Fatalf("check: exit %d, %v; want approver-a roles and zz-evil unknown", code, res)
	}
}

// TestApproverKeyCheckFailsOnMgmtError: an error of mgmtd other than no_directory is a failure, and no match.
func TestApproverKeyCheckFailsOnMgmtError(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	out, _, code := r.run([]string{"STUB_MGMT_FAIL=1"}, "check")
	if code != 1 || strings.Contains(out, `"match"`) {
		t.Fatalf("check: exit %d, %q; want a failure line and no match", code, out)
	}
}

// TestApproverKeyRotateRefusesOldSeedMismatch: in the overlap mode, an old seed that differs from keys.env stops the rotation before
// any write. The emergency mode needs no old seed.
func TestApproverKeyRotateRefusesOldSeedMismatch(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	_, other := apGen(t)
	r.putSecret(r.keys[0].name, other)
	before := r.keysEnv()
	out, errOut, code := r.run(nil, "rotate", "--id", "approver-a")
	if code != 1 {
		t.Fatalf("rotate: exit %d, want 1\nstdout %s\nstderr %s", code, out, errOut)
	}
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "secret-write") || strings.Contains(c, "propose") {
			t.Fatalf("the refused rotation reached %q", c)
		}
	}
	if r.keysEnv() != before {
		t.Error("a refused rotation changed keys.env")
	}
	if _, _, code := r.run(nil, "rotate", "--id", "approver-a", "--emergency"); code != 0 {
		t.Errorf("the emergency rotation exited %d, want 0", code)
	}
}

// TestApproverKeyRotateNeedsTwoSigners: a directory with one other approver that keys.env knows is refused before any secret read.
func TestApproverKeyRotateNeedsTwoSigners(t *testing.T) {
	t.Parallel()
	r := newApRig(t)
	r.install()
	b := r.keysEnv()
	var keep []string
	for _, l := range strings.Split(b, "\n") {
		if !strings.HasPrefix(l, "APPROVER_APPROVER_C_") {
			keep = append(keep, l)
		}
	}
	if err := os.WriteFile(filepath.Join(r.build, "approvers", "keys.env"), []byte(strings.Join(keep, "\n")), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := r.run(nil, "rotate", "--id", "approver-a"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	for _, c := range r.calls() {
		if strings.HasPrefix(c, "secret-") {
			t.Fatalf("the refused rotation reached %q", c)
		}
	}
}

// fakeRecoveryKeys returns the keys of the recovery set that the test put into recovery.env, by recovery-<n> ID, or none.
func fakeRecoveryKeys(dir string) map[string]ed25519.PublicKey {
	b, err := os.ReadFile(filepath.Join(dir, "recovery.env"))
	if err != nil {
		return nil
	}
	h, _, err := keyset.Parse(b)
	if err != nil {
		return nil
	}
	return keyset.RecoveryKeys(h)
}

// fakeKeys answers `keys held` and `keys approve --cell <c> --id <id>` as mgmtd does. The test writes keys-held.json, a list of
// {"cell","statement"}. STUB_HELD_SWAP makes the second answer of keys held name another hold. An approval needs the signature of a
// platform approver of the held directory over the exact statement bytes.
func fakeKeys(dir string, args []string, in io.Reader, out io.Writer) int {
	raw, err := os.ReadFile(filepath.Join(dir, "keys-held.json"))
	if err != nil {
		return fakeFail(out, "keys: no keys-held.json")
	}
	var held []struct {
		Cell      string          `json:"cell"`
		Statement json.RawMessage `json:"statement"`
	}
	if json.Unmarshal(raw, &held) != nil {
		return fakeFail(out, "keys: keys-held.json is no list")
	}
	switch args[1] {
	case "held":
		n := 0
		if b, err := os.ReadFile(filepath.Join(dir, "keys-held-calls")); err == nil {
			n, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
		_ = os.WriteFile(filepath.Join(dir, "keys-held-calls"), []byte(strconv.Itoa(n+1)), 0o644)
		if os.Getenv("STUB_HELD_SWAP") != "" && n >= 1 {
			for i := range held {
				held[i].Statement = bytes.Replace(held[i].Statement, []byte(`"added":[`), []byte(`"added":["swapped",`), 1)
			}
		}
		b, _ := json.Marshal(held)
		fmt.Fprintf(out, "%s\n", b)
		return 0
	case "approve":
		if len(args) != 6 || args[2] != "--cell" || args[4] != "--id" {
			return fakeFail(out, "keys approve needs --cell and --id")
		}
		body, _ := io.ReadAll(in)
		sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(body)))
		if err != nil {
			return fakeFail(out, "payload_invalid signature")
		}
		i := slices.IndexFunc(held, func(h struct {
			Cell      string          `json:"cell"`
			Statement json.RawMessage `json:"statement"`
		}) bool {
			return h.Cell == args[3]
		})
		cur, _, perr := approve.ParseDirectory(mustReadFile(filepath.Join(dir, "held.env")))
		if i < 0 || perr != nil {
			return fakeFail(out, "conflict not_held")
		}
		j := slices.IndexFunc(cur.Directory.Approvers, func(a approve.Approver) bool { return a.ID == args[5] })
		if j < 0 || !slices.Contains(cur.Directory.Approvers[j].Roles, approve.RolePlatform) ||
			!record.VerifySignature(approve.KeyChangePayloadType, held[i].Statement, record.Signature{KeyID: args[5], Sig: sig}, cur.Directory.Approvers[j].PublicKey) {
			return fakeFail(out, "approval_missing signature")
		}
		_ = os.WriteFile(filepath.Join(dir, "keys-approved"), []byte(args[3]+" "+args[5]+"\n"), 0o644)
		fmt.Fprintf(out, "{\"cell\":%q,\"result\":\"keys_updated\"}\n", args[3])
		return 0
	}
	return fakeFail(out, "unexpected keys call")
}

func mustReadFile(p string) []byte {
	b, _ := os.ReadFile(p)
	return b
}
