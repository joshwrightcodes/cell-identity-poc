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

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyseed"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

const (
	recoverySeedPrefix = keyseed.RecoveryPrefix
	recoveryEnv        = "dev"
	recoveryOldTime    = "20260101T000000Z"
)

// The test binary plays mgmtd for the recovery script. The stub mise runs it with RECOVERY_FAKE_MGMT=1 and the arguments of mgmt,
// and it keeps the recovery set of mgmtd in $STUB_DIR/mgmt: held.env, pending.env and key (the 32-byte seed of the key of mgmtd).
func init() {
	if os.Getenv("RECOVERY_FAKE_MGMT") == "1" {
		os.Exit(fakeKeysets(os.Args[1:], os.Stdin, os.Stdout))
	}
}

func fakeKeysetsFail(out io.Writer, msg string) int {
	b, _ := json.Marshal(map[string]string{"level": "ERROR", "msg": "mgmtd failed", "error": msg})
	fmt.Fprintf(out, "%s\n", b)
	return 1
}

// fakeKeysets answers `keysets get`, `keysets propose --class recovery` and `keysets sign --class recovery --id <id>` as mgmtd does:
// the proposal carries a signature of mgmtd that drops at the first recovery signature, and the set changes when keyset.Adopt takes the
// merged envelope under the quorum rule.
func fakeKeysets(args []string, in io.Reader, out io.Writer) int {
	dir := filepath.Join(os.Getenv("STUB_DIR"), "mgmt")
	if f, err := os.OpenFile(filepath.Join(os.Getenv("STUB_DIR"), "calls"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644); err == nil {
		fmt.Fprintf(f, "mgmt %s\n", strings.Join(args, " "))
		f.Close()
	}
	if len(args) < 2 || args[0] != "keysets" {
		return fakeKeysetsFail(out, "unexpected mgmt call")
	}
	seed, err := os.ReadFile(filepath.Join(dir, "key"))
	if err != nil {
		return fakeKeysetsFail(out, "no key")
	}
	mgmtKey := ed25519.NewKeyFromSeed(seed)
	held, herr := os.ReadFile(filepath.Join(dir, "held.env"))
	pending, _ := os.ReadFile(filepath.Join(dir, "pending.env"))
	view := func() int {
		v := mgmtapi.KeysetsView{Classes: map[string]mgmtapi.KeysetView{}, Epoch: 1}
		if herr == nil {
			h, _, err := keyset.Parse(held)
			if err != nil {
				return fakeKeysetsFail(out, "held set unreadable")
			}
			v.Classes[keyset.ClassRecovery] = mgmtapi.KeysetView{Version: h.Set.Version, Envelope: held, Keys: []string{}, Acked: []string{}, Unacked: []string{}}
		}
		if len(pending) > 0 {
			v.Pending = map[string]json.RawMessage{keyset.ClassRecovery: pending}
		}
		b, _ := json.Marshal(v)
		fmt.Fprintf(out, "%s\n", b)
		return 0
	}
	if args[1] == "get" {
		if os.Getenv("STUB_MGMT_FAIL") != "" {
			return fakeKeysetsFail(out, "boom")
		}
		return view()
	}
	if herr != nil || len(args) < 4 || args[2] != "--class" || args[3] != keyset.ClassRecovery {
		return fakeKeysetsFail(out, "unexpected mgmt call")
	}
	cur, _, err := keyset.Parse(held)
	if err != nil {
		return fakeKeysetsFail(out, "held set unreadable")
	}
	body, _ := io.ReadAll(in)
	switch args[1] {
	case "propose":
		var next keyset.Set
		if record.DecodeStrict(body, &next) != nil || next.Version.Counter != cur.Set.Version.Counter+1 || next.PreviousSHA256 != cur.PayloadSHA256 {
			return fakeKeysetsFail(out, "keyset_invalid version")
		}
		if os.Getenv("STUB_MGMT_SWAP") != "" {
			// Another proposer replaces the pending set with a valid one that holds a key of its own.
			_, evil, _ := ed25519.GenerateKey(rand.Reader)
			next.Keys[4].Data = base64.StdEncoding.EncodeToString(evil.Public().(ed25519.PublicKey))
		}
		env, err := keyset.Sign(next, "mgmtd", mgmtKey)
		if err != nil {
			return fakeKeysetsFail(out, "keyset_invalid shape")
		}
		pending = env
		_ = os.WriteFile(filepath.Join(dir, "pending.env"), env, 0o644)
		return view()
	case "sign":
		if len(args) != 6 || args[4] != "--id" || len(pending) == 0 {
			return fakeKeysetsFail(out, "sign needs a pending set and --id")
		}
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
		if err != nil {
			return fakeKeysetsFail(out, "signature_invalid")
		}
		pbody, psigs, _ := record.Signatures(pending, keyset.PayloadType)
		sig := record.Signature{KeyID: args[5], Sig: raw}
		keys := keyset.RecoveryKeys(cur)
		if p, _, perr := keyset.Parse(pending); perr == nil {
			for id, k := range keyset.RecoveryKeys(p) {
				if id == args[5] {
					keys[id] = k
				}
			}
		}
		if k, ok := keys[args[5]]; !ok || !record.VerifySignature(keyset.PayloadType, pbody, sig, k) {
			return fakeKeysetsFail(out, "signature_invalid")
		}
		var kept []record.Signature
		for _, s := range psigs {
			if s.KeyID != "mgmtd" && s.KeyID != args[5] {
				kept = append(kept, s)
			}
		}
		merged, err := record.Assemble(keyset.PayloadType, pbody, append(kept, sig))
		if err != nil {
			return fakeKeysetsFail(out, "too_many_signatures")
		}
		if _, changed, err := keyset.Adopt(&cur, merged, recoveryEnv, keyset.Trust{}, keyset.Quorum); err == nil && changed {
			held, pending = merged, nil
			_ = os.WriteFile(filepath.Join(dir, "held.env"), held, 0o644)
			_ = os.Remove(filepath.Join(dir, "pending.env"))
		} else {
			pending = merged
			_ = os.WriteFile(filepath.Join(dir, "pending.env"), merged, 0o644)
		}
		return view()
	}
	return fakeKeysetsFail(out, "unexpected mgmt call")
}

var (
	keysetctlOnce sync.Once
	keysetctlPath string
	keysetctlErr  error
)

func keysetctlBinary(t *testing.T) string {
	t.Helper()
	keysetctlOnce.Do(func() {
		dir, err := os.MkdirTemp("", "keysetctl")
		if err != nil {
			keysetctlErr = err
			return
		}
		keysetctlPath = filepath.Join(dir, "keysetctl")
		if out, err := exec.Command("go", "build", "-o", keysetctlPath, "../../cmd/keysetctl").CombinedOutput(); err != nil {
			keysetctlErr = fmt.Errorf("go build cmd/keysetctl: %v: %s", err, out)
		}
	})
	if keysetctlErr != nil {
		t.Fatal(keysetctlErr)
	}
	return keysetctlPath
}

// rcMise stands in for mise: keysetctl runs the real binary, and mgmt runs the test binary as the fake mgmtd.
const rcMise = `#!/usr/bin/env bash
set -euo pipefail
echo "mise $*" >>"$STUB_DIR/calls"
[[ "${1:-}" == run ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
task="$2"; shift 2
[[ "${1:-}" != -- ]] || shift
case "$task" in
  keysetctl) exec "$STUB_KEYSETCTL" "$@" ;;
  mgmt) RECOVERY_FAKE_MGMT=1 exec "$STUB_TESTBIN" "$@" ;;
  hostsvc:serve) exit 0 ;;
  *) echo "unexpected mise task: $task" >&2; exit 2 ;;
esac
`

// rcKubectl answers the read of ConfigMap mgmt-system/keysets with the recovery set that mgmtd holds. While stub/cm-lag holds a number above
// 0, each read lowers it and prints the set of stub/mgmt/held.orig when that file exists, else nothing, as a ConfigMap that mgmtd has not published yet.
const rcKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
[[ " $* " == *" get configmap keysets "* ]] || { echo "unexpected kubectl call: $*" >&2; exit 2; }
n="$(cat "$STUB_DIR/cm-lag" 2>/dev/null || echo 0)"
if ((n > 0)); then
  echo $((n - 1)) >"$STUB_DIR/cm-lag"
  [[ ! -s "$STUB_DIR/mgmt/held.orig" ]] || jq -nc --rawfile e "$STUB_DIR/mgmt/held.orig" '{data: {"recovery.json": $e}}'
  exit 0
fi
jq -nc --rawfile e "$STUB_DIR/mgmt/held.env" '{data: {"recovery.json": $e}}'
`

type rcKey struct {
	index int
	key   ed25519.PrivateKey
	name  string
}

func (k rcKey) pub() string {
	return base64.StdEncoding.EncodeToString(k.key.Public().(ed25519.PublicKey))
}
func (k rcKey) sha() string {
	sum := sha256.Sum256(k.key.Public().(ed25519.PublicKey))
	return hex.EncodeToString(sum[:])
}
func (k rcKey) id() string { return "recovery-" + strconv.Itoa(k.index) }

type rcRig struct {
	t                    *testing.T
	root, bin, stub, tmp string
	build                string
	keys                 []rcKey
	mgmt                 ed25519.PrivateKey
}

func rcSeedLine(k ed25519.PrivateKey) string { return keyseed.Format(recoverySeedPrefix, k) + "\n" }

func newRcRig(t *testing.T) *rcRig {
	t.Helper()
	testtool.Need(t, "jq", "bash")
	root := t.TempDir()
	r := &rcRig{t: t, root: root, bin: filepath.Join(root, "bin"), stub: filepath.Join(root, "stub"), tmp: filepath.Join(root, "tmp"), build: filepath.Join(root, "build")}
	for _, d := range []string{r.bin, r.stub, r.tmp, filepath.Join(r.stub, "secrets"), filepath.Join(r.stub, "mgmt")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"mise": rcMise, "kubectl": rcKubectl, "secret-read": opSecretRead, "secret-write": opSecretWrite} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_, r.mgmt = apGen(t)
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "key"), r.mgmt.Seed(), 0o600); err != nil {
		t.Fatal(err)
	}
	_, other := apGen(t)
	if err := os.WriteFile(filepath.Join(r.stub, "secrets", "other"), []byte(rcSeedLine(other)), 0o600); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *rcRig) putSecret(name string, k ed25519.PrivateKey) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(name, "/", "_")), []byte(rcSeedLine(k)), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// install sets up five recovery keys as create and keysets init made them: the seeds in the secret manager, keys.env and, with
// held, the recovery set in mgmtd.
func (r *rcRig) install(held bool) {
	r.t.Helper()
	set := keyset.Set{Class: keyset.ClassRecovery, Env: recoveryEnv, Version: keyset.Version{Epoch: 1, Counter: 1}}
	var b strings.Builder
	for i := 1; i <= 5; i++ {
		_, k := apGen(r.t)
		rk := rcKey{index: i, key: k, name: fmt.Sprintf("poc-recovery/recovery-%d/%s", i, recoveryOldTime)}
		r.keys = append(r.keys, rk)
		r.putSecret(rk.name, k)
		set.Keys = append(set.Keys, keyset.Key{ID: rk.id(), Kind: keyset.KindEd25519, Data: rk.pub()})
		fmt.Fprintf(&b, "RECOVERY_%d_NAME=%s\nRECOVERY_%d_SHA256=%s\nRECOVERY_%d_PUB=%s\n", i, rk.name, i, rk.sha(), i, rk.pub())
	}
	if err := os.MkdirAll(filepath.Join(r.build, "recovery"), 0o755); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.build, "recovery", "keys.env"), []byte(b.String()), 0o644); err != nil {
		r.t.Fatal(err)
	}
	if held {
		env, err := keyset.Sign(set, "recovery-1", r.keys[0].key)
		if err != nil {
			r.t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "held.env"), env, 0o644); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *rcRig) env(extra ...string) []string {
	exe, err := os.Executable()
	if err != nil {
		r.t.Fatal(err)
	}
	return append([]string{"PATH=" + r.bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"POC_BUILD_ROOT=" + r.build, "TMPDIR=" + r.tmp, "POC_ENVRC_LOCAL=/dev/null", "STUB_DIR=" + r.stub, "STUB_TESTBIN=" + exe,
		"STUB_KEYSETCTL=" + keysetctlBinary(r.t), `POC_SECRET_READ_CMD=secret-read "$1"`, `POC_SECRET_WRITE_CMD=secret-write "$1"`,
		"POC_RECOVERY_ITEM=poc-recovery"}, extra...)
}

func (r *rcRig) run(env []string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	path, err := filepath.Abs("../../scripts/recovery-key.sh")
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

func (r *rcRig) seeds() []string {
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
		if body := strings.TrimPrefix(strings.TrimSpace(string(b)), recoverySeedPrefix); body != "" {
			out = append(out, body)
		}
	}
	return out
}

// assertNoSeed fails when a seed of the secret manager, or the seed prefix, is in an output or in any file under the run directory
// other than the stub secret manager: the build root, TMPDIR, the call log and the state of the fake mgmtd.
func (r *rcRig) assertNoSeed(outputs ...string) {
	r.t.Helper()
	bad := append(r.seeds(), recoverySeedPrefix)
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

func (r *rcRig) calls() []string {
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

func (r *rcRig) keysEnv() string {
	b, err := os.ReadFile(filepath.Join(r.build, "recovery", "keys.env"))
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		r.t.Fatal(err)
	}
	return string(b)
}

func (r *rcRig) held() keyset.Held {
	r.t.Helper()
	h, _, err := keyset.Parse(mustRead(r.t, filepath.Join(r.stub, "mgmt", "held.env")))
	if err != nil {
		r.t.Fatal(err)
	}
	return h
}

// callsWith returns the calls that start with prefix.
func callsWith(calls []string, prefix string) []string {
	var out []string
	for _, c := range calls {
		if strings.HasPrefix(c, prefix) {
			out = append(out, c)
		}
	}
	return out
}

func rcNoSecretAccess(t *testing.T, calls []string) {
	t.Helper()
	for _, c := range calls {
		if strings.HasPrefix(c, "secret-read") || strings.HasPrefix(c, "secret-write") || strings.Contains(c, "keysetctl -- keygen") {
			t.Fatalf("the run reached the secret manager or keygen: %q", c)
		}
	}
}

var rcNameRE = regexp.MustCompile(`^poc-recovery/recovery-([1-5])/[0-9]{8}T[0-9]{6}Z$`)

func TestRecoveryKeyCreateThroughPipe(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	out, errOut, code := r.run(nil, "create", "--index", "3")
	if code != 0 {
		t.Fatalf("create: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	res := oneJSON(t, out)
	name, _ := res["keyName"].(string)
	if m := rcNameRE.FindStringSubmatch(name); m == nil || m[1] != "3" || res["created"] != true || res["index"] != float64(3) {
		t.Fatalf("create printed %v", res)
	}
	b, err := os.ReadFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(name, "/", "_")))
	if err != nil {
		t.Fatalf("the secret manager holds no key at %s: %v", name, err)
	}
	k, err := keyseed.Parse(recoverySeedPrefix, bytes.NewReader(b))
	if err != nil {
		t.Fatalf("the secret manager holds no recovery seed line: %v", err)
	}
	rk := rcKey{index: 3, key: k}
	if res["keySHA256"] != rk.sha() {
		t.Fatalf("keySHA256 %v, want %s", res["keySHA256"], rk.sha())
	}
	want := "RECOVERY_3_NAME=" + name + "\nRECOVERY_3_SHA256=" + rk.sha() + "\nRECOVERY_3_PUB=" + rk.pub() + "\n"
	if r.keysEnv() != want {
		t.Fatalf("keys.env holds %q, want %q", r.keysEnv(), want)
	}
	// A second create of the index is refused, and it writes nothing.
	before := len(r.calls())
	if o, _, code := r.run(nil, "create", "--index", "3"); code != 1 || !strings.Contains(o, "keys.env holds the index 3") {
		t.Fatalf("a second create: exit %d, %s", code, o)
	}
	rcNoSecretAccess(t, r.calls()[before:])
	for _, bad := range []string{"0", "6", "x", ""} {
		if o, _, code := r.run(nil, "create", "--index", bad); code != 1 {
			t.Errorf("create --index %q: exit %d, %s", bad, code, o)
		}
	}
}

func TestRecoveryKeyNamesHaveThreeParts(t *testing.T) {
	t.Parallel()
	for _, tc := range []string{"create", "rotate", "item_with_slash_refused"} {
		t.Run(tc, func(t *testing.T) {
			t.Parallel()
			r := newRcRig(t)
			switch tc {
			case "create":
				if out, errOut, code := r.run(nil, "create", "--index", "2"); code != 0 {
					t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
				}
				writes := callsWith(r.calls(), "secret-write ")
				if len(writes) != 1 || !rcNameRE.MatchString(strings.TrimPrefix(writes[0], "secret-write ")) {
					t.Fatalf("writes %v", writes)
				}
			case "rotate":
				r.install(true)
				if out, errOut, code := r.run(nil, "rotate", "--index", "1"); code != 0 {
					t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
				}
				writes := callsWith(r.calls(), "secret-write ")
				name := strings.TrimPrefix(writes[0], "secret-write ")
				if len(writes) != 1 || !strings.HasPrefix(name, "poc-recovery/recovery-1/") || !rcNameRE.MatchString(name) || name == r.keys[0].name {
					t.Fatalf("writes %v", writes)
				}
			default:
				out, _, code := r.run([]string{"POC_RECOVERY_ITEM=poc/recovery"}, "create", "--index", "2")
				if code != 1 || !strings.Contains(out, "one word with no slash") {
					t.Fatalf("exit %d, stdout %s", code, out)
				}
				oneJSON(t, out)
				rcNoSecretAccess(t, r.calls())
				if r.keysEnv() != "" {
					t.Error("keys.env was written")
				}
				r.install(true)
				out, _, code = r.run([]string{"POC_RECOVERY_ITEM=poc/recovery"}, "rotate", "--index", "2")
				if code != 1 {
					t.Fatalf("rotate: exit %d, stdout %s", code, out)
				}
				rcNoSecretAccess(t, r.calls())
			}
		})
	}
}

func TestRecoveryKeyCreateNoCacheOnFailedWrite(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, flag string }{{"write_fails", "STUB_WRITE_FAIL=1"}, {"read_back_other_key", "STUB_READ_OTHER=1"}, {"read_back_fails", "STUB_READ_FAIL=1"}} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRcRig(t)
			out, _, code := r.run([]string{tc.flag}, "create", "--index", "1")
			if code != 1 {
				t.Fatalf("exit %d, stdout %s", code, out)
			}
			oneJSON(t, out)
			if r.keysEnv() != "" {
				t.Errorf("keys.env holds %q after a failed create", r.keysEnv())
			}
			if _, err := os.Stat(filepath.Join(r.build, "recovery", "new-1.pub")); err == nil {
				t.Error("the public file stays")
			}
		})
	}
}

func TestRecoveryKeyCheckFindsSwappedKey(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	out, errOut, code := r.run(nil, "check")
	if code != 0 {
		t.Fatalf("check: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	res := oneJSON(t, out)
	entries, _ := res["recovery"].(map[string]any)
	if res["match"] != true || len(entries) != 5 {
		t.Fatalf("check printed %v", res)
	}
	for idx, e := range entries {
		m := e.(map[string]any)
		if m["keysEnv"] != true || m["keyset"] != true {
			t.Errorf("index %s: %v", idx, m)
		}
	}
	if o, _, code := r.run(nil, "restore"); code != 0 || oneJSON(t, o)["match"] != true {
		t.Fatalf("restore: exit %d, %s", code, o)
	}

	// The secret manager holds another key at index 3: keys.env and the set both disagree.
	_, swapped := apGen(t)
	r.putSecret(r.keys[2].name, swapped)
	out, errOut, code = r.run(nil, "check")
	if code != 1 {
		t.Fatalf("check after a swap: exit %d\nstdout %s", code, out)
	}
	res = oneJSON(t, out)
	var mm []string
	for _, v := range res["mismatch"].([]any) {
		mm = append(mm, v.(string))
	}
	slices.Sort(mm)
	if res["match"] != false || !slices.Equal(mm, []string{"recovery-3 keys.env", "recovery-3 keyset"}) {
		t.Fatalf("check after a swap printed %v", res)
	}
	if !strings.Contains(errOut, "differ") {
		t.Errorf("stderr %q", errOut)
	}
	if o, _, code := r.run(nil, "restore"); code != 1 || !strings.Contains(o, "recovery-3 keys.env") {
		t.Fatalf("restore after a swap: exit %d, %s", code, o)
	}

	// keys.env right and the set of mgmtd holding another key at index 4.
	r2 := newRcRig(t)
	r2.install(true)
	h := r2.held()
	set := h.Set
	_, other := apGen(t)
	set.Keys = slices.Clone(set.Keys)
	set.Keys[3].Data = base64.StdEncoding.EncodeToString(other.Public().(ed25519.PublicKey))
	env, err := keyset.Sign(set, "recovery-1", r2.keys[0].key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r2.stub, "mgmt", "held.env"), env, 0o644); err != nil {
		t.Fatal(err)
	}
	out, _, code = r2.run(nil, "check")
	res = oneJSON(t, out)
	if code != 1 || res["match"] != false || len(res["mismatch"].([]any)) != 1 || res["mismatch"].([]any)[0] != "recovery-4 keyset" {
		t.Fatalf("check with another set key: exit %d, %v", code, res)
	}

	// No recovery set yet: the keyset field is not applicable.
	r3 := newRcRig(t)
	r3.install(false)
	out, _, code = r3.run(nil, "check")
	if code != 0 || oneJSON(t, out)["recovery"].(map[string]any)["1"].(map[string]any)["keyset"] != "not_applicable" {
		t.Fatalf("check with no set: exit %d, %s", code, out)
	}
	if o, _, code := r3.run([]string{"STUB_MGMT_FAIL=1"}, "check"); code != 1 || !strings.Contains(o, "mgmtd did not answer") {
		t.Fatalf("check with mgmtd down: exit %d, %s", code, o)
	}
}

// TestRecoveryKeyRotateWaitsForPublish: rotate runs the host service sync only after ConfigMap mgmt-system/keysets carries the new set. A ConfigMap
// that never carries it fails the rotation report, and the sync does not run.
func TestRecoveryKeyRotateWaitsForPublish(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	if err := os.WriteFile(filepath.Join(r.stub, "cm-lag"), []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", "held.orig"), mustRead(t, filepath.Join(r.stub, "mgmt", "held.env")), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := r.run([]string{"RECOVERY_KEY_POLL=0.1"}, "rotate", "--index", "2")
	calls := r.calls()
	if code != 0 || oneJSON(t, out)["rotated"] != true {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if n := len(callsWith(calls, "kubectl --context kind-management -n mgmt-system get configmap keysets")); n != 3 {
		t.Errorf("rotate read the ConfigMap %d times, want 3 (two empty reads and one that carries the set)", n)
	}
	lastRead, sync := -1, -1
	for i, c := range calls {
		if strings.HasPrefix(c, "kubectl ") {
			lastRead = i
		}
		if strings.HasPrefix(c, "mise run hostsvc:serve -- sync") && sync < 0 {
			sync = i
		}
	}
	if lastRead < 0 || sync < lastRead {
		t.Errorf("the sync (call %d) ran before the last read of the ConfigMap (call %d):\n%s", sync, lastRead, strings.Join(calls, "\n"))
	}
	r2 := newRcRig(t)
	r2.install(true)
	if err := os.WriteFile(filepath.Join(r2.stub, "cm-lag"), []byte("1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code = r2.run([]string{"RECOVERY_KEY_POLL=0.1", "RECOVERY_KEY_PUBLISH_WAIT=1"}, "rotate", "--index", "2")
	if code != 1 || !strings.Contains(out, "does not carry the new recovery set") || len(callsWith(r2.calls(), "hostsvc:serve -- sync")) > 0 {
		t.Errorf("rotate with an unpublished set: exit %d\nstdout %s\nstderr %s\ncalls %s", code, out, errOut, r2.calls())
	}
}

// TestRecoveryKeyRotateKeepsCacheWhenChainFails: when the chain file cannot record the adopted set, rotate warns and writes no recovery.json.
func TestRecoveryKeyRotateKeepsCacheWhenChainFails(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	dir := filepath.Join(r.build, "keysets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery.chain.json"), []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := r.run(nil, "rotate", "--index", "2")
	if code != 0 || oneJSON(t, out)["rotated"] != true || !strings.Contains(errOut, "could not record the adopted recovery set") {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	if _, err := os.Stat(filepath.Join(dir, "recovery.json")); err == nil {
		t.Error("recovery.json was written although the chain could not record the set")
	}
}

func TestRecoveryKeyRotateUsesThreeOthers(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	out, errOut, code := r.run(nil, "rotate", "--index", "2")
	if code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	res := oneJSON(t, out)
	signedBy, _ := json.Marshal(res["signedBy"])
	if res["rotated"] != true || string(signedBy) != `["recovery-1","recovery-3","recovery-4","recovery-2"]` {
		t.Fatalf("rotate printed %v", res)
	}
	if n := len(callsWith(r.calls(), "mise run hostsvc:serve -- sync")); n != 1 {
		t.Errorf("rotate ran hostsvc:serve -- sync %d times, want once after the adoption", n)
	}
	var signIDs []string
	for _, c := range callsWith(r.calls(), "mgmt keysets sign ") {
		signIDs = append(signIDs, c[strings.LastIndex(c, " ")+1:])
	}
	if !slices.Equal(signIDs, []string{"recovery-1", "recovery-3", "recovery-4", "recovery-2"}) {
		t.Fatalf("mgmtd got signatures of %v", signIDs)
	}
	// It read the seed of the three other indices and of the new key, and never the old seed of index 2.
	for _, c := range callsWith(r.calls(), "secret-read ") {
		if strings.Contains(c, "recovery-2/"+recoveryOldTime) {
			t.Errorf("the rotation read the old seed: %q", c)
		}
	}
	newName, _ := res["newKeyName"].(string)
	if !rcNameRE.MatchString(newName) || newName == r.keys[1].name {
		t.Fatalf("new key name %q", newName)
	}
	h := r.held()
	if h.Set.Version.Counter != 2 || h.Set.Keys[1].Data == r.keys[1].pub() {
		t.Fatalf("the held set did not change: %+v", h.Set)
	}
	for i, k := range h.Set.Keys {
		if i != 1 && k.Data != r.keys[i].pub() {
			t.Errorf("key %d changed", i+1)
		}
	}
	b, err := os.ReadFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(newName, "/", "_")))
	if err != nil {
		t.Fatal(err)
	}
	nk, err := keyseed.Parse(recoverySeedPrefix, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	nrk := rcKey{index: 2, key: nk}
	if h.Set.Keys[1].Data != nrk.pub() {
		t.Error("the held key is not the new seed")
	}
	if !strings.Contains(r.keysEnv(), "RECOVERY_2_NAME="+newName+"\nRECOVERY_2_SHA256="+nrk.sha()+"\nRECOVERY_2_PUB="+nrk.pub()+"\n") || strings.Contains(r.keysEnv(), r.keys[1].name) {
		t.Errorf("keys.env holds %q", r.keysEnv())
	}
	if _, err := os.Stat(filepath.Join(r.build, "keysets", "recovery.json")); err != nil {
		t.Errorf("the recovery cache: %v", err)
	}
	if o, _, code := r.run(nil, "check"); code != 0 || oneJSON(t, o)["match"] != true {
		t.Errorf("check after the rotation: exit %d, %s", code, o)
	}

	// The settings choose the signers: the listed indices first, then the other indices of keys.env, never the rotated index.
	r2 := newRcRig(t)
	r2.install(true)
	out, errOut, code = r2.run([]string{"POC_RECOVERY_SIGNERS=2,5,4"}, "rotate", "--index", "2")
	if code != 0 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	signedBy, _ = json.Marshal(oneJSON(t, out)["signedBy"])
	if string(signedBy) != `["recovery-5","recovery-4","recovery-1","recovery-2"]` {
		t.Errorf("signedBy %s", signedBy)
	}

	// Refusals come before the first read of the secret manager.
	r3 := newRcRig(t)
	r3.install(true)
	if err := os.WriteFile(filepath.Join(r3.stub, "mgmt", "pending.env"), mustRead(t, filepath.Join(r3.stub, "mgmt", "held.env")), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, _, code := r3.run(nil, "rotate", "--index", "1"); code != 1 || !strings.Contains(o, "pending recovery change") {
		t.Fatalf("rotate with a pending set: exit %d, %s", code, o)
	}
	rcNoSecretAccess(t, r3.calls())
	r4 := newRcRig(t)
	r4.install(false)
	if o, _, code := r4.run(nil, "rotate", "--index", "1"); code != 1 || !strings.Contains(o, "holds no key recovery-1") {
		t.Fatalf("rotate with no set: exit %d, %s", code, o)
	}
	rcNoSecretAccess(t, r4.calls())
	r5 := newRcRig(t)
	r5.install(true)
	keep := regexp.MustCompile(`(?m)^RECOVERY_[345]_.*\n`).ReplaceAllString(r5.keysEnv(), "")
	if err := os.WriteFile(filepath.Join(r5.build, "recovery", "keys.env"), []byte(keep), 0o644); err != nil {
		t.Fatal(err)
	}
	if o, _, code := r5.run(nil, "rotate", "--index", "1"); code != 1 || !strings.Contains(o, "three other indices") {
		t.Fatalf("rotate with too few keys: exit %d, %s", code, o)
	}
	rcNoSecretAccess(t, r5.calls())
}

// TestRecoveryScriptsKeepSeedsInPipes: no line of the recovery scripts reads or writes the secret manager outside a pipe with
// keysetctl, no line holds a seed in a variable, a here-string, a heredoc or a temporary file, and a run under xtrace leaks no seed.
func TestRecoveryScriptsKeepSeedsInPipes(t *testing.T) {
	t.Parallel()
	readLine := regexp.MustCompile(`^\s*bash -c "\$POC_SECRET_READ_CMD" _ "\$name" \| mise run keysetctl -- (pub|sign "\$@"|genesis "\$@")$`)
	buildLine := regexp.MustCompile(`^\s*mise run keysetctl -- build --class recovery --from "\$work/held.env" --replace "recovery-\$index=\$NEW_PUB" >"\$work/change.json" \|\| step "keysetctl build failed"$`)
	keygenLine := regexp.MustCompile(`^\s*if ! mise run keysetctl -- keygen --public-file "\$pub_file" \| bash -c "\$POC_SECRET_WRITE_CMD" _ "\$name" >/dev/null; then$`)
	settingsLine := regexp.MustCompile(`^\s*(load_local_settings|need_settings) |^\s*for name in`)
	for _, f := range []string{"../../scripts/recovery-key.sh", "../../scripts/recovery-seed.sh"} {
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
				regexp.MustCompile(`bash\s+-c\s+["']?\$\{!`), regexp.MustCompile(`=\s*["']?\$?\{?POC_SECRET_(READ|WRITE)_CMD`),
				regexp.MustCompile(`(?i)\b[a-z_]*seed[a-z_]*=`), regexp.MustCompile(`\bread\s+(-[a-z]+\s+)*[a-z_]*seed`)} {
				if bad.MatchString(line) {
					t.Errorf("%s line %d has %q: %s", filepath.Base(f), i+1, bad, line)
				}
			}
			if (strings.Contains(line, "$POC_SECRET_READ_CMD") || strings.Contains(line, "{POC_SECRET_READ_CMD")) && !settingsLine.MatchString(line) && !readLine.MatchString(line) {
				t.Errorf("%s line %d uses the read command outside a pipe into keysetctl: %s", filepath.Base(f), i+1, line)
			}
			if regexp.MustCompile(`\bkeygen\b`).MatchString(line) && !keygenLine.MatchString(line) && !strings.HasPrefix(strings.TrimSpace(line), "STEP_REASON=") &&
				!strings.HasPrefix(strings.TrimSpace(line), "[[ \"$arg\" != keygen ]]") && !strings.Contains(line, "refuses keygen") {
				t.Errorf("%s line %d names keygen outside the pipe into the write command: %s", filepath.Base(f), i+1, line)
			}
			if regexp.MustCompile(`mise\s+run\s+keysetctl`).MatchString(line) && !keygenLine.MatchString(line) && !readLine.MatchString(line) && !buildLine.MatchString(line) &&
				!strings.HasPrefix(strings.TrimSpace(line), "source ") && !strings.Contains(line, "refuses") {
				t.Errorf("%s line %d runs keysetctl in a form that the scan does not pin: %s", filepath.Base(f), i+1, line)
			}
			if strings.Contains(line, `recovery_seed_sign "$`) && !strings.Contains(line, `--expect "$work/change.json"`) {
				t.Errorf("%s line %d calls recovery_seed_sign with no --expect of the built change: %s", filepath.Base(f), i+1, line)
			}
			if (strings.Contains(line, "$POC_SECRET_WRITE_CMD") || strings.Contains(line, "{POC_SECRET_WRITE_CMD")) && !settingsLine.MatchString(line) && !keygenLine.MatchString(line) {
				t.Errorf("%s line %d uses the write command outside the keygen pipe: %s", filepath.Base(f), i+1, line)
			}
		}
	}

	r := newRcRig(t)
	trace := "SHELLOPTS=xtrace"
	if out, errOut, code := r.run([]string{trace}, "create", "--index", "4"); code != 0 || !strings.Contains(errOut, "+ ") {
		t.Fatalf("create under xtrace: exit %d, traced %v\nstdout %s\nstderr %s", code, strings.Contains(errOut, "+ "), out, errOut)
	}
	r2 := newRcRig(t)
	r2.install(true)
	for _, args := range [][]string{{"check"}, {"restore"}, {"rotate", "--index", "3"}, {"check"}} {
		out, errOut, code := r2.run([]string{trace}, args...)
		if code != 0 || !strings.Contains(errOut, "+ ") {
			t.Fatalf("%v under xtrace: exit %d, traced %v\nstdout %s\nstderr %s", args, code, strings.Contains(errOut, "+ "), out, errOut)
		}
	}
}

// TestRecoveryKeyRotateSignsOnlyBuiltSet: a mgmtd that holds another set than the one that build made gets no signature. The rotation
// fails with one error line, reads no signer seed, and leaves keys.env and the held set as they were.
func TestRecoveryKeyRotateSignsOnlyBuiltSet(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	before := r.keysEnv()
	out, errOut, code := r.run([]string{"STUB_MGMT_SWAP=1"}, "rotate", "--index", "2")
	if code != 1 {
		t.Fatalf("rotate: exit %d\nstdout %s\nstderr %s", code, out, errOut)
	}
	oneJSON(t, out)
	if got := callsWith(r.calls(), "mgmt keysets sign "); len(got) != 0 {
		t.Fatalf("mgmtd got signatures: %v", got)
	}
	if r.keysEnv() != before || r.held().Set.Version.Counter != 1 {
		t.Error("keys.env or the held set changed")
	}
}

// TestRecoverySignersSettingIsLiteral: POC_RECOVERY_SIGNERS takes digits and commas only, and a glob character expands to nothing.
func TestRecoverySignersSettingIsLiteral(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	for _, bad := range []string{"*", "1,*,3", "a,b", "1 2 3"} {
		out, _, code := r.run([]string{"POC_RECOVERY_SIGNERS=" + bad}, "rotate", "--index", "2")
		if code != 1 || !strings.Contains(out, "digits and commas only") {
			t.Fatalf("POC_RECOVERY_SIGNERS=%q: exit %d, %s", bad, code, out)
		}
	}
	rcNoSecretAccess(t, r.calls())
}

// TestRecoverySeedSignRefusesOtherVerbs: recovery_seed_sign reads no secret for keygen, or with no --expect.
func TestRecoverySeedSignRefusesOtherVerbs(t *testing.T) {
	t.Parallel()
	r := newRcRig(t)
	r.install(true)
	for _, args := range []string{`keygen --public-file x`, `--id recovery-1 --envelope e`} {
		cmd := exec.Command("bash", "-c", `source ../../scripts/recovery-seed.sh; recovery_seed_sign "$1" `+args, "_", r.keys[0].name)
		cmd.Env = r.env()
		if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "error:") {
			t.Fatalf("%s: err %v, %s", args, err, out)
		}
	}
	rcNoSecretAccess(t, r.calls())
}
