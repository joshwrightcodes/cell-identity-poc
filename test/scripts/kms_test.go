package scripts

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/kms"
	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

const (
	kmsMarkedKey = "MARKED-KEY-BYTES-0123456789-ABCD"
	kmsOldID     = "20261201T000000Z"
)

var (
	kmsdBinOnce sync.Once
	kmsdBinPath string
	kmsdBinErr  error
)

// kmsdBinary builds the real kmsd once. The stub go of each rig copies it, so the script tests run the real service.
func kmsdBinary(t *testing.T) string {
	t.Helper()
	kmsdBinOnce.Do(func() {
		dir, err := os.MkdirTemp("", "kmsd-bin")
		if err != nil {
			kmsdBinErr = err
			return
		}
		kmsdBinPath = filepath.Join(dir, "kmsd")
		cmd := exec.Command("go", "build", "-o", kmsdBinPath, "./cmd/kmsd")
		cmd.Dir = "../.."
		if out, err := cmd.CombinedOutput(); err != nil {
			kmsdBinErr = fmt.Errorf("build kmsd: %v: %s", err, out)
		}
	})
	if kmsdBinErr != nil {
		t.Fatal(kmsdBinErr)
	}
	return kmsdBinPath
}

// kmsGo stands in for go: it copies the real kmsd to the output path.
const kmsGo = `#!/usr/bin/env bash
[[ "$1 $2 $4" == "build -o ./cmd/kmsd" ]] || { echo "unexpected go call: $*" >&2; exit 2; }
echo "go build" >>"$STUB_DIR/calls"
mkdir -p "$(dirname "$3")"
cp "$STUB_KMSD" "$3"
chmod +x "$3"
`

// kmsSecretRead stands in for the read command. It records the start and the end of each read, and sleeps between them, so that a test
// sees two reads that overlap. STUB_READ_FAIL names a remote key that it refuses.
const kmsSecretRead = `#!/usr/bin/env bash
STUB_DIR="$(cd "$(dirname "$0")/../stub" && pwd)"
echo "read $1 start" >>"$STUB_DIR/calls"
sleep 0.1
if [[ "${STUB_READ_FAIL:-}" == "$1" ]]; then echo "read refused" >&2; echo "read $1 end" >>"$STUB_DIR/calls"; exit 1; fi
cat "$STUB_DIR/secrets/$(printf '%s' "$1" | tr / _)"
echo "read $1 end" >>"$STUB_DIR/calls"
`

// kmsSecretWrite stands in for the write command. It keeps the standard input as the value of the remote key, with the newline dropped.
const kmsSecretWrite = `#!/usr/bin/env bash
STUB_DIR="$(cd "$(dirname "$0")/../stub" && pwd)"
echo "write $1" >>"$STUB_DIR/calls"
v="$(cat)"
printf '%s\n' "$v" >"$STUB_DIR/secrets/$(printf '%s' "$1" | tr / _)"
printf '%s\n' "$v"
printf '%s\n' "$v" >&2
`

// kmsMise stands in for the kms:encrypt hooks of Task 11 and records the state of kmsd at each call.
const kmsMise = `#!/usr/bin/env bash
[[ "$1 $2 $3" == "run kms:encrypt --" ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
sub="$4"
shift 4
if [[ "${1:-}" == --cluster ]]; then CELL="$2"; shift 2; fi
st="$("$STUB_KMSD" ctl status --socket "$POC_BUILD_ROOT/kms/ctl.sock" --clusters "${CELL:-none}" 2>/dev/null || true)"
echo "$sub CELL=${CELL:-} args=$* active=$(jq -r --arg c "${CELL:-none}" '.clusters[$c].key_id // ""' <<<"$st") held=$(jq -r --arg c "${CELL:-none}" '.clusters[$c].held // ""' <<<"$st")" >>"$STUB_DIR/calls"
if [[ "$sub" == pins ]]; then
  mkdir -p "$STUB_DIR/nodes"
  printf '%s\n' "$*" >"$STUB_DIR/nodes/n1"
  [[ ! -e "$STUB_DIR/fail-pins" || $# -lt 2 ]] || { echo "pins failed on n2" >&2; exit 1; }
  [[ ! -e "$STUB_DIR/fail-pins-second" || "$(( $(grep -c '^pins ' "$STUB_DIR/calls") - $(cat "$STUB_DIR/fail-pins-second") ))" != 2 ]] || { echo "second pins failed on n2" >&2; exit 1; }
  printf '%s\n' "$*" >"$STUB_DIR/nodes/n2"
else
  [[ ! -e "$STUB_DIR/fail-$sub" ]] || { echo "$sub failed" >&2; exit 1; }
fi
[[ "$sub" != count ]] || { cat "$STUB_DIR/count" 2>/dev/null || echo 0; }
exit 0
`

const kmsCaffeinate = `#!/usr/bin/env bash
echo "caffeinate $*" >>"$STUB_DIR/calls"
`

type kmsRig struct {
	t               *testing.T
	root, stub, bin string
	build           string
	port            int
	otlpPort        int
}

func newKmsRig(t *testing.T) *kmsRig {
	t.Helper()
	testtool.Need(t, "jq", "yq", "bash")
	root, err := os.MkdirTemp("", "k")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	r := &kmsRig{t: t, root: root, stub: filepath.Join(root, "stub"), bin: filepath.Join(root, "bin"), build: filepath.Join(root, "build")}
	for _, d := range []string{r.stub, filepath.Join(r.stub, "secrets"), r.bin, filepath.Join(root, "harness")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	copyFiles(t, root, "scripts")
	copyFiles(t, root, "cells")
	copyFiles(t, root, "components/lib")
	topo, err := os.ReadFile("../../harness/topology.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "harness", "topology.yaml"), topo, 0o644); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.port = ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r.otlpPort = ln2.Addr().(*net.TCPAddr).Port
	_ = ln2.Close()
	common := filepath.Join(root, "cells", "common.env")
	b, _ := os.ReadFile(common)
	b = regexp.MustCompile(`(?m)^KMSD_PORT=.*$`).ReplaceAll(b, []byte("KMSD_PORT="+strconv.Itoa(r.port)))
	b = regexp.MustCompile(`(?m)^KMSD_OTLP_PORT=.*$`).ReplaceAll(b, []byte("KMSD_OTLP_PORT="+strconv.Itoa(r.otlpPort)))
	if err := os.WriteFile(common, b, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(kmsdBinary(t), filepath.Join(r.stub, "kmsd")); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"go": kmsGo, "secret-read": kmsSecretRead, "secret-write": kmsSecretWrite, "mise": kmsMise, "caffeinate": kmsCaffeinate, "kubectl": kmsKubectl} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if b, err := os.ReadFile(filepath.Join(r.build, "kms", "otlp-forward.pid")); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				_ = syscall.Kill(-pid, syscall.SIGKILL)
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		if b, err := os.ReadFile(filepath.Join(r.build, "kms", "serve.pid")); err == nil {
			if pid, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
	})
	return r
}

func (r *kmsRig) env(extra ...string) []string {
	return append([]string{
		"PATH=" + r.bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "TMPDIR=" + os.TempDir(),
		"POC_BUILD_ROOT=" + r.build, "POC_ENVRC_LOCAL=/dev/null", "STUB_DIR=" + r.stub, "STUB_KMSD=" + filepath.Join(r.stub, "kmsd"),
		`POC_SECRET_READ_CMD=secret-read "$1"`, `POC_SECRET_WRITE_CMD=secret-write "$1"`, "POC_KMS_ITEM=poc-kms", "KMSD_SERVE_WAIT=20", "POC_KEEP_AWAKE=1",
	}, extra...)
}

func (r *kmsRig) bash(env []string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	cmd := exec.Command("bash", append([]string{filepath.Join(r.root, "scripts", "kms.sh")}, args...)...)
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
	return out.String(), errBuf.String(), code
}

func (r *kmsRig) run(env []string, args ...string) (string, string, int) { return r.bash(env, args...) }

func (r *kmsRig) mustRun(args ...string) string {
	r.t.Helper()
	out, errOut, code := r.run(nil, args...)
	if code != 0 {
		r.t.Fatalf("kms.sh %v: code %d\nstdout: %s\nstderr: %s", args, code, out, errOut)
	}
	return out
}

func (r *kmsRig) callLines() []string {
	b, _ := os.ReadFile(filepath.Join(r.stub, "calls"))
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (r *kmsRig) putSecret(name, value string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.stub, "secrets", strings.ReplaceAll(name, "/", "_")), []byte(value+"\n"), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *kmsRig) writeCache(lines ...string) {
	r.t.Helper()
	if err := os.MkdirAll(filepath.Join(r.build, "kms"), 0o700); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.build, "kms", "keys.env"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *kmsRig) status() map[string]any {
	r.t.Helper()
	var st map[string]any
	if err := json.Unmarshal([]byte(r.mustRun("serve", "status")), &st); err != nil {
		r.t.Fatal(err)
	}
	return st
}

func (r *kmsRig) cluster(name string) map[string]any {
	k, _ := r.status()["kmsd"].(map[string]any)
	cs, _ := k["clusters"].(map[string]any)
	c, _ := cs[name].(map[string]any)
	return c
}

func (r *kmsRig) cacheText() string {
	b, _ := os.ReadFile(filepath.Join(r.build, "kms", "keys.env"))
	return string(b)
}

// keyForms returns every form of the key bytes of each KMS-KEK line and the payload of each KMS-TLS line that the stub secret manager holds.
func (r *kmsRig) keyForms() [][]string {
	r.t.Helper()
	entries, _ := os.ReadDir(filepath.Join(r.stub, "secrets"))
	var out [][]string
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(r.stub, "secrets", e.Name()))
		parts := strings.Split(strings.TrimSpace(string(b)), ":")
		switch {
		case len(parts) == 4 && parts[0] == kms.KEKPrefix:
			raw, err := base64.StdEncoding.DecodeString(parts[3])
			if err != nil {
				r.t.Fatal(err)
			}
			out = append(out, []string{string(raw), hex.EncodeToString(raw), parts[3], strings.TrimRight(parts[3], "=")})
		case len(parts) == 3 && parts[0] == kms.TLSPrefix:
			out = append(out, []string{parts[2]})
		}
	}
	return out
}

// assertNoKey fails when any form of a stored key, or a private key block, appears in a text, a file of the build root or the repository copy.
func (r *kmsRig) assertNoKey(texts ...string) {
	r.t.Helper()
	forms := r.keyForms()
	for _, text := range texts {
		for _, key := range forms {
			for _, f := range key {
				if f != "" && strings.Contains(text, f) {
					r.t.Errorf("an output holds key bytes: %.10q...", f)
				}
			}
		}
		if strings.Contains(text, "PRIVATE KEY") {
			r.t.Error("an output holds a private key block")
		}
	}
	_ = filepath.WalkDir(r.root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || strings.HasPrefix(path, r.stub) || strings.HasPrefix(path, r.bin) || path == filepath.Join(r.build, "bin", "kmsd") {
			return nil
		}
		if d.Type()&fs.ModeSocket != 0 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, key := range forms {
			for _, f := range key {
				if f != "" && bytes.Contains(b, []byte(f)) {
					r.t.Errorf("the file %s holds key bytes: %.10q...", path, f)
				}
			}
		}
		if bytes.Contains(b, []byte("PRIVATE KEY")) && !strings.HasPrefix(path, filepath.Join(r.root, "scripts")) {
			r.t.Errorf("the file %s holds a private key block", path)
		}
		return nil
	})
}

func kmsKEKLine(cluster, id, key string) string {
	return string(kms.FormatKEKLine(cluster, id, []byte(key)))
}

func TestKmsServeStartsWithNoKeys(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	out, errOut, code := r.run(nil, "serve", "start")
	if code != 0 {
		t.Fatalf("start: %d\n%s\n%s", code, out, errOut)
	}
	for _, l := range r.callLines() {
		if strings.HasPrefix(l, "read ") {
			t.Fatalf("start ran a read command with an empty cache: %s", l)
		}
	}
	st := r.status()
	if st["running"] != true {
		t.Fatalf("status: %v", st)
	}
	if got := r.cluster("dev-cp"); got != nil {
		t.Fatalf("a cluster with no KEK shows up: %v", got)
	}
	fi, err := os.Stat(filepath.Join(r.build, "kms", "ctl.sock"))
	if err != nil || fi.Mode().Perm() != 0o600 || fi.Mode()&fs.ModeSocket == 0 {
		t.Fatalf("control socket: %v %v", fi, err)
	}
	if _, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(r.port)); err == nil {
		t.Fatal("the TLS listener is open before any TLS key")
	}
	if _, _, code := r.run(nil, "serve", "start"); code != 0 {
		t.Fatalf("a second start: %d", code)
	}
	r.mustRun("serve", "stop")
	if _, err := os.Stat(filepath.Join(r.build, "kms", "serve.pid")); err == nil {
		t.Fatal("the pid file stays after stop")
	}
	if r.status()["running"] != false {
		t.Fatal("kmsd runs after stop")
	}
}

// With no guard in the environment, start and create-kek run again under caffeinate -ims on macOS, and stop and status do not.
func TestKmsKeepsAwake(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	if err := os.WriteFile(filepath.Join(r.bin, "caffeinate"), []byte(`#!/usr/bin/env bash
echo "caffeinate $1 $2" >>"$STUB_DIR/calls"
shift
exec "$@"
`), 0o755); err != nil {
		t.Fatal(err)
	}
	guardless := []string{"POC_KEEP_AWAKE="}
	for _, args := range [][]string{{"serve", "start"}, {"create-kek", "--cluster", "dev-cp"}, {"serve", "status"}, {"serve", "stop"}} {
		if _, errOut, code := r.run(guardless, args...); code != 0 {
			t.Fatalf("%v: %d %s", args, code, errOut)
		}
	}
	var got []string
	for _, l := range r.callLines() {
		if strings.HasPrefix(l, "caffeinate ") {
			got = append(got, l)
		}
	}
	want := []string{"caffeinate -ims bash"}
	if runtime.GOOS == "darwin" {
		want = []string{"caffeinate -ims bash", "caffeinate -ims bash"}
	} else {
		want = nil
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("caffeinate calls %v, want %v", got, want)
	}
}

func TestKmsServeReadsEachKeyThroughPipe(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	names := []string{"poc-kms/dev-cp-kek/" + kmsOldID, "poc-kms/dev-cell-1-kek/" + kmsOldID}
	r.putSecret(names[0], kmsKEKLine("dev-cp", kmsOldID, kmsMarkedKey))
	r.putSecret(names[1], kmsKEKLine("dev-cell-1", kmsOldID, "OTHER-MARKED-KEY-0123456789-ABCD"))
	r.putSecret("poc-kms/dev-cp-kek/20260101T000000Z", kmsKEKLine("dev-cp", "20260101T000000Z", "RETIRED-KEY-BYTES-0123456789-ABC"))
	r.writeCache(
		"kek dev-cp 20260101T000000Z retired poc-kms/dev-cp-kek/20260101T000000Z",
		"kek dev-cp "+kmsOldID+" active "+names[0],
		"kek dev-cell-1 "+kmsOldID+" active "+names[1],
	)
	out, errOut, code := r.run(nil, "serve", "start")
	if code != 0 {
		t.Fatalf("start: %d\n%s\n%s", code, out, errOut)
	}
	var reads []string
	open := 0
	for _, l := range r.callLines() {
		f := strings.Fields(l)
		if len(f) == 3 && f[0] == "read" {
			switch f[2] {
			case "start":
				open++
				reads = append(reads, f[1])
			case "end":
				open--
			}
			if open > 1 {
				t.Fatalf("two reads ran at the same time: %v", r.callLines())
			}
		}
	}
	if fmt.Sprint(reads) != fmt.Sprint([]string{names[1], names[0]}) && fmt.Sprint(reads) != fmt.Sprint(names) {
		t.Fatalf("reads %v, want each active key once", reads)
	}
	if len(reads) != 2 {
		t.Fatalf("reads %v: the retired key was read, or a key was read twice", reads)
	}
	if got := r.cluster("dev-cp"); got["key_id"] != kmsOldID || got["state"] != "active" {
		t.Fatalf("dev-cp: %v", got)
	}
	if got := r.cluster("dev-cell-1"); got["key_id"] != kmsOldID {
		t.Fatalf("dev-cell-1: %v", got)
	}
	r.assertNoKey(out, errOut, r.mustRun("serve", "status"))
}

func TestKmsServeFailedReadStartsNothing(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	a, b := "poc-kms/a-kek/"+kmsOldID, "poc-kms/b-kek/"+kmsOldID
	r.putSecret(a, kmsKEKLine("a", kmsOldID, kmsMarkedKey))
	r.putSecret(b, kmsKEKLine("b", kmsOldID, "OTHER-MARKED-KEY-0123456789-ABCD"))
	r.writeCache("kek a "+kmsOldID+" active "+a, "kek b "+kmsOldID+" active "+b)
	_, errOut, code := r.run([]string{"STUB_READ_FAIL=" + b}, "serve", "start")
	if code == 0 || !strings.Contains(errOut, "kmsd exited at start") {
		t.Fatalf("start with a failed read: %d %s", code, errOut)
	}
	if r.status()["running"] != false {
		t.Fatal("kmsd runs on a partial stream")
	}
	if _, err := os.Stat(filepath.Join(r.build, "kms", "ctl.sock")); err == nil {
		t.Fatal("the control socket stays")
	}
	_, errOut, code = r.run([]string{"POC_SECRET_READ_CMD="}, "serve", "start")
	if code == 0 || !strings.Contains(errOut, "POC_SECRET_READ_CMD is not set") {
		t.Fatalf("start with no read command: %d %s", code, errOut)
	}
	r.writeCache("kek a " + kmsOldID + " active not/three")
	if _, errOut, code = r.run(nil, "serve", "start"); code == 0 || !strings.Contains(errOut, "invalid name") {
		t.Fatalf("start with a bad cache name: %d %s", code, errOut)
	}
}

func TestKmsCreateNeedsRunningKmsd(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	for _, args := range [][]string{{"create-kek", "--cluster", "dev-cp"}, {"create-kek", "--all"}, {"rotate-kek", "--cluster", "dev-cp"}, {"rotate-tls", "--all"}} {
		_, errOut, code := r.run([]string{"CELL=dev-cp"}, args...)
		if code == 0 || !strings.Contains(errOut, "mise run kms:serve -- start") {
			t.Fatalf("%v with no kmsd: %d %s", args, code, errOut)
		}
	}
	for _, l := range r.callLines() {
		if strings.HasPrefix(l, "write ") {
			t.Fatalf("a write ran with no kmsd: %s", l)
		}
	}
}

func TestKmsCreateWritesCache(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.mustRun("serve", "start")
	out, errOut, code := r.run(nil, "create-kek", "--all")
	if code != 0 {
		t.Fatalf("create-kek --all: %d\n%s\n%s", code, out, errOut)
	}
	var res struct {
		Created []struct{ Cluster, Key_id string } `json:"created"`
		Skipped []string                           `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := []string{"dev-cell-1", "dev-cell-2", "dev-cp", "management"}
	var got []string
	for _, c := range res.Created {
		got = append(got, c.Cluster)
	}
	if strings.Contains(out, "poc-kms") || strings.Contains(out, `"name"`) {
		t.Errorf("create-kek printed an item name: %s", out)
	}
	if len(got) != 4 {
		t.Fatalf("created %v, want %v", got, want)
	}
	cache := r.cacheText()
	for _, c := range res.Created {
		if !strings.Contains(cache, "kek "+c.Cluster+" "+c.Key_id+" active poc-kms/"+c.Cluster+"-kek/"+c.Key_id+"\n") {
			t.Errorf("the cache has no line for %s:\n%s", c.Cluster, cache)
		}
	}
	if !regexp.MustCompile(`(?m)^tls - [0-9TZ]{16} active poc-kms/kmsd-tls/[0-9TZ]{16}$`).MatchString(cache) {
		t.Fatalf("the cache has no TLS line:\n%s", cache)
	}
	entries, _ := os.ReadDir(filepath.Join(r.stub, "secrets"))
	if len(entries) != 5 {
		t.Fatalf("the secret manager holds %d keys, want 4 KEKs and 1 TLS key", len(entries))
	}
	fi, _ := os.Stat(filepath.Join(r.build, "kms", "keys.env"))
	if fi.Size() > 600 {
		t.Fatalf("the cache is %d bytes", fi.Size())
	}
	conn, err := net.Dial("tcp", "127.0.0.1:"+strconv.Itoa(r.port))
	if err != nil {
		t.Fatalf("the listener did not open: %v", err)
	}
	conn.Close()
	if r.cluster("dev-cp")["state"] != "active" {
		t.Fatalf("dev-cp: %v", r.cluster("dev-cp"))
	}
	r.assertNoKey(out, errOut, r.mustRun("serve", "status"))

	// A restart reads the keys back through the pipe, and a new kmsd answers with the same key_ids.
	r.mustRun("serve", "restart")
	if r.cluster("dev-cp")["key_id"] != res.Created[2].Key_id && r.cluster("dev-cp")["state"] != "active" {
		t.Fatalf("after restart: %v", r.cluster("dev-cp"))
	}
	if r.status()["kmsd"].(map[string]any)["serving"] != true {
		t.Fatal("kmsd does not serve its TLS listener after a restart")
	}
}

func TestKmsCreateRefusesKnownCluster(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.mustRun("serve", "start")
	r.mustRun("create-kek", "--cluster", "dev-cp")
	writes := len(r.callLines())
	_, errOut, code := r.run(nil, "create-kek", "--cluster", "dev-cp")
	if code == 0 || !strings.Contains(errOut, "has a KEK already") || !strings.Contains(errOut, "mise run kms:rotate-kek -- --cluster dev-cp") {
		t.Fatalf("create-kek for a known cluster: %d %s", code, errOut)
	}
	if len(r.callLines()) != writes {
		t.Fatal("a refused create-kek wrote")
	}
	out := r.mustRun("create-kek", "--all")
	var res struct {
		Created []any    `json:"created"`
		Skipped []string `json:"skipped"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || len(res.Created) != 3 || len(res.Skipped) != 1 || res.Skipped[0] != "dev-cp" {
		t.Fatalf("--all with a known cluster: %v %s", err, out)
	}
	if _, _, code := r.run(nil, "create-kek", "--cluster", "Bad_Name"); code == 0 {
		t.Fatal("create-kek took an invalid name")
	}
	if _, _, code := r.run(nil, "create-kek"); code == 0 {
		t.Fatal("create-kek with no cluster")
	}
}

// hooksOf returns the hook calls (canary, rewrite, count) of the call log after line from, in order.
func hooksOf(lines []string, from int) (order, raw []string) {
	for _, l := range lines[from:] {
		f := strings.Fields(l)
		if len(f) > 0 && (f[0] == "canary" || f[0] == "rewrite" || f[0] == "count") {
			order = append(order, f[0])
			raw = append(raw, l)
		}
	}
	return order, raw
}

func (r *kmsRig) writes(from int) int {
	n := 0
	for _, l := range r.callLines()[from:] {
		if strings.HasPrefix(l, "write ") {
			n++
		}
	}
	return n
}

func TestKmsRotateOrder(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.mustRun("serve", "start")
	r.mustRun("create-kek", "--cluster", "dev-cp")
	old := r.cluster("dev-cp")["key_id"].(string)
	gate := filepath.Join(r.build, "gate", "m12-rotation")
	rotate := func(env ...string) (string, string, int) {
		return r.run(append([]string{"GATE_M12_ROTATE=1"}, env...), "rotate-kek", "--cluster", "dev-cp")
	}

	// A count above zero stops before the retire. The old key stays held and the cache marks it retiring.
	if err := os.WriteFile(filepath.Join(r.stub, "count"), []byte("3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, errOut, code := rotate()
	if code == 0 || !strings.Contains(errOut, "3 Secrets") {
		t.Fatalf("rotate with 3 Secrets left: %d %s", code, errOut)
	}
	if got := r.cluster("dev-cp"); got["held"] != float64(2) || got["retired"] != float64(0) {
		t.Fatalf("the old key retired with Secrets left: %v", got)
	}
	b, _ := os.ReadFile(gate)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 4 || !strings.HasPrefix(lines[0], "dev-cp created "+old+" ") || !strings.HasPrefix(lines[3], "dev-cp rewritten "+old+" ") {
		t.Fatalf("breadcrumb:\n%s", b)
	}
	newID := strings.Fields(lines[0])[3]
	if got := r.cluster("dev-cp")["key_id"]; got != newID {
		t.Fatalf("the new key is not active after the promote: %v", got)
	}
	if !strings.Contains(r.cacheText(), "kek dev-cp "+old+" retiring ") {
		t.Fatalf("the cache does not mark the old key retiring:\n%s", r.cacheText())
	}
	if got := fmt.Sprint(r.cluster("dev-cp")["retiring"]); got != "["+old+"]" {
		t.Fatalf("status retiring %s", got)
	}

	// A restart keeps the retiring key: the script feeds it to kmsd again.
	r.mustRun("serve", "restart")
	if got := r.cluster("dev-cp"); got["held"] != float64(2) || got["key_id"] != newID || fmt.Sprint(got["retiring"]) != "["+old+"]" {
		t.Fatalf("after a restart: %v", got)
	}

	// The next run resumes: it makes no new KEK, finishes the old key, and removes the breadcrumb.
	_ = os.Remove(filepath.Join(r.stub, "count"))
	from := len(r.callLines())
	out, errOut, code := rotate()
	if code != 0 {
		t.Fatalf("resume: %d\n%s\n%s", code, out, errOut)
	}
	var res struct {
		Old     []string `json:"old_key_ids"`
		New     string   `json:"new_key_id"`
		Retired bool     `json:"retired"`
		Resumed bool     `json:"resumed"`
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || !res.Retired || !res.Resumed || res.New != newID || fmt.Sprint(res.Old) != "["+old+"]" {
		t.Fatalf("%v %s", err, out)
	}
	order, raw := hooksOf(r.callLines(), from)
	if fmt.Sprint(order) != "[canary rewrite count]" || r.writes(from) != 0 {
		t.Fatalf("resume order %v with %d writes in\n%s", order, r.writes(from), strings.Join(r.callLines()[from:], "\n"))
	}
	for _, l := range raw {
		if !strings.Contains(l, "active="+newID+" held=2") {
			t.Errorf("a resume hook ran with another state: %s", l)
		}
	}
	if got := r.cluster("dev-cp"); got["held"] != float64(1) || got["retired"] != float64(1) || got["key_id"] != newID {
		t.Fatalf("after the resume: %v", got)
	}
	if !strings.Contains(r.cacheText(), "kek dev-cp "+old+" retired ") {
		t.Fatalf("the cache does not mark the old key retired:\n%s", r.cacheText())
	}
	if b, err := os.ReadFile(gate); err != nil || !strings.Contains(string(b), "dev-cp rewritten "+old) {
		t.Fatalf("kms.sh must keep the lines of a finished rotation, and the gate removes them: %v\n%s", err, b)
	}

	// With nothing retiring, a run makes a new KEK, and every hook runs with both keys held and the new key active.
	from = len(r.callLines())
	out, errOut, code = r.run(nil, "rotate-kek", "--cluster", "dev-cp")
	if code != 0 {
		t.Fatalf("rotate: %d\n%s\n%s", code, out, errOut)
	}
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.Resumed || fmt.Sprint(res.Old) != "["+newID+"]" {
		t.Fatalf("%v %s", err, out)
	}
	order, raw = hooksOf(r.callLines(), from)
	if fmt.Sprint(order) != "[canary rewrite count]" || r.writes(from) != 1 {
		t.Fatalf("hook order %v with %d writes in\n%s", order, r.writes(from), strings.Join(r.callLines()[from:], "\n"))
	}
	final := r.cluster("dev-cp")
	third := final["key_id"].(string)
	if third <= newID || final["held"] != float64(1) || final["retired"] != float64(2) {
		t.Fatalf("after the rotation: %v", final)
	}
	for _, l := range raw {
		if !strings.Contains(l, "active="+third+" held=2") {
			t.Errorf("a hook ran with another state: %s", l)
		}
		if strings.HasPrefix(l, "canary") && !strings.Contains(l, "--key-id "+third) {
			t.Errorf("canary names the wrong key_id: %s", l)
		}
		if strings.HasPrefix(l, "count") && !strings.Contains(l, "--key-id "+newID) {
			t.Errorf("count names the wrong key_id: %s", l)
		}
	}
	gateAfter, _ := os.ReadFile(gate)

	// A failed canary rewrites nothing and retires nothing. A failed rewrite counts nothing. The next run finishes the key.
	for _, sub := range []string{"canary", "rewrite"} {
		if err := os.WriteFile(filepath.Join(r.stub, "fail-"+sub), nil, 0o644); err != nil {
			t.Fatal(err)
		}
		before, retiredBefore := len(r.callLines()), r.cluster("dev-cp")["retired"]
		if _, _, code := r.run(nil, "rotate-kek", "--cluster", "dev-cp"); code == 0 {
			t.Fatalf("rotate with a failed %s succeeded", sub)
		}
		order, _ := hooksOf(r.callLines(), before)
		want := map[string]string{"canary": "[canary]", "rewrite": "[canary rewrite]"}[sub]
		if fmt.Sprint(order) != want {
			t.Fatalf("after a failed %s the hooks were %v, want %s", sub, order, want)
		}
		if got := r.cluster("dev-cp"); got["retired"] != retiredBefore || got["held"] != float64(2) {
			t.Fatalf("a failed %s changed the keys: %v", sub, got)
		}
		_ = os.Remove(filepath.Join(r.stub, "fail-"+sub))
		if _, _, code := r.run(nil, "rotate-kek", "--cluster", "dev-cp"); code != 0 {
			t.Fatalf("the resume after %s: %d", sub, code)
		}
		if got := r.cluster("dev-cp"); got["held"] != float64(1) {
			t.Fatalf("the resume after %s left %v", sub, got)
		}
	}
	if now, _ := os.ReadFile(gate); string(now) != string(gateAfter) {
		t.Fatalf("a rotation with no gate flag changed the breadcrumb:\n%s\nwas:\n%s", now, gateAfter)
	}
	for _, args := range [][]string{{"rotate-kek"}, {"rotate-kek", "--cluster", "Bad_Name"}, {"rotate-kek", "dev-cp"}} {
		if _, _, code := r.run([]string{"CELL=dev-cp"}, args...); code == 0 {
			t.Fatalf("%v succeeded", args)
		}
	}
	if _, errOut, code := r.run(nil, "rotate-kek", "--cluster", "dev-cell-2"); code == 0 || !strings.Contains(errOut, "no active KEK") {
		t.Fatalf("rotate for a cluster with no KEK: %d %s", code, errOut)
	}
}

func (r *kmsRig) pinCalls() []string {
	var pins []string
	for _, l := range r.callLines() {
		if strings.HasPrefix(l, "pins ") {
			pins = append(pins, l)
		}
	}
	return pins
}

func (r *kmsRig) nodePins() []string {
	var out []string
	for _, n := range []string{"n1", "n2"} {
		b, _ := os.ReadFile(filepath.Join(r.stub, "nodes", n))
		out = append(out, strings.TrimSpace(string(b)))
	}
	return out
}

func (r *kmsRig) tls() (id, pin string) {
	k := r.status()["kmsd"].(map[string]any)
	id, _ = k["tls_key_id"].(string)
	pin, _ = k["tls_pin"].(string)
	return id, pin
}

func TestKmsRotateTLS(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.mustRun("serve", "start")
	r.mustRun("create-kek", "--cluster", "dev-cp")
	oldID, oldPin := r.tls()
	if _, _, code := r.run(nil, "rotate-tls"); code == 0 {
		t.Fatal("rotate-tls with no --all succeeded")
	}
	if _, _, code := r.run(nil, "rotate-tls", "--cluster", "dev-cp"); code == 0 {
		t.Fatal("rotate-tls for one cluster succeeded")
	}

	// A failed pin write leaves kmsd and the cache on the old key, also after a restart.
	if err := os.WriteFile(filepath.Join(r.stub, "fail-pins"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := r.run(nil, "rotate-tls", "--all"); code == 0 || !strings.Contains(errOut, "kmsd stays on "+oldID) {
		t.Fatalf("rotate-tls with a failed pin write: %d %s", code, errOut)
	}
	if id, pin := r.tls(); id != oldID || pin != oldPin || r.status()["kmsd"].(map[string]any)["tls_pin_next"] != nil {
		t.Fatalf("kmsd after the failed rotation: %s %s", id, pin)
	}
	if strings.Count(r.cacheText(), "tls - ") != 2 || !strings.Contains(r.cacheText(), "tls - "+oldID+" active ") || !strings.Contains(r.cacheText(), " retired ") {
		t.Fatalf("the cache after the failed rotation:\n%s", r.cacheText())
	}
	if got := r.nodePins(); got[0] != oldPin || got[1] != oldPin {
		t.Fatalf("a node kept the new pin after the rollback: %q", got)
	}
	r.mustRun("serve", "restart")
	if id, pin := r.tls(); id != oldID || pin != oldPin {
		t.Fatalf("a restart after the failed rotation serves %s %s, want the old key", id, pin)
	}
	_ = os.Remove(filepath.Join(r.stub, "fail-pins"))

	// A Mac restart in the middle of a rotation, before the pins land, also serves the old key: a pending key is never fed.
	// Simulated by a pending line in the cache that names a key that exists in the store.
	// The second pin write fails: both pins stay on the nodes, kmsd serves the new key, and the cache holds both.
	if err := os.WriteFile(filepath.Join(r.stub, "fail-pins-second"), []byte(fmt.Sprint(len(r.pinCalls()))), 0o644); err != nil {
		t.Fatal(err)
	}
	_, errOut2, code := r.run(nil, "rotate-tls", "--all")
	if code == 0 || !strings.Contains(errOut2, "hold both pins") {
		t.Fatalf("a failed second pin write: %d %s", code, errOut2)
	}
	if id, pin := r.tls(); id == oldID || pin == oldPin {
		t.Fatalf("kmsd did not move to the new key: %s %s", id, pin)
	}
	r.mustRun("serve", "restart")
	midID, midPin := r.tls()
	if midID == oldID {
		t.Fatal("a restart went back to the old key while the nodes hold both pins")
	}
	_ = os.Remove(filepath.Join(r.stub, "fail-pins-second"))
	if !strings.Contains(errOut2, "rotate-tls --all again to finish") {
		t.Fatalf("the failure message does not name the finishing command: %s", errOut2)
	}
	if strings.Count(r.status()["kmsd"].(map[string]any)["tls_stale_key_ids"].([]any)[0].(string), oldID) != 1 {
		t.Fatal("status does not list the older TLS key as stale")
	}
	from0 := len(r.pinCalls())
	out0, errOut0, code0 := r.run(nil, "rotate-tls", "--all")
	if code0 != 0 || !strings.Contains(out0, `"resumed":true`) {
		t.Fatalf("the finishing run: %d\n%s\n%s", code0, out0, errOut0)
	}
	if pc := r.pinCalls()[from0:]; len(pc) != 1 || !strings.Contains(pc[0], midPin) || strings.Contains(pc[0], oldPin) {
		t.Fatalf("the finishing run pin calls: %v", pc)
	}
	if got := r.nodePins(); got[0] != midPin || got[1] != midPin {
		t.Fatalf("node pins after the finishing run: %q", got)
	}
	if !strings.Contains(r.cacheText(), "tls - "+oldID+" retired ") || !strings.Contains(r.cacheText(), "tls - "+midID+" active ") {
		t.Fatalf("the cache after the finishing run:\n%s", r.cacheText())
	}
	if id, _ := r.tls(); id != midID {
		t.Fatalf("serving %s after the finishing run", id)
	}

	// A full rotation: both pins, then the new pin alone, and the old key retired.
	from := len(r.pinCalls())
	out, errOut, code := r.run(nil, "rotate-tls", "--all")
	if code != 0 {
		t.Fatalf("rotate-tls: %d\n%s\n%s", code, out, errOut)
	}
	newID, newPin := r.tls()
	if newPin == midPin || newID <= midID || r.status()["kmsd"].(map[string]any)["tls_pin_next"] != nil {
		t.Fatalf("pins: mid %s, new %s", midPin, newPin)
	}
	pins := r.pinCalls()[from:]
	if len(pins) != 2 || !strings.Contains(pins[0], midPin) || !strings.Contains(pins[0], newPin) || strings.Contains(pins[1], midPin) || !strings.Contains(pins[1], newPin) {
		t.Fatalf("pins calls: %v", pins)
	}
	if !strings.Contains(r.cacheText(), "tls - "+midID+" retired ") || !strings.Contains(r.cacheText(), "tls - "+newID+" active ") {
		t.Fatalf("the cache after the rotation:\n%s", r.cacheText())
	}
	if r.status()["kmsd"].(map[string]any)["serving"] != true {
		t.Fatal("kmsd does not serve after the rotation")
	}
	r.assertNoKey(out, errOut)
}

func TestKmsScriptsHoldNoKeyVariable(t *testing.T) {
	t.Parallel()
	script, err := os.ReadFile("../../scripts/kms.sh")
	if err != nil {
		t.Fatal(err)
	}
	var code []string
	for _, l := range strings.Split(string(script), "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			code = append(code, l)
		}
	}
	text := strings.Join(code, "\n")
	assign := regexp.MustCompile(`(?i)^\s*(local\s+|export\s+|declare\s+)?[a-z_]*(kek|tls_?key|keyline|key_?bytes|seed|secret|plain|value)[a-z_]*=`)
	for _, l := range code {
		if assign.MatchString(l) {
			t.Errorf("the script assigns a variable that could hold a key: %s", l)
		}
		if strings.Contains(l, "SECRET_READ_CMD") && regexp.MustCompile(`\$\(|<<<|\bread\b -|=\s*"?\$\{?POC`).MatchString(l) {
			t.Errorf("a read command line captures its output or its text: %s", l)
		}
		if strings.Contains(l, "SECRET_WRITE_CMD") && strings.Contains(l, "bash -c") {
			t.Errorf("the script runs the write command, which only kmsd runs: %s", l)
		}
	}
	reads := regexp.MustCompile(`bash -c "\$POC_SECRET_READ_CMD"`).FindAllString(text, -1)
	if len(reads) != 1 || !strings.Contains(text, `bash -c "$POC_SECRET_READ_CMD" _ "$name" || exit 1
      printf '\n'
    done
    printf '%s\n' KMS-END
  } | nohup env -i`) {
		t.Fatalf("the read command must run once, in a pipe that ends at kmsd: %v", reads)
	}
	if regexp.MustCompile(`--(keys?|key-file|kek)[ =]`).MatchString(text) || strings.Contains(text, "KMS-KEK") {
		t.Error("the script names a key flag or a key line")
	}

	// Under bash -x, no trace line holds a key either.
	r := newKmsRig(t)
	name := "poc-kms/dev-cp-kek/" + kmsOldID
	r.putSecret(name, kmsKEKLine("dev-cp", kmsOldID, kmsMarkedKey))
	r.writeCache("kek dev-cp " + kmsOldID + " active " + name)
	var traces []string
	for _, args := range [][]string{{"serve", "start"}, {"create-kek", "--cluster", "dev-cell-1"}, {"rotate-kek", "--cluster", "dev-cp"}, {"rotate-tls", "--all"}, {"serve", "restart"}} {
		cmd := exec.Command("bash", append([]string{"-x", filepath.Join(r.root, "scripts", "kms.sh")}, args...)...)
		cmd.Env = r.env("CELL=dev-cp")
		var out, errBuf bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errBuf
		if err := cmd.Run(); err != nil {
			t.Fatalf("%v: %v\n%s\n%s", args, err, out.String(), errBuf.String())
		}
		traces = append(traces, out.String(), errBuf.String())
	}
	r.assertNoKey(traces...)
	if !strings.Contains(strings.Join(traces, "\n"), "secret-read") && !strings.Contains(strings.Join(traces, "\n"), "POC_SECRET_READ_CMD") {
		t.Fatal("the trace does not show the read command, so the test saw nothing")
	}
}

const nodeDocker = `#!/usr/bin/env bash
echo "docker $*" >>"$STUB_DIR/calls"
`

// nodeKubectl reports a node that is not Ready for the first call and Ready after that.
const nodeKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
n=$(grep -c '^kubectl ' "$STUB_DIR/calls")
if ((n < 3)); then echo False; else echo True; fi
`

const nodeMise = `#!/usr/bin/env bash
echo "mise $*" >>"$STUB_DIR/calls"
`

func (r *kmsRig) nodeStubs() {
	r.t.Helper()
	for name, body := range map[string]string{"docker": nodeDocker, "kubectl": nodeKubectl, "mise": nodeMise, "sleep": "#!/usr/bin/env bash\nexit 0\n"} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			r.t.Fatal(err)
		}
	}
}

func TestKmsNodeRestartOneContainer(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.nodeStubs()
	if _, errOut, code := r.run(nil, "node-restart", "--cluster", "dev-cell-1"); code != 0 {
		t.Fatalf("node-restart: code %d: %s", code, errOut)
	}
	var docker []string
	for _, l := range r.callLines() {
		if strings.HasPrefix(l, "docker ") {
			docker = append(docker, l)
		}
	}
	if len(docker) != 1 || docker[0] != "docker restart dev-cell-1-control-plane" {
		t.Fatalf("docker calls: %v, want one restart of dev-cell-1-control-plane", docker)
	}
	if _, errOut, code := r.run([]string{"CELL=dev-cell-1"}, "node-restart"); code == 0 || !strings.Contains(errOut, "name the cluster") {
		t.Fatalf("with no CELL: code %d: %s", code, errOut)
	}
	if _, _, code := r.run(nil, "node-restart", "--cluster", "Bad;name"); code == 0 {
		t.Fatal("a bad cluster name restarts a container")
	}
	if n := strings.Count(strings.Join(r.callLines(), "\n"), "docker restart"); n != 1 {
		t.Fatalf("%d restarts after the refused runs", n)
	}
}

func TestKmsNodeRestartRunsReaddressCheck(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.nodeStubs()
	if _, errOut, code := r.run(nil, "node-restart", "--cluster", "dev-cp"); code != 0 {
		t.Fatalf("node-restart: code %d: %s", code, errOut)
	}
	lines := r.callLines()
	idx := func(prefix string) int {
		for i, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return i
			}
		}
		return -1
	}
	restart, ready, mise := idx("docker restart"), -1, idx("mise ")
	for i, l := range lines {
		if strings.HasPrefix(l, "kubectl ") {
			ready = i
		}
	}
	if restart < 0 || ready < restart || mise < ready {
		t.Fatalf("order wrong, want restart, node poll, readdress: %v", lines)
	}
	if lines[mise] != "mise run harness:readdress -- --check --advise" {
		t.Fatalf("mise call: %q", lines[mise])
	}
	if got := strings.Count(strings.Join(lines, "\n"), "kubectl --context kind-dev-cp get node dev-cp-control-plane"); got != 3 {
		t.Fatalf("the script polled %d times, want 3 (two not Ready, one Ready): %v", got, lines)
	}
}

const encryptGo = `#!/usr/bin/env bash
echo "go $*" >>"$STUB_DIR/calls"
[[ "$1 $2 $3" == "run ./cmd/hostsvc encryption" ]] || { echo "unexpected go call: $*" >&2; exit 2; }
[[ ! -e "$STUB_DIR/fail-encrypt" ]] || { echo '{"level":"ERROR","msg":"hostsvc failed","error":"refused rewrite of argocd/x"}'; exit 1; }
echo '{"level":"INFO","msg":"a log line"}'
[[ "$4" != count ]] || echo 7
[[ "$4" != status ]] || echo '{"key_id":"20261201T000000Z","plain":0,"by_key_id":{"20261201T000000Z":3},"plugin":true}'
`

func TestKmsEncryptModes(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	if err := os.WriteFile(filepath.Join(r.bin, "go"), []byte(encryptGo), 0o755); err != nil {
		t.Fatal(err)
	}
	out, errOut, code := r.run(nil, "encrypt", "count", "--cluster", "dev-cell-1", "--key-id", kmsOldID)
	if code != 0 || out != "7\n" {
		t.Fatalf("count: code %d, stdout %q, stderr %s", code, out, errOut)
	}
	if last := r.callLines()[len(r.callLines())-1]; !strings.Contains(last, "encryption count --cluster dev-cell-1") || !strings.Contains(last, "--key-id "+kmsOldID) {
		t.Fatalf("go call: %q", last)
	}
	out, _, code = r.run(nil, "encrypt", "status", "--cluster", "dev-cell-1")
	if code != 0 || !strings.Contains(out, `"plugin":true`) || strings.Count(out, "\n") != 1 {
		t.Fatalf("status: code %d, stdout %q", code, out)
	}
	pin := strings.Repeat("c", 64)
	if _, errOut, code := r.run(nil, "encrypt", "pins", pin, strings.Repeat("d", 64)); code != 0 {
		t.Fatalf("pins: code %d: %s", code, errOut)
	}
	if last := r.callLines()[len(r.callLines())-1]; !strings.HasSuffix(last, "encryption pins "+pin+" "+strings.Repeat("d", 64)) {
		t.Fatalf("pins call: %q", last)
	}
	for name, args := range map[string][]string{
		"short pin":        {"encrypt", "pins", "abc"},
		"three pins":       {"encrypt", "pins", pin, pin, pin},
		"count no key id":  {"encrypt", "count", "--cluster", "dev-cell-1"},
		"canary bad id":    {"encrypt", "canary", "--cluster", "dev-cell-1", "--key-id", "x"},
		"unknown mode":     {"encrypt", "wipe"},
		"init with option": {"encrypt", "init", "--cluster", "dev-cell-1", "--force"},
		"init with key id": {"encrypt", "init", "--cluster", "dev-cell-1", "--key-id", kmsOldID},
	} {
		if _, _, code := r.run([]string{"CELL=dev-cell-1"}, args...); code == 0 {
			t.Errorf("%s: the script accepts it", name)
		}
	}
	if _, errOut, code := r.run([]string{"CELL=dev-cell-1"}, "encrypt", "init"); code == 0 || !strings.Contains(errOut, "name the cluster") {
		t.Fatalf("init with only the default CELL: code %d: %s", code, errOut)
	}
	if err := os.WriteFile(filepath.Join(r.stub, "fail-encrypt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := r.run(nil, "encrypt", "rewrite", "--cluster", "dev-cell-1"); code == 0 || !strings.Contains(errOut, "refused rewrite of argocd/x") {
		t.Fatalf("a failed rewrite: code %d: %s", code, errOut)
	}
}

// kmsdOtlpStub stands in for the kmsd binary: serve records the OTEL_ variables of its environment and then sleeps, and ctl answers
// only after that record exists.
const kmsdOtlpStub = `#!/usr/bin/env bash
STUB_DIR="$(cd "$(dirname "$0")/../../stub" && pwd)"
case "$1" in
  ctl) [[ -e "$STUB_DIR/otel-env" ]] && echo '{}' ;;
  serve)
    read -r _ || true
    env | grep '^OTEL_' | sort >"$STUB_DIR/otel-env.tmp"
    mv "$STUB_DIR/otel-env.tmp" "$STUB_DIR/otel-env"
    exec sleep 600 ;;
esac
`

// kmsKubectl stands in for kubectl in the kms rig. The service lookup succeeds only while the file mgmt exists in STUB_DIR. A port-forward appends
// its arguments to pf-calls, exits at once for each call up to the number in pf-fail-calls, and otherwise runs until a signal ends it.
const kmsKubectl = `#!/usr/bin/env bash
STUB_DIR="$(cd "$(dirname "$0")/../stub" && pwd)"
case " $* " in
  *" get service otel-collector "*) [[ -e "$STUB_DIR/mgmt" ]] || { echo "Error from server (NotFound)" >&2; exit 1; }; echo service/otel-collector ;;
  *" port-forward "*)
    echo "$*" >>"$STUB_DIR/pf-calls"
    n="$(wc -l <"$STUB_DIR/pf-calls" | tr -d ' ')"
    [[ ! -f "$STUB_DIR/pf-fail-calls" ]] || ((n > $(cat "$STUB_DIR/pf-fail-calls"))) || exit 1
    exec sleep 600 ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

func (r *kmsRig) otelEnv() []string {
	b, err := os.ReadFile(filepath.Join(r.stub, "otel-env"))
	if err != nil {
		r.t.Fatal(err)
	}
	return strings.Fields(string(b))
}

func (r *kmsRig) pfCalls() []string {
	b, _ := os.ReadFile(filepath.Join(r.stub, "pf-calls"))
	if len(b) == 0 {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

func (r *kmsRig) otlpKmsd() {
	r.t.Helper()
	if err := os.Remove(filepath.Join(r.stub, "kmsd")); err != nil {
		r.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(r.stub, "kmsd"), []byte(kmsdOtlpStub), 0o755); err != nil {
		r.t.Fatal(err)
	}
}

func (r *kmsRig) management() {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt"), nil, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *kmsRig) forwardPid() int {
	b, err := os.ReadFile(filepath.Join(r.build, "kms", "otlp-forward.pid"))
	if err != nil {
		return 0
	}
	pid, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return pid
}

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	end := time.Now().Add(15 * time.Second)
	for !ok() {
		if time.Now().After(end) {
			t.Fatalf("after 15s: %s", what)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// TestKmsdOtlpThroughAForward: with the collector of management in place, serve start gives kmsd the loopback endpoint of KMSD_OTLP_PORT over
// gRPC and runs the port-forward of svc/otel-collector. An endpoint that the caller sets wins and starts no forward. With no management, kmsd
// starts with no endpoint and no forward, and the log names the restart command.
func TestKmsdOtlpThroughAForward(t *testing.T) {
	t.Parallel()
	t.Run("management exists", func(t *testing.T) {
		t.Parallel()
		r := newKmsRig(t)
		r.otlpKmsd()
		r.management()
		_, errOut, code := r.run([]string{"OTEL_SERVICE_NAME=kmsd-test"}, "serve", "start")
		if code != 0 {
			t.Fatalf("serve start: %d %s", code, errOut)
		}
		want := fmt.Sprintf("OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:%d", r.otlpPort)
		if got := r.otelEnv(); fmt.Sprint(got) != fmt.Sprint([]string{want, "OTEL_EXPORTER_OTLP_PROTOCOL=grpc", "OTEL_SERVICE_NAME=kmsd-test"}) {
			t.Errorf("kmsd got %v", got)
		}
		waitFor(t, "the port-forward starts", func() bool { return len(r.pfCalls()) > 0 })
		wantCall := fmt.Sprintf("--context kind-management -n observability-system port-forward --address 127.0.0.1 svc/otel-collector %d:4317", r.otlpPort)
		if got := r.pfCalls()[0]; got != wantCall {
			t.Errorf("port-forward call %q, want %q", got, wantCall)
		}
		if !alive(r.forwardPid()) {
			t.Error("the supervisor of the forward does not run")
		}
		out, _, _ := r.run(nil, "serve", "status")
		if !strings.Contains(out, `"forward":{"running":true`) {
			t.Errorf("serve status shows no running forward: %s", out)
		}
	})
	t.Run("the caller sets an endpoint", func(t *testing.T) {
		t.Parallel()
		r := newKmsRig(t)
		r.otlpKmsd()
		r.management()
		if _, errOut, code := r.run([]string{"OTEL_EXPORTER_OTLP_ENDPOINT=http://caller:4317"}, "serve", "start"); code != 0 {
			t.Fatalf("serve start: %d %s", code, errOut)
		}
		if got := r.otelEnv(); fmt.Sprint(got) != "[OTEL_EXPORTER_OTLP_ENDPOINT=http://caller:4317]" {
			t.Errorf("kmsd got %v", got)
		}
		if r.forwardPid() != 0 {
			t.Error("a forward started for a caller endpoint")
		}
	})
	t.Run("no management", func(t *testing.T) {
		t.Parallel()
		r := newKmsRig(t)
		r.otlpKmsd()
		_, errOut, code := r.run(nil, "serve", "start")
		if code != 0 {
			t.Fatalf("serve start: %d %s", code, errOut)
		}
		if got := r.otelEnv(); len(got) != 0 {
			t.Errorf("kmsd got %v, want no OTEL variable", got)
		}
		if !strings.Contains(errOut, "mise run kms:serve -- restart") {
			t.Errorf("no restart hint in the log:\n%s", errOut)
		}
		if r.forwardPid() != 0 || len(r.pfCalls()) != 0 {
			t.Error("a forward started with no management")
		}
		out, _, _ := r.run(nil, "serve", "status")
		if !strings.Contains(out, `"forward":{"running":false`) {
			t.Errorf("serve status: %s", out)
		}
	})
}

// TestKmsdForwardRestartsAndStops: a forward that exits runs again, and serve stop ends the supervisor and the kubectl process.
func TestKmsdForwardRestartsAndStops(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.management()
	t.Cleanup(func() {
		if t.Failed() {
			b, _ := os.ReadFile(filepath.Join(r.stub, "pf-calls"))
			l, _ := os.ReadFile(filepath.Join(r.build, "kms", "otlp-forward.log"))
			t.Logf("pf-calls:\n%s\nforward log:\n%s", b, l)
		}
	})
	if err := os.WriteFile(filepath.Join(r.stub, "pf-fail-calls"), []byte("2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := r.run([]string{"KMSD_FORWARD_RETRY=0.1"}, "serve", "start"); code != 0 {
		t.Fatalf("serve start: %d %s", code, errOut)
	}
	waitFor(t, "the forward ran 3 times after 2 exits", func() bool {
		b, _ := os.ReadFile(filepath.Join(r.stub, "pf-calls"))
		return strings.Count(string(b), "\n") >= 3
	})
	pid := r.forwardPid()
	if !alive(pid) {
		t.Fatal("the supervisor does not run after the restarts")
	}
	if _, errOut, code := r.run(nil, "serve", "stop"); code != 0 {
		t.Fatalf("serve stop: %d %s", code, errOut)
	}
	waitFor(t, "the supervisor ends", func() bool { return !alive(pid) })
	if r.forwardPid() != 0 {
		t.Error("the forward pid file remains after stop")
	}
	out, err := exec.Command("pgrep", "-g", strconv.Itoa(pid)).Output()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		t.Errorf("processes of the forward group remain: %s", out)
	}
}

// TestKmsRotationLinesStayAfterAPlainRun: kms.sh never removes a line of build/gate/m12-rotation. A plain resume that finishes the rotation leaves
// the lines of its own cluster and of another cluster, and the gate test removes its own lines.
func TestKmsRotationLinesStayAfterAPlainRun(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.mustRun("serve", "start")
	r.mustRun("create-kek", "--cluster", "dev-cp")
	gate := filepath.Join(r.build, "gate", "m12-rotation")
	if err := os.WriteFile(filepath.Join(r.stub, "count"), []byte("3\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, code := r.run([]string{"GATE_M12_ROTATE=1"}, "rotate-kek", "--cluster", "dev-cp"); code == 0 {
		t.Fatal("rotate with Secrets left succeeded")
	}
	before, _ := os.ReadFile(gate)
	if err := os.WriteFile(gate, append(before, []byte("dev-cell-1 canary 20261201T000000Z 20261201T000001Z\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(gate)
	_ = os.Remove(filepath.Join(r.stub, "count"))
	for _, env := range [][]string{nil, {"GATE_M12_ROTATE=1"}} {
		if out, errOut, code := r.run(env, "rotate-kek", "--cluster", "dev-cp"); code != 0 {
			t.Fatalf("resume: %d\n%s\n%s", code, out, errOut)
		}
		if env == nil {
			if got, _ := os.ReadFile(gate); strings.Count(string(got), "dev-cp ") < strings.Count(string(want), "dev-cp ") || !strings.Contains(string(got), "dev-cell-1 canary") {
				t.Fatalf("a plain resume changed the lines:\n%s\nwas:\n%s", got, want)
			}
		}
	}
	if got, _ := os.ReadFile(gate); !strings.HasPrefix(string(got), string(want)) {
		t.Errorf("a resume with GATE_M12_ROTATE=1 removed lines:\n%s\nwas:\n%s", got, want)
	}
}

// TestKmsdForwardIgnoresAStalePidFile: a pid file that names a live process that is no forward supervisor (it leads its own process group, as an
// application does) is removed, so status shows no forward, and serve start and serve stop never signal that process or its group.
// running reports whether the process exists and is no zombie. A child of the test that a signal ended stays a zombie until Wait, and kill -0
// still succeeds on a zombie.
func running(pid int) bool {
	out, err := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(pid)).Output()
	st := strings.TrimSpace(string(out))
	return err == nil && st != "" && !strings.HasPrefix(st, "Z")
}

func TestKmsdForwardIgnoresAStalePidFile(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.management()
	other := exec.Command("sleep", "300")
	other.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Kill(-other.Process.Pid, syscall.SIGKILL); _ = other.Wait() })
	if err := os.MkdirAll(filepath.Join(r.build, "kms"), 0o700); err != nil {
		t.Fatal(err)
	}
	stale := filepath.Join(r.build, "kms", "otlp-forward.pid")
	writeStale := func() {
		if err := os.WriteFile(stale, []byte(strconv.Itoa(other.Process.Pid)+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	writeStale()
	out, _, _ := r.run(nil, "serve", "status")
	if !strings.Contains(out, `"forward":{"running":false`) {
		t.Errorf("status with a stale pid file: %s", out)
	}
	if _, err := os.Stat(stale); err == nil {
		t.Error("the stale pid file remains after status")
	}
	writeStale()
	if _, errOut, code := r.run(nil, "serve", "stop"); code != 0 {
		t.Fatalf("serve stop: %d %s", code, errOut)
	}
	if !running(other.Process.Pid) {
		t.Fatalf("serve stop signalled the unrelated process")
	}
	writeStale()
	if _, errOut, code := r.run(nil, "serve", "start"); code != 0 {
		t.Fatalf("serve start: %d %s", code, errOut)
	}
	if !running(other.Process.Pid) {
		t.Fatalf("serve start signalled the unrelated process")
	}
	pid := r.forwardPid()
	if pid == 0 || pid == other.Process.Pid || !alive(pid) {
		t.Fatalf("the forward supervisor is %d, want a new live process", pid)
	}
	if _, errOut, code := r.run(nil, "serve", "stop"); code != 0 {
		t.Fatalf("serve stop: %d %s", code, errOut)
	}
	waitFor(t, "the supervisor ends", func() bool { return !alive(pid) })
	if !running(other.Process.Pid) {
		t.Fatalf("the second stop signalled the unrelated process")
	}
}

// TestKmsdForwardBacksOff: a forward that keeps failing runs again after pauses that grow, so the log does not grow at a fixed rate.
func TestKmsdForwardBacksOff(t *testing.T) {
	t.Parallel()
	r := newKmsRig(t)
	r.management()
	if err := os.WriteFile(filepath.Join(r.stub, "pf-fail-calls"), []byte("1000\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, errOut, code := r.run([]string{"KMSD_FORWARD_RETRY=0.2"}, "serve", "start"); code != 0 {
		t.Fatalf("serve start: %d %s", code, errOut)
	}
	time.Sleep(3 * time.Second)
	// Pauses of 0.2, 0.4, 0.8 and 1.6 seconds allow at most 5 calls in 3 seconds, where a fixed pause of 0.2 seconds allows about 15.
	if n := len(r.pfCalls()); n < 3 || n > 6 {
		t.Errorf("%d port-forward calls in 3 seconds, want 3 to 6 with a growing pause", n)
	}
}
