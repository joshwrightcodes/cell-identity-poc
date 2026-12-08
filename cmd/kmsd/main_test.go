package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/kms"
)

const (
	markedKey = "MARKED-KEY-BYTES-0123456789-ABCD"
	id1       = "20261201T000000Z"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// store is a fake secret manager: a directory of files, a fake read command and a fake write command. The write command
// also tries to leak its input to standard output and standard error.
type store struct {
	dir, read, write string
}

func newStore(t *testing.T) *store {
	t.Helper()
	dir, err := os.MkdirTemp("", "ks")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	vals := filepath.Join(dir, "vals")
	if err := os.MkdirAll(vals, 0o700); err != nil {
		t.Fatal(err)
	}
	return &store{
		dir:   dir,
		read:  `cat "` + vals + `/$(printf %s "$1" | tr / _)"`,
		write: `if [ -e "` + dir + `/fail-write" ]; then cat >&2; echo "write failed for $1" >&2; exit 3; fi; tee "` + vals + `/$(printf %s "$1" | tr / _)" | tee /dev/stderr`,
	}
}

func (s *store) put(t *testing.T, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(s.dir, "vals", strings.ReplaceAll(name, "/", "_")), []byte(value+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

func (s *store) all(t *testing.T) string {
	t.Helper()
	entries, _ := os.ReadDir(filepath.Join(s.dir, "vals"))
	var out strings.Builder
	for _, e := range entries {
		b, _ := os.ReadFile(filepath.Join(s.dir, "vals", e.Name()))
		out.Write(b)
	}
	return out.String()
}

func (s *store) getenv(extra map[string]string) func(string) string {
	env := map[string]string{"POC_SECRET_READ_CMD": s.read, "POC_SECRET_WRITE_CMD": s.write, "POC_KMS_ITEM": "poc-kms"}
	for k, v := range extra {
		env[k] = v
	}
	return func(k string) string { return env[k] }
}

func (s *store) pipeRead(t *testing.T, names ...string) *bytes.Buffer {
	t.Helper()
	var in bytes.Buffer
	for _, n := range names {
		out, err := exec.Command("bash", "-c", s.read, "_", n).Output()
		if err != nil {
			t.Fatal(err)
		}
		in.Write(out)
	}
	in.WriteString(kms.EndMarker + "\n")
	return &in
}

type running struct {
	socket string
	out    *syncBuf
	done   chan int
	cancel context.CancelFunc
	once   sync.Once
	proc   *exec.Cmd
}

// TestMain lets the test binary play kmsd: a child that runs it with KMSD_TEST_AS_MAIN=1 runs main, with a real stdout, stderr and standard input.
func TestMain(m *testing.M) {
	if os.Getenv("KMSD_TEST_AS_MAIN") == "1" {
		main()
		return
	}
	os.Exit(m.Run())
}

// startProc runs kmsd as a child process. out holds everything that the child writes to its own standard output and standard error.
func startProc(t *testing.T, st *store, stdin *bytes.Buffer) *running {
	t.Helper()
	dir, err := os.MkdirTemp("", "kp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	r := &running{socket: filepath.Join(dir, "ctl.sock"), out: &syncBuf{}, done: make(chan int, 1)}
	cmd := exec.Command(os.Args[0], "serve", "--listen", "127.0.0.1:0", "--socket", r.socket, "--bindings", filepath.Join(dir, "b.json"), "--cache", filepath.Join(dir, "keys.env"))
	cmd.Env = []string{"KMSD_TEST_AS_MAIN=1", "PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "POC_SECRET_READ_CMD=" + st.read, "POC_SECRET_WRITE_CMD=" + st.write, "POC_KMS_ITEM=poc-kms"}
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, r.out, r.out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.proc = cmd
	go func() { _ = cmd.Wait(); r.done <- 0 }()
	r.cancel = func() { _ = cmd.Process.Signal(syscall.SIGTERM) }
	for range 300 {
		if _, err := os.Stat(r.socket); err == nil {
			t.Cleanup(r.stop)
			return r
		}
		select {
		case <-r.done:
			t.Fatalf("kmsd exited: %s", r.out.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatal("the control socket did not appear")
	return nil
}

func start(t *testing.T, st *store, stdin *bytes.Buffer, extra map[string]string) *running {
	t.Helper()
	dir, err := os.MkdirTemp("", "kr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	r := &running{socket: filepath.Join(dir, "ctl.sock"), out: &syncBuf{}, done: make(chan int, 1)}
	var ctx context.Context
	ctx, r.cancel = context.WithCancel(context.Background())
	go func() {
		r.done <- execute(ctx, []string{"serve", "--listen", "127.0.0.1:0", "--socket", r.socket, "--bindings", filepath.Join(dir, "b.json"), "--cache", filepath.Join(dir, "keys.env")},
			stdin, r.out, st.getenv(extra))
	}()
	for range 200 {
		if _, err := os.Stat(r.socket); err == nil {
			t.Cleanup(r.stop)
			return r
		}
		select {
		case code := <-r.done:
			t.Fatalf("serve exited with %d: %s", code, r.out.String())
		case <-time.After(20 * time.Millisecond):
		}
	}
	t.Fatal("the control socket did not appear")
	return nil
}

func (r *running) stop() {
	r.once.Do(func() {
		r.cancel()
		select {
		case <-r.done:
		case <-time.After(5 * time.Second):
		}
	})
}

func (r *running) ctl(t *testing.T, req kms.CtlRequest) (kms.CtlResponse, string) {
	t.Helper()
	resp, err := kms.Ctl(context.Background(), r.socket, req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(resp)
	return resp, string(b)
}

func marked() string {
	return string(kms.FormatKEKLine("dev-cp", id1, []byte(markedKey)))
}

func TestKmsdKeysOnlyFromPipe(t *testing.T) {
	st := newStore(t)

	// Keys in the environment, in a flag or in a file in the working directory reach no ring.
	t.Setenv("KMS_KEK", marked())
	t.Setenv("KMS_KEYS", marked())
	t.Chdir(st.dir)
	if err := os.WriteFile("keys.txt", []byte(marked()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := start(t, st, bytes.NewBufferString(kms.EndMarker+"\n"), map[string]string{"KMS_KEK": marked(), "KMS_KEYS": marked()})
	status, _ := r.ctl(t, kms.CtlRequest{Cmd: "status"})
	if len(status.Clusters) != 0 {
		t.Fatalf("a key reached the ring without the pipe: %+v", status.Clusters)
	}
	r.stop()

	// A flag that would name a key or a key file does not exist.
	var out syncBuf
	for _, flag := range []string{"--key", "--keys", "--keys-file", "--kek", "--kek-file"} {
		if code := execute(context.Background(), []string{"serve", flag, "x"}, bytes.NewBufferString(kms.EndMarker+"\n"), &out, st.getenv(nil)); code == 0 {
			t.Fatalf("serve took %s", flag)
		}
	}

	// A stream that carries a key reaches the ring, and one without the end marker does not start the service.
	st.put(t, "poc-kms/dev-cp-kek/"+id1, marked())
	r = start(t, st, st.pipeRead(t, "poc-kms/dev-cp-kek/"+id1), nil)
	status, _ = r.ctl(t, kms.CtlRequest{Cmd: "status"})
	if status.Clusters["dev-cp"].KeyID != id1 || status.Clusters["dev-cp"].State != "active" {
		t.Fatalf("status: %+v", status.Clusters)
	}
	r.stop()

	var short syncBuf
	code := execute(context.Background(), []string{"serve", "--socket", filepath.Join(st.dir, "x.sock")}, bytes.NewBufferString(marked()+"\n"), &short, st.getenv(nil))
	if code == 0 || !strings.Contains(short.String(), kms.EndMarker) || strings.Contains(short.String(), markedKey) {
		t.Fatalf("a stream with no end marker: code %d, %s", code, short.String())
	}
	if _, err := os.Stat(filepath.Join(st.dir, "x.sock")); err == nil {
		t.Fatal("the control socket opened for a truncated stream")
	}
}

// forms returns every form in which key bytes could reach a log: raw, hex and the base64 forms.
func forms(raw []byte) []string {
	return []string{
		string(raw), hex.EncodeToString(raw), base64.StdEncoding.EncodeToString(raw), base64.RawStdEncoding.EncodeToString(raw),
		base64.URLEncoding.EncodeToString(raw), base64.RawURLEncoding.EncodeToString(raw),
	}
}

func TestKmsdNeverLogsKeyBytes(t *testing.T) {
	st := newStore(t)
	st.put(t, "poc-kms/dev-cp-kek/"+id1, marked())
	r := startProc(t, st, st.pipeRead(t, "poc-kms/dev-cp-kek/"+id1))

	var answers []string
	ask := func(req kms.CtlRequest) kms.CtlResponse {
		resp, text := r.ctl(t, req)
		answers = append(answers, text)
		return resp
	}
	ask(kms.CtlRequest{Cmd: "status"})
	if resp := ask(kms.CtlRequest{Cmd: "create-kek", Cluster: "dev-cell-1"}); !resp.OK {
		t.Fatalf("create-kek: %+v", resp)
	}
	ask(kms.CtlRequest{Cmd: "create-kek", Cluster: "dev-cp"})
	time.Sleep(1100 * time.Millisecond)
	next := ask(kms.CtlRequest{Cmd: "new-kek", Cluster: "dev-cp"})
	if !next.OK {
		t.Fatalf("new-kek: %+v", next)
	}
	ask(kms.CtlRequest{Cmd: "promote", Cluster: "dev-cp", KeyID: next.KeyID})
	ask(kms.CtlRequest{Cmd: "retire", Cluster: "dev-cp", KeyID: id1})
	ask(kms.CtlRequest{Cmd: "retire", Cluster: "dev-cp", KeyID: id1})
	ask(kms.CtlRequest{Cmd: "promote", Cluster: "dev-cp", KeyID: "20990101T000000Z"})
	ask(kms.CtlRequest{Cmd: "bind", Cluster: "dev-cp", CA: marked()})

	// A write command that fails after it read the key, and that prints it to standard error.
	if err := os.WriteFile(filepath.Join(st.dir, "fail-write"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond)
	failed := ask(kms.CtlRequest{Cmd: "new-kek", Cluster: "dev-cp"})
	if failed.OK || !strings.Contains(failed.Error, "exit status 3") {
		t.Fatalf("a failed write: %+v", failed)
	}
	r.stop()

	var checks [][]string
	checks = append(checks, forms([]byte(markedKey)))
	for _, line := range strings.Split(st.all(t), "\n") {
		parts := strings.Split(line, ":")
		if len(parts) == 4 {
			if raw, err := base64.StdEncoding.DecodeString(parts[3]); err == nil {
				checks = append(checks, forms(raw))
			}
		}
		if len(parts) == 3 && parts[0] == kms.TLSPrefix {
			checks = append(checks, []string{parts[2]})
		}
	}
	if len(checks) < 4 {
		t.Fatalf("the test found %d keys in the store, want 4 or more", len(checks))
	}
	haystacks := map[string]string{"log": r.out.String(), "answers": strings.Join(answers, "\n")}
	for name, hay := range haystacks {
		for _, key := range checks {
			for _, f := range key {
				if f != "" && strings.Contains(hay, f) {
					t.Errorf("the %s holds key bytes: %.12q...", name, f)
				}
			}
		}
		if strings.Contains(hay, "BEGIN PRIVATE") || strings.Contains(hay, "KMS-KEK:") || strings.Contains(hay, "KMS-TLS:") {
			t.Errorf("the %s holds a key line", name)
		}
	}
	if !strings.Contains(r.out.String(), `"serving"`) {
		t.Fatalf("the log has no serving line: %s", r.out.String())
	}
}

func TestKmsdCtlPrintsPublicAnswer(t *testing.T) {
	st := newStore(t)
	r := start(t, st, bytes.NewBufferString(kms.EndMarker+"\n"), nil)
	var out syncBuf
	if code := execute(context.Background(), []string{"ctl", "status", "--socket", r.socket, "--clusters", "dev-cp"}, nil, &out, st.getenv(nil)); code != 0 {
		t.Fatalf("code %d: %s", code, out.String())
	}
	var resp kms.CtlResponse
	if err := json.Unmarshal([]byte(strings.TrimSpace(out.String())), &resp); err != nil || resp.Clusters["dev-cp"].State != "no_kek" {
		t.Fatalf("%v: %s", err, out.String())
	}
	out = syncBuf{}
	if code := execute(context.Background(), []string{"ctl", "retire", "--socket", r.socket, "--cluster", "dev-cp", "--key-id", id1}, nil, &out, st.getenv(nil)); code == 0 {
		t.Fatal("retire of an unknown key succeeded")
	}
	if code := execute(context.Background(), []string{"ctl", "status", "--socket", filepath.Join(st.dir, "none.sock")}, nil, &out, st.getenv(nil)); code == 0 {
		t.Fatal("ctl with no kmsd succeeded")
	}
}
