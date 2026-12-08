package hostsvc

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const scriptMarker = "MARKED-SECRET-VALUE-0123456789"

const fakeKubectl = `#!/bin/bash
echo "kubectl $*" >>"$FAKE/argv"
shift
case "$1 $2" in
  "get secrets")
    [[ ! -e "$FAKE/listfail" ]] || { echo "The connection to the server was refused" >&2; exit 1; }
    cat "$FAKE/list" ;;
  "get secret")
    name="$5"
    if [[ "$7" == name ]]; then
      if [[ -e "$FAKE/gone-$name" ]]; then echo "Error from server (NotFound): secrets \"$name\" not found" >&2; exit 1; fi
      if [[ -e "$FAKE/getfail-$name" ]]; then echo "Unable to connect to the server" >&2; exit 1; fi
      exit 0
    fi
    [[ ! -e "$FAKE/gone-$name" && ! -e "$FAKE/getfail-$name" ]] || exit 1
    printf '{"metadata":{"name":"%s"},"data":{"k":"%s"}}' "$name" "` + scriptMarker + `" ;;
  "replace -f")
    in="$(cat)"
    name="$(printf '%s' "$in" | sed 's/.*"name":"\([^"]*\)".*/\1/')"
    [[ ! -e "$FAKE/warnfirst" ]] || echo "Warning: ValidatingAdmissionPolicy 'warn-only-policy' with binding 'w' denied request: warn" >&2
    if [[ -e "$FAKE/conflict-$name" ]]; then
      rm "$FAKE/conflict-$name"
      echo 'Error from server (Conflict): Operation cannot be fulfilled on secrets "'$name'": the object has been modified' >&2
      exit 1
    fi
    if [[ -e "$FAKE/conflict-then-getfail-$name" ]]; then
      rm "$FAKE/conflict-then-getfail-$name"; : >"$FAKE/getfail-$name"
      echo 'Error from server (Conflict): the object has been modified' >&2
      exit 1
    fi
    [[ "$in" != *"` + scriptMarker + `"* ]] || echo "replace $name with a value" >>"$FAKE/calls"
    if [[ -e "$FAKE/refuse-$name" ]]; then
      echo "Error from server (Forbidden): error when replacing \"STDIN\": secrets \"$name\" is forbidden: ValidatingAdmissionPolicy 'argocd-secrets-allowed' with binding 'b' denied request: the Secret was not found in the list" >&2
      exit 1
    fi ;;
  *)
    echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

const fakeCrictl = `#!/bin/bash
echo "crictl $*" >>"$FAKE/argv"
case "$1" in
  ps) if [[ "$*" == *'^etcd$'* ]]; then echo etcd1; else echo abc123; fi ;;
  exec)
    if [[ "$2" == etcd1 ]]; then
      [[ ! -e "$FAKE/etcdfail" ]] || { echo "etcd container is not running" >&2; exit 1; }
      cat "$FAKE/etcd.json"
      exit 0
    fi
    if [[ "$2" == -i ]]; then
      in="$(cat)"
      [[ "$in" != *"` + scriptMarker + `"* ]] || echo "scan stdin had a value" >>"$FAKE/calls"
    fi
    cat "$FAKE/scan.json" ;;
  *) echo "unexpected crictl call: $*" >&2; exit 2 ;;
esac
`

// dashService returns a Service whose node commands run the real script text under dash, with a fake kubectl and crictl.
func dashService(t *testing.T) (*Service, string) {
	t.Helper()
	// The node shell is dash 0.5.12 or newer, which has set -o pipefail. An older dash (the one of macOS) does not, so the test
	// falls back to bash in POSIX mode, which runs the same script text.
	interp := []string{"bash", "--posix"}
	for _, c := range []string{"dash", "/bin/dash"} {
		if p, err := exec.LookPath(c); err == nil && exec.Command(p, "-c", "set -o pipefail").Run() == nil {
			interp = []string{p}
			break
		}
	}
	if _, err := exec.LookPath(interp[0]); err != nil {
		t.Skip("neither dash nor bash is installed")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "bin")
	if err := os.Mkdir(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"kubectl": fakeKubectl, "crictl": fakeCrictl} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	put("list", "ns1 a\nns2 b\n")
	put("etcd.json", `{"kvs":[{"value":"`+scriptMarker+`"}]}`)
	put("scan.json", `{"by_key_id":{"20261201T000000Z":2,"20260101T000000Z":1},"plain":0,"other":0}`+"\n")
	s, _, _, _, _ := newEncService(t)
	s.Docker = func(ctx context.Context, args ...string) ([]byte, error) {
		if len(args) >= 8 && args[0] == "exec" && args[2] == "timeout" && args[3] == "-k" {
			args = append([]string{args[0], args[1]}, args[6:]...)
		}
		if len(args) < 5 || args[0] != "exec" || args[2] != "sh" {
			t.Fatalf("unexpected docker call %v", args)
		}
		cmd := exec.CommandContext(ctx, interp[0], append(interp[1:], "-c", args[4])...)
		cmd.Env = []string{"PATH=" + bin + ":/usr/bin:/bin", "FAKE=" + dir}
		return cmd.CombinedOutput()
	}
	s.NodeTimeout = 20 * time.Second
	return s, dir
}

func flag(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertNoValueOutside(t *testing.T, dir string) {
	t.Helper()
	argv, _ := os.ReadFile(filepath.Join(dir, "argv"))
	if strings.Contains(string(argv), scriptMarker) {
		t.Fatalf("a value reached an argument list:\n%s", argv)
	}
	if len(argv) == 0 {
		t.Fatal("the fake tools were not called")
	}
	err := filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Base(p) == "etcd.json" || filepath.Dir(p) == filepath.Join(dir, "bin") {
			return err
		}
		b, _ := os.ReadFile(p)
		if strings.Contains(string(b), scriptMarker) {
			t.Errorf("file %s holds a value", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRewriteScriptUnderDash(t *testing.T) {
	t.Parallel()
	t.Run("rewrites each Secret through a pipe", func(t *testing.T) {
		s, dir := dashService(t)
		if err := s.Rewrite(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		if strings.Count(string(calls), "with a value") != 2 {
			t.Fatalf("replace calls:\n%s", calls)
		}
		assertNoValueOutside(t, dir)
	})
	t.Run("a refusal names the Secret and the policy, even with not found in the text", func(t *testing.T) {
		s, dir := dashService(t)
		flag(t, dir, "refuse-b")
		err := s.Rewrite(context.Background(), "dev-cell-1")
		if err == nil || !strings.Contains(err.Error(), "ns2/b") || !strings.Contains(err.Error(), "argocd-secrets-allowed") {
			t.Fatalf("err = %v", err)
		}
		assertNoValueOutside(t, dir)
	})
	t.Run("a warning before a refusal does not name the warning policy", func(t *testing.T) {
		s, dir := dashService(t)
		flag(t, dir, "warnfirst")
		flag(t, dir, "refuse-b")
		err := s.Rewrite(context.Background(), "dev-cell-1")
		if err == nil || !strings.Contains(err.Error(), "ns2/b") || !strings.Contains(err.Error(), "argocd-secrets-allowed") || strings.Contains(err.Error(), "warn-only-policy") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a warning before a conflict still retries", func(t *testing.T) {
		s, dir := dashService(t)
		flag(t, dir, "warnfirst")
		flag(t, dir, "conflict-a")
		if err := s.Rewrite(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("a failed get after a conflict is a refusal", func(t *testing.T) {
		s, dir := dashService(t)
		flag(t, dir, "conflict-then-getfail-a")
		err := s.Rewrite(context.Background(), "dev-cell-1")
		if err == nil || !strings.Contains(err.Error(), "ns1/a") || !strings.Contains(err.Error(), "get failed") {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a failed list fails the rewrite", func(t *testing.T) {
		s, dir := dashService(t)
		flag(t, dir, "listfail")
		if err := s.Rewrite(context.Background(), "dev-cell-1"); err == nil {
			t.Fatal("a failed list reports a rewrite")
		}
	})
	t.Run("a Secret that is gone is skipped, another get error is a refusal", func(t *testing.T) {
		s, dir := dashService(t)
		flag(t, dir, "gone-a")
		if err := s.Rewrite(context.Background(), "dev-cell-1"); err != nil {
			t.Fatal(err)
		}
		flag(t, dir, "getfail-b")
		err := s.Rewrite(context.Background(), "dev-cell-1")
		if err == nil || !strings.Contains(err.Error(), "ns2/b") || !strings.Contains(err.Error(), "get failed") {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestScanScriptsUnderDash(t *testing.T) {
	t.Parallel()
	t.Run("count pipes the etcd values inside the node", func(t *testing.T) {
		s, dir := dashService(t)
		n, err := s.CountKeyID(context.Background(), "dev-cell-1", "20260101T000000Z")
		if err != nil || n != 1 {
			t.Fatalf("count %d, %v", n, err)
		}
		calls, _ := os.ReadFile(filepath.Join(dir, "calls"))
		if !strings.Contains(string(calls), "scan stdin had a value") {
			t.Fatal("the value did not reach the scan through stdin")
		}
		assertNoValueOutside(t, dir)
		argv, _ := os.ReadFile(filepath.Join(dir, "argv"))
		if strings.Contains(string(argv), "kubectl") || !strings.Contains(string(argv), "crictl exec etcd1 etcdctl --endpoints=https://127.0.0.1:2379") {
			t.Fatalf("the scan needs the API server, or etcdctl does not run in the etcd container:\n%s", argv)
		}
	})
	t.Run("a failed etcdctl fails the scan", func(t *testing.T) {
		s, dir := dashService(t)
		flag(t, dir, "etcdfail")
		if _, err := s.CountKeyID(context.Background(), "dev-cell-1", "20260101T000000Z"); err == nil {
			t.Fatal("the scan passed with no etcd answer")
		}
	})
	t.Run("a value that no key_id holds stops the count", func(t *testing.T) {
		s, dir := dashService(t)
		if err := os.WriteFile(filepath.Join(dir, "scan.json"), []byte(`{"by_key_id":{"unknown":1},"plain":0,"other":0}`+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := s.CountKeyID(context.Background(), "dev-cell-1", "20260101T000000Z"); err == nil {
			t.Fatal("a count passed over a value with no key_id")
		}
	})
}
