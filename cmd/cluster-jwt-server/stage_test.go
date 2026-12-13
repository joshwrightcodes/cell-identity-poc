package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const stageMarker = "SECRET-MARKER-9f3a"

func stageUpstream(t *testing.T, ordinals ...string) string {
	t.Helper()
	dir := t.TempDir()
	put := func(name, body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("root-cert", "ROOT")
	for _, o := range ordinals {
		put("intermediate-key-"+o, "KEY"+o)
		put("intermediate-cert-"+o, "CERT"+o)
	}
	return dir
}

func stageDatastore(t *testing.T, pw string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "password"), []byte(pw), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func runStageCmd(t *testing.T, args ...string) (int, string) {
	t.Helper()
	var out bytes.Buffer
	code := stage(args, &out)
	return code, out.String()
}

func readFile(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestStageOwnOrdinal(t *testing.T) {
	up, to := stageUpstream(t, "0", "1"), t.TempDir()
	code, out := runStageCmd(t, "--pod", "spire-server-1", "--upstream", up, "--to", to)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	for name, want := range map[string]string{stagedKey: "KEY1", stagedCert: "CERT1", stagedRoot: "ROOT"} {
		if got := readFile(t, to, name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	for name, mode := range map[string]os.FileMode{stagedKey: 0o400, stagedCert: 0o444, stagedRoot: 0o444} {
		fi, err := os.Stat(filepath.Join(to, name))
		if err != nil || fi.Mode().Perm() != mode {
			t.Errorf("%s mode = %v, %v; want %v", name, fi.Mode().Perm(), err, mode)
		}
	}
	entries, _ := os.ReadDir(to)
	if len(entries) != 3 {
		t.Errorf("target holds %d entries, want 3", len(entries))
	}
	for _, e := range entries {
		if strings.Contains(readFile(t, to, e.Name()), "KEY0") || strings.Contains(readFile(t, to, e.Name()), "CERT0") {
			t.Errorf("%s holds the pair of ordinal 0", e.Name())
		}
	}
}

func TestStageRefusesBadPodName(t *testing.T) {
	up := stageUpstream(t, "0", "1")
	for _, pod := range []string{"", "spire-server", "spire-server-", "spire-server-x", "spire-server--1", "-1", "evil-1", "spire-server-01", "spire-server-+1", "spire-server-1x", "spire-server-99999999999999999999", "7"} {
		to := t.TempDir()
		code, _ := runStageCmd(t, "--pod", pod, "--upstream", up, "--to", to)
		if code != exitConfig {
			t.Errorf("pod %q: exit %d, want %d", pod, code, exitConfig)
		}
		if entries, _ := os.ReadDir(to); len(entries) != 0 {
			t.Errorf("pod %q: wrote files", pod)
		}
	}
}

func TestStageMissingPair(t *testing.T) {
	up, to := stageUpstream(t, "0"), t.TempDir()
	code, out := runStageCmd(t, "--pod", "spire-server-1", "--upstream", up, "--to", to)
	if code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(out, "intermediate-key-1") {
		t.Errorf("error does not name the file: %s", out)
	}
	if entries, _ := os.ReadDir(to); len(entries) != 0 {
		t.Error("a missing pair left staged files")
	}
}

func TestStagePgpassMode0600(t *testing.T) {
	up, ds, to := stageUpstream(t, "0"), stageDatastore(t, "pw\n"), t.TempDir()
	code, out := runStageCmd(t, "--pod", "spire-server-0", "--upstream", up, "--datastore", ds, "--to", to)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	fi, err := os.Stat(filepath.Join(to, stagedPgpass))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("pgpass mode = %v, want 0600", fi.Mode().Perm())
	}
	want := "spire-datastore.spire-system.svc.cluster.local:5432:spire:spire:pw\n"
	if got := readFile(t, to, stagedPgpass); got != want {
		t.Errorf("pgpass = %q, want %q", got, want)
	}
}

func TestStagePgpassEscapes(t *testing.T) {
	up, ds, to := stageUpstream(t, "0"), stageDatastore(t, `a:b\c`), t.TempDir()
	code, out := runStageCmd(t, "--pod", "spire-server-0", "--upstream", up, "--datastore", ds, "--to", to,
		"--db-host", "h", "--db-port", "6543", "--db-name", "d:b", "--db-user", "u")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	want := `h:6543:d\:b:u:a\:b\\c` + "\n"
	if got := readFile(t, to, stagedPgpass); got != want {
		t.Errorf("pgpass = %q, want %q", got, want)
	}
}

func TestStageErrorsCarryNoSecret(t *testing.T) {
	cases := map[string]func(t *testing.T) []string{
		"empty root": func(t *testing.T) []string {
			up := stageUpstream(t, "0")
			_ = os.WriteFile(filepath.Join(up, "root-cert"), nil, 0o600)
			return []string{"--upstream", up, "--to", t.TempDir()}
		},
		"multi-line password": func(t *testing.T) []string {
			return []string{"--upstream", stageUpstream(t, "0"), "--datastore", stageDatastore(t, stageMarker+"\n"+stageMarker),
				"--to", t.TempDir()}
		},
		"unwritable target": func(t *testing.T) []string {
			up := stageUpstream(t, "0")
			f := filepath.Join(t.TempDir(), "file")
			_ = os.WriteFile(f, nil, 0o600)
			return []string{"--upstream", up, "--datastore", stageDatastore(t, stageMarker), "--to", f}
		},
		"pgpass rename fails": func(t *testing.T) []string {
			to := t.TempDir()
			blockFinal(t, to, stagedPgpass)
			return []string{"--upstream", stageUpstream(t, "0"), "--datastore", stageDatastore(t, stageMarker), "--to", to}
		},
		"missing datastore password": func(t *testing.T) []string {
			return []string{"--upstream", stageUpstream(t, "0"), "--datastore", t.TempDir(), "--to", t.TempDir()}
		},
	}
	for name, mk := range cases {
		t.Run(name, func(t *testing.T) {
			args := append([]string{"--pod", "spire-server-0"}, mk(t)...)
			code, out := runStageCmd(t, args...)
			if code == 0 {
				t.Fatal("want a failure")
			}
			if strings.Contains(out, stageMarker) {
				t.Errorf("the output carries the marker")
			}
		})
	}
}

func TestStageWithoutDatastore(t *testing.T) {
	up, to := stageUpstream(t, "0"), t.TempDir()
	code, out := runStageCmd(t, "--pod", "spire-server-0", "--upstream", up, "--to", to)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(to, stagedPgpass)); !os.IsNotExist(err) {
		t.Errorf("pgpass exists without --datastore: %v", err)
	}
}

func blockFinal(t *testing.T, dir, name string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, name, "keep"), 0o755); err != nil {
		t.Fatal(err)
	}
}

func assertNoTemp(t *testing.T, dir string) {
	t.Helper()
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("temporary file %s left in the target", e.Name())
		}
	}
}

func TestStageRenameFailureLeavesNoTemp(t *testing.T) {
	for _, name := range []string{stagedKey, stagedPgpass} {
		t.Run(name, func(t *testing.T) {
			to := t.TempDir()
			blockFinal(t, to, name)
			code, _ := runStageCmd(t, "--pod", "spire-server-0", "--upstream", stageUpstream(t, "0"),
				"--datastore", stageDatastore(t, "pw"), "--to", to)
			if code != 1 {
				t.Fatalf("exit %d, want 1", code)
			}
			assertNoTemp(t, to)
			if fi, err := os.Stat(filepath.Join(to, name)); err != nil || !fi.IsDir() {
				t.Errorf("the final name changed: %v", err)
			}
		})
	}
}

func TestStageReplacesExistingFilesAndSymlinks(t *testing.T) {
	to, outside := t.TempDir(), filepath.Join(t.TempDir(), "outside")
	_ = os.WriteFile(outside, []byte("UNTOUCHED"), 0o600)
	_ = os.WriteFile(filepath.Join(to, stagedCert), []byte("OLD"), 0o644)
	if err := os.Symlink(outside, filepath.Join(to, stagedKey)); err != nil {
		t.Fatal(err)
	}
	code, out := runStageCmd(t, "--pod", "spire-server-1", "--upstream", stageUpstream(t, "1"), "--to", to)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if got := readFile(t, to, stagedCert); got != "CERT1" {
		t.Errorf("cert = %q", got)
	}
	if got := readFile(t, to, stagedKey); got != "KEY1" {
		t.Errorf("key = %q", got)
	}
	if b, _ := os.ReadFile(outside); string(b) != "UNTOUCHED" {
		t.Error("the symlink target was written")
	}
	assertNoTemp(t, to)
}

func TestStageWithoutDatastoreRemovesStalePgpass(t *testing.T) {
	to := t.TempDir()
	_ = os.WriteFile(filepath.Join(to, stagedPgpass), []byte("old"), 0o600)
	code, out := runStageCmd(t, "--pod", "spire-server-0", "--upstream", stageUpstream(t, "0"), "--to", to)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
	if _, err := os.Stat(filepath.Join(to, stagedPgpass)); !os.IsNotExist(err) {
		t.Errorf("stale pgpass remains: %v", err)
	}
}

func TestStagePodPrefix(t *testing.T) {
	to := t.TempDir()
	code, out := runStageCmd(t, "--pod", "other-0", "--pod-prefix", "other", "--upstream", stageUpstream(t, "0"), "--to", to)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}
}
