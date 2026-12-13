package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// validState is the smallest state that the plane loads: it ends at its last revision.
func validState(t *testing.T, tag string) []byte {
	t.Helper()
	st := map[string]any{
		"version": 1, "seq": 1, "keySHA256": tag,
		"last":    map[string]any{"epoch": 1, "counter": 1},
		"history": []any{map[string]any{"revision": map[string]any{"epoch": 1, "counter": 1}, "bundle": map[string]any{"spec": "e30=", "records": map[string]any{}}}},
	}
	b, err := json.Marshal(st)
	must(t, err)
	return b
}

const backupName = "state.json.backup-20261202T031500.000Z"

type restoreDir struct {
	dir                  string
	live, backup, keyOne []byte
}

func newRestoreDir(t *testing.T) *restoreDir {
	t.Helper()
	d := &restoreDir{dir: t.TempDir(), live: validState(t, "live"), backup: validState(t, "backup"), keyOne: []byte("signing key bytes\n")}
	must(t, os.WriteFile(filepath.Join(d.dir, "state.json"), d.live, 0o600))
	must(t, os.WriteFile(filepath.Join(d.dir, backupName), d.backup, 0o600))
	must(t, os.WriteFile(filepath.Join(d.dir, "ed25519.key"), d.keyOne, 0o600))
	must(t, os.WriteFile(filepath.Join(d.dir, "ed25519.next.key"), []byte("staged"), 0o600))
	return d
}

var restoreAt = time.Date(2026, 12, 2, 4, 0, 0, 0, time.UTC)

func TestRestoreStateMovesLiveAside(t *testing.T) {
	d := newRestoreDir(t)
	res, err := restoreState(d.dir, backupName, restoreAt)
	must(t, err)
	aside := filepath.Join(d.dir, "state.json.replaced-20261202T040000Z")
	if res.Replaced != aside {
		t.Fatalf("result %+v", res)
	}
	got, err := os.ReadFile(filepath.Join(d.dir, "state.json"))
	must(t, err)
	if !bytes.Equal(got, d.backup) {
		t.Fatal("the live state is not the backup")
	}
	moved, err := os.ReadFile(aside)
	must(t, err)
	if !bytes.Equal(moved, d.live) {
		t.Fatal("the old live state is not kept")
	}
	if kept, err := os.ReadFile(filepath.Join(d.dir, backupName)); err != nil || !bytes.Equal(kept, d.backup) {
		t.Fatalf("the backup changed: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(d.dir, "state.json")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// A second restore in the same second does not overwrite the moved state.
	if _, err := restoreState(d.dir, backupName, restoreAt); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("second restore in one second: %v", err)
	}
	if moved, _ := os.ReadFile(aside); !bytes.Equal(moved, d.live) {
		t.Fatal("a refused restore changed the moved state")
	}
	// With no live state the restore only copies.
	d2 := newRestoreDir(t)
	must(t, os.Remove(filepath.Join(d2.dir, "state.json")))
	res, err = restoreState(d2.dir, backupName, restoreAt)
	if err != nil || res.Replaced != "" {
		t.Fatalf("restore with no live state: %+v, %v", res, err)
	}
}

func TestRestoreStateLeavesKeys(t *testing.T) {
	d := newRestoreDir(t)
	before := map[string]os.FileInfo{}
	for _, n := range []string{"ed25519.key", "ed25519.next.key"} {
		fi, err := os.Stat(filepath.Join(d.dir, n))
		must(t, err)
		before[n] = fi
	}
	_, err := restoreState(d.dir, backupName, restoreAt)
	must(t, err)
	for n, fi := range before {
		now, err := os.Stat(filepath.Join(d.dir, n))
		must(t, err)
		b, err := os.ReadFile(filepath.Join(d.dir, n))
		must(t, err)
		if !now.ModTime().Equal(fi.ModTime()) || now.Size() != fi.Size() || len(b) == 0 {
			t.Fatalf("%s changed", n)
		}
	}
	if k, _ := os.ReadFile(filepath.Join(d.dir, "ed25519.key")); !bytes.Equal(k, d.keyOne) {
		t.Fatal("the signing key changed")
	}
	// No file other than the state files appeared.
	ents, err := os.ReadDir(d.dir)
	must(t, err)
	var names []string
	for _, e := range ents {
		names = append(names, e.Name())
	}
	want := []string{"ed25519.key", "ed25519.next.key", "state.json", backupName, "state.json.replaced-20261202T040000Z"}
	if strings.Join(names, ",") != strings.Join(want, ",") {
		t.Fatalf("files %v, want %v", names, want)
	}
}

func TestRestoreStateRefusals(t *testing.T) {
	d := newRestoreDir(t)
	must(t, os.WriteFile(filepath.Join(d.dir, "state.json.backup-20261202T031600.000Z"), []byte("not a state"), 0o600))
	must(t, os.WriteFile(filepath.Join(d.dir, "state.json.backup-20261202T031700.000Z"), []byte(`{"version":9}`), 0o600))
	must(t, os.Symlink(filepath.Join(d.dir, "state.json"), filepath.Join(d.dir, "state.json.backup-20261202T031800.000Z")))
	for name, from := range map[string]string{
		"empty": "", "traversal": "../state.json", "key": "ed25519.key", "live": "state.json", "replaced": "state.json.replaced-1",
		"slash": "sub/" + backupName, "missing": "state.json.backup-20261202T039999.000Z",
		"garbage": "state.json.backup-20261202T031600.000Z", "version": "state.json.backup-20261202T031700.000Z",
		"symlink": "state.json.backup-20261202T031800.000Z",
	} {
		if _, err := restoreState(d.dir, from, restoreAt); err == nil {
			t.Errorf("%s: restore of %q succeeded", name, from)
		}
	}
	if live, _ := os.ReadFile(filepath.Join(d.dir, "state.json")); !bytes.Equal(live, d.live) {
		t.Fatal("a refused restore changed the live state")
	}
	if _, err := restoreState(filepath.Join(d.dir, "absent"), backupName, restoreAt); err == nil {
		t.Fatal("a missing directory")
	}
}

func TestRestoreStateCommand(t *testing.T) {
	d := newRestoreDir(t)
	var out bytes.Buffer
	if code := restoreCommand([]string{"--from", backupName, "--dir", d.dir}, &out, func() time.Time { return restoreAt }); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	m := jsonLine(t, out.String())
	if m["replaced"] == nil || m["restored"] == nil {
		t.Fatalf("answer %v", m)
	}
	for name, args := range map[string][]string{"no_from": {"--dir", d.dir}, "bad_flag": {"--nope"}, "extra": {"--from", backupName, "x"}} {
		out.Reset()
		if code := restoreCommand(args, &out, time.Now); code != 2 {
			t.Errorf("%s: exit %d", name, code)
		}
	}
	out.Reset()
	if code := execute(t.Context(), []string{"restore-state", "--from", "x", "--dir", d.dir}, &out, newFixture(t).deps()); code != 1 {
		t.Errorf("a bad name: exit %d %s", code, out.String())
	}
}

// A copy that cannot be written leaves the live state in place.
func TestRestoreStateFailedCopyKeepsLive(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a read-only directory")
	}
	d := newRestoreDir(t)
	must(t, os.Chmod(d.dir, 0o500))
	t.Cleanup(func() { _ = os.Chmod(d.dir, 0o700) })
	if _, err := restoreState(d.dir, backupName, restoreAt); err == nil {
		t.Fatal("the restore succeeded in a read-only directory")
	}
	live, err := os.ReadFile(filepath.Join(d.dir, "state.json"))
	if err != nil || !bytes.Equal(live, d.live) {
		t.Fatalf("the live state changed: %v", err)
	}
	must(t, os.Chmod(d.dir, 0o700))
	ents, err := os.ReadDir(d.dir)
	must(t, err)
	for _, e := range ents {
		if strings.Contains(e.Name(), "replaced") || strings.Contains(e.Name(), "restore-") {
			t.Fatalf("a file %s is left", e.Name())
		}
	}
}

// TestRestoreStateRemovesStaleCopies: a copy that a killed restore left more than an hour before now goes, and a newer copy stays.
func TestRestoreStateRemovesStaleCopies(t *testing.T) {
	d := newRestoreDir(t)
	stale, fresh := filepath.Join(d.dir, "state.json.restore-111"), filepath.Join(d.dir, "state.json.restore-222")
	for _, p := range []string{stale, fresh} {
		must(t, os.WriteFile(p, []byte("half"), 0o600))
	}
	must(t, os.Chtimes(stale, restoreAt.Add(-2*time.Hour), restoreAt.Add(-2*time.Hour)))
	must(t, os.Chtimes(fresh, restoreAt.Add(-time.Minute), restoreAt.Add(-time.Minute)))
	res, err := restoreState(d.dir, backupName, restoreAt)
	must(t, err)
	if res.RemovedCopies != 1 {
		t.Errorf("RemovedCopies = %d, want 1", res.RemovedCopies)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("the stale copy stays: %v", err)
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("the newer copy is gone: %v", err)
	}
}
