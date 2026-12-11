package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/gateway"
)

var restoreAt = time.Date(2026, 12, 2, 4, 0, 0, 0, time.UTC)

type storeDir struct {
	dir    string
	backup string
}

// newStoreDir makes a data directory with a live store that holds one record of the live file, a
// backup of an earlier store, and -wal and -shm files of the live store.
func newStoreDir(t *testing.T) *storeDir {
	t.Helper()
	ctx := context.Background()
	dir := t.TempDir()
	live := filepath.Join(dir, gateway.StoreFileName)
	st, err := gateway.Open(ctx, live, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	name, _, err := st.Backup(ctx, dir, restoreAt)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	for _, suf := range sideSuffixes {
		if err := os.WriteFile(live+suf, []byte("side"+suf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &storeDir{dir: dir, backup: name}
}

func read(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestRestoreStoreMovesLiveAside(t *testing.T) {
	d := newStoreDir(t)
	live := filepath.Join(d.dir, gateway.StoreFileName)
	liveBytes := read(t, live)
	res, err := restoreStore(context.Background(), d.dir, d.backup, restoreAt)
	if err != nil {
		t.Fatal(err)
	}
	aside := live + ".replaced-20261202T040000Z"
	if res.Replaced != aside || res.Restored != live {
		t.Fatalf("result %+v", res)
	}
	if !bytes.Equal(read(t, aside), liveBytes) {
		t.Fatal("the moved store differs from the live store")
	}
	for _, suf := range sideSuffixes {
		if got := read(t, aside+suf); string(got) != "side"+suf {
			t.Fatalf("moved %s holds %q", suf, got)
		}
		if _, err := os.Lstat(live + suf); !os.IsNotExist(err) {
			t.Fatalf("%s stays next to the restored store: %v", suf, err)
		}
	}
	if !bytes.Equal(read(t, live), read(t, filepath.Join(d.dir, d.backup))) {
		t.Fatal("the live store is not the backup")
	}
	if err := gateway.CheckBackup(context.Background(), live); err != nil {
		t.Fatalf("the restored store is not a marked copy: %v", err)
	}
	st, err := gateway.Open(context.Background(), live, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	if !st.Restoring() {
		t.Fatal("the restored store does not start restoring")
	}
	entries, _ := os.ReadDir(d.dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".restore-") {
			t.Fatalf("temporary file %s left", e.Name())
		}
	}
}

func TestRestoreStoreWithNoLiveStore(t *testing.T) {
	d := newStoreDir(t)
	for _, suf := range append([]string{""}, sideSuffixes...) {
		_ = os.Remove(filepath.Join(d.dir, gateway.StoreFileName+suf))
	}
	res, err := restoreStore(context.Background(), d.dir, d.backup, restoreAt)
	if err != nil || res.Replaced != "" {
		t.Fatalf("%+v, %v", res, err)
	}
}

func TestRestoreStoreRefusals(t *testing.T) {
	d := newStoreDir(t)
	live := filepath.Join(d.dir, gateway.StoreFileName)
	liveBytes := read(t, live)
	other := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(other, read(t, filepath.Join(d.dir, d.backup)), 0o600); err != nil {
		t.Fatal(err)
	}
	link := gateway.StoreFileName + gateway.BackupPrefix + "20261202T050000.000Z"
	if err := os.Symlink(other, filepath.Join(d.dir, link)); err != nil {
		t.Fatal(err)
	}
	notBackup := gateway.StoreFileName + gateway.BackupPrefix + "20261202T060000.000Z"
	if err := os.WriteFile(filepath.Join(d.dir, notBackup), liveBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	junk := gateway.StoreFileName + gateway.BackupPrefix + "20261202T070000.000Z"
	if err := os.WriteFile(filepath.Join(d.dir, junk), []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, from := range map[string]string{
		"traversal": "../" + d.backup, "absolute": filepath.Join(d.dir, d.backup), "live": gateway.StoreFileName,
		"wal": gateway.StoreFileName + "-wal", "empty": "", "symlink": link, "live_copy": notBackup, "junk": junk,
		"missing": gateway.StoreFileName + gateway.BackupPrefix + "20200101T000000.000Z",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := restoreStore(context.Background(), d.dir, from, restoreAt); err == nil {
				t.Fatal("restore did not fail")
			}
			if !bytes.Equal(read(t, live), liveBytes) {
				t.Fatal("a refused restore changed the live store")
			}
			if string(read(t, live+"-wal")) != "side-wal" {
				t.Fatal("a refused restore moved the -wal file")
			}
		})
	}
}

func TestRestoreStoreKeepsLiveWhenAsideExists(t *testing.T) {
	d := newStoreDir(t)
	live := filepath.Join(d.dir, gateway.StoreFileName)
	liveBytes := read(t, live)
	// The -shm target exists, so the move fails after the store and the -wal file moved.
	if err := os.WriteFile(live+".replaced-20261202T040000Z-shm", []byte("taken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := restoreStore(context.Background(), d.dir, d.backup, restoreAt); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v", err)
	}
	if !bytes.Equal(read(t, live), liveBytes) || string(read(t, live+"-wal")) != "side-wal" || string(read(t, live+"-shm")) != "side-shm" {
		t.Fatal("the live files are not back in place")
	}
	if _, err := os.Lstat(live + ".replaced-20261202T040000Z"); !os.IsNotExist(err) {
		t.Fatalf("the aside copy of the store stays: %v", err)
	}
	entries, _ := os.ReadDir(d.dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".restore-") {
			t.Fatalf("temporary file %s left", e.Name())
		}
	}
}

func TestRestoreCommand(t *testing.T) {
	d := newStoreDir(t)
	var out bytes.Buffer
	if code := restoreCommand(context.Background(), []string{"--dir", d.dir}, &out, func() time.Time { return restoreAt }); code != exitConfig {
		t.Fatalf("missing --from: exit %d", code)
	}
	out.Reset()
	if code := restoreCommand(context.Background(), []string{"--from", d.backup, "--dir", d.dir}, &out, func() time.Time { return restoreAt }); code != 0 {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	if !strings.Contains(out.String(), `"replaced"`) {
		t.Fatal(out.String())
	}
}

// TestRestoreStoreRemovesStaleCopies: a copy that a killed restore left more than an hour before now goes, and a newer copy stays.
func TestRestoreStoreRemovesStaleCopies(t *testing.T) {
	d := newStoreDir(t)
	stale, fresh := filepath.Join(d.dir, gateway.StoreFileName+".restore-111"), filepath.Join(d.dir, gateway.StoreFileName+".restore-222")
	for _, p := range []string{stale, fresh} {
		if err := os.WriteFile(p, []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for p, at := range map[string]time.Time{stale: restoreAt.Add(-2 * time.Hour), fresh: restoreAt.Add(-time.Minute)} {
		if err := os.Chtimes(p, at, at); err != nil {
			t.Fatal(err)
		}
	}
	res, err := restoreStore(context.Background(), d.dir, d.backup, restoreAt)
	if err != nil {
		t.Fatal(err)
	}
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
