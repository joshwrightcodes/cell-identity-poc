package atomicfile

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestWriteReplacesFileWithMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "f")
	for _, body := range []string{"one", "two"} {
		if err := Write(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(path)
		if err != nil || string(got) != body {
			t.Fatalf("read %q, %v; want %q", got, err, body)
		}
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, %v; want 0600", fi, err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("the directory holds %d files, want only the target", len(entries))
	}
}

func TestWriteTempFailsInMissingDirectory(t *testing.T) {
	if name, err := WriteTemp(filepath.Join(t.TempDir(), "none"), "p-", []byte("x"), 0o600); err == nil {
		t.Errorf("WriteTemp wrote %s in a directory that is absent", name)
	}
	if err := Write(filepath.Join(t.TempDir(), "none", "f"), []byte("x"), 0o600); err == nil {
		t.Error("Write succeeded in a directory that is absent")
	}
}

func TestRemoveStale(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 2, 4, 0, 0, 0, time.UTC)
	for name, age := range map[string]time.Duration{"x.restore-old": 2 * time.Hour, "x.restore-new": time.Minute, "other-old": 2 * time.Hour} {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("a"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, now.Add(-age), now.Add(-age)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Mkdir(filepath.Join(dir, "x.restore-dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if n := RemoveStale(dir, "x.restore-", now, time.Hour); n != 1 {
		t.Errorf("removed %d files, want 1", n)
	}
	for name, want := range map[string]bool{"x.restore-old": false, "x.restore-new": true, "other-old": true, "x.restore-dir": true} {
		if _, err := os.Stat(filepath.Join(dir, name)); (err == nil) != want {
			t.Errorf("%s present %v, want %v", name, err == nil, want)
		}
	}
}
