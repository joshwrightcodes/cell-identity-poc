package mgmt

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// backupFiles returns the names in the data directory of the rig, sorted.
func (r *rig) backupFiles() []string {
	r.t.Helper()
	ents, err := os.ReadDir(r.dir)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

func TestBackupCopiesStateOnly(t *testing.T) {
	r, _ := boundRig(t, cell1, cell2)
	res, err := r.plane.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !BackupName("state.json", res.Name) || res.Bytes <= 0 {
		t.Fatalf("result %+v", res)
	}
	data, err := os.ReadFile(filepath.Join(r.dir, res.Name))
	if err != nil {
		t.Fatal(err)
	}
	if int64(len(data)) != res.Bytes {
		t.Fatalf("%d bytes on disk, %d in the result", len(data), res.Bytes)
	}
	live, err := os.ReadFile(filepath.Join(r.dir, "state.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bytes.TrimSpace(data), bytes.TrimSpace(live)) {
		t.Fatal("the backup is not the saved state")
	}
	if err := ValidateState(data); err != nil {
		t.Fatalf("the backup does not load: %v", err)
	}
	if fi, _ := os.Stat(filepath.Join(r.dir, res.Name)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
	// The copy holds no key: neither a key file nor the bytes of the signing key.
	key, err := os.ReadFile(filepath.Join(r.dir, "ed25519.key"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, bytes.TrimSpace(key)) {
		t.Fatal("the backup holds the signing key")
	}
	for _, n := range r.backupFiles() {
		if strings.HasPrefix(n, "ed25519") && n != "ed25519.key" {
			t.Fatalf("an extra key file %s", n)
		}
	}
	list, err := r.plane.Backups()
	if err != nil || len(list) != 1 || list[0] != res {
		t.Fatalf("list %+v, %v", list, err)
	}
	// A plane with no state path refuses.
	r.mod = func(c *Config) { c.StatePath = "" }
	r.restart(nil)
	if _, err := r.plane.Backup(t.Context()); ReasonOf(err) != ReasonBackupOff {
		t.Fatalf("no state path: %v", err)
	}
}

func TestBackupKeepsThree(t *testing.T) {
	r, _ := boundRig(t)
	var names []string
	for range 5 {
		r.clk.Advance(2 * time.Second)
		res, err := r.plane.Backup(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, res.Name)
	}
	// Two backups in the same millisecond take two names.
	r.clk.Advance(0)
	a, err := r.plane.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	b, err := r.plane.Backup(t.Context())
	if err != nil || a.Name == b.Name {
		t.Fatalf("same instant: %v %v %v", a.Name, b.Name, err)
	}
	list, err := r.plane.Backups()
	if err != nil || len(list) != BackupKeep {
		t.Fatalf("%d backups kept: %+v, %v", len(list), list, err)
	}
	want := []string{names[4], a.Name, b.Name}
	for i, w := range want {
		if list[i].Name != w {
			t.Fatalf("kept %v, want %v", list, want)
		}
	}
	for _, old := range names[:4] {
		if _, err := os.Stat(filepath.Join(r.dir, old)); err == nil {
			t.Fatalf("%s was kept", old)
		}
	}
	if _, err := os.Stat(filepath.Join(r.dir, "state.json")); err != nil {
		t.Fatal("the live state is gone")
	}
}

func TestBackupNoSpace(t *testing.T) {
	r, _ := boundRig(t)
	first, err := r.plane.Backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	old := freeBytes
	t.Cleanup(func() { freeBytes = old })
	size := uint64(first.Bytes)
	freeBytes = func(string) (uint64, error) { return 2*size - 1, nil }
	r.clk.Advance(time.Second)
	_, err = r.plane.Backup(t.Context())
	if reason, _ := reasonDetail(err); reason != ReasonNoSpace {
		t.Fatalf("below twice the size: %v", err)
	}
	if list, _ := r.plane.Backups(); len(list) != 1 {
		t.Fatalf("a refused backup left a file: %+v", list)
	}
	freeBytes = func(string) (uint64, error) { return 2 * size, nil }
	if _, err := r.plane.Backup(t.Context()); err != nil {
		t.Fatalf("at twice the size: %v", err)
	}
}
