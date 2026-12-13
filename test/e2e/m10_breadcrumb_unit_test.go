package e2e

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// m10GateFile returns the path of a breadcrumb under build/gate. POC_BUILD_ROOT names another build directory, as for the scripts.
func m10GateFile(name string) string {
	if root := os.Getenv("POC_BUILD_ROOT"); root != "" {
		return filepath.Join(root, "gate", name)
	}
	return filepath.FromSlash("../../build/gate/" + name)
}

// m10Mark appends a line to a breadcrumb of gate:m10:repair. The test writes it before the change that the repair has to undo.
// It reports whether it added the line: a test removes only a line that it added, because another test can own the same line.
func m10Mark(t *testing.T, name, line string) bool {
	t.Helper()
	path := m10GateFile(name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	known, _ := os.ReadFile(path)
	if slices.Contains(strings.Split(string(known), "\n"), line) {
		return false
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	_, werr := fmt.Fprintln(f, line)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		t.Fatalf("write the breadcrumb %s: %v", name, werr)
	}
	return true
}

// m10Unmark removes one line from a breadcrumb, and the file when no line is left. It reports an error and keeps the file when it fails.
func m10Unmark(t *testing.T, name, line string) {
	t.Helper()
	path := m10GateFile(name)
	known, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return
	}
	if err != nil {
		t.Errorf("read the breadcrumb %s: %v", name, err)
		return
	}
	var keep []string
	for _, l := range strings.Split(string(known), "\n") {
		if l != "" && l != line {
			keep = append(keep, l)
		}
	}
	if len(keep) == 0 {
		if err := os.Remove(path); err != nil {
			t.Errorf("remove the breadcrumb %s: %v", name, err)
		}
		return
	}
	if err := os.WriteFile(path, []byte(strings.Join(keep, "\n")+"\n"), 0o644); err != nil {
		t.Errorf("write the breadcrumb %s: %v", name, err)
	}
}

func TestM10MarkOwnership(t *testing.T) {
	t.Setenv("POC_BUILD_ROOT", t.TempDir())
	if !m10Mark(t, "m10-targets", "dev-cell-1") {
		t.Fatal("the first mark did not add the line")
	}
	if m10Mark(t, "m10-targets", "dev-cell-1") {
		t.Fatal("the second mark added the line again")
	}
	// The second owner added nothing, so its cleanup removes nothing.
	if added := m10Mark(t, "m10-targets", "dev-cell-1"); added {
		m10Unmark(t, "m10-targets", "dev-cell-1")
	}
	got, err := os.ReadFile(m10GateFile("m10-targets"))
	if err != nil || string(got) != "dev-cell-1\n" {
		t.Fatalf("the line of the first owner is gone: %q %v", got, err)
	}
	m10Unmark(t, "m10-targets", "dev-cell-1")
	if _, err := os.Stat(m10GateFile("m10-targets")); !os.IsNotExist(err) {
		t.Fatalf("the file stays after the owner removed its line: %v", err)
	}
}

func TestM10MarkSharedLine(t *testing.T) {
	t.Setenv("POC_BUILD_ROOT", t.TempDir())
	owner := m10Mark(t, "m11-mgmtkey", "mode=planned")
	other := m10Mark(t, "m11-mgmtkey", "mode=planned")
	if !owner || other {
		t.Fatalf("owner %v, other %v; want true and false", owner, other)
	}
	for _, added := range []bool{other, owner} {
		_, err := os.Stat(m10GateFile("m11-mgmtkey"))
		if err != nil {
			t.Fatalf("the file is gone before the owner ended: %v", err)
		}
		if added {
			m10Unmark(t, "m11-mgmtkey", "mode=planned")
		}
	}
	if _, err := os.Stat(m10GateFile("m11-mgmtkey")); !os.IsNotExist(err) {
		t.Fatalf("the file stays after the owner ended: %v", err)
	}
}
