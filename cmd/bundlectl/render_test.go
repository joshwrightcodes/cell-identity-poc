package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRenderWritesAndGates(t *testing.T) {
	root := "../.."
	dir := t.TempDir()
	fixture := filepath.Join(root, "config/testdata/reference/facts.json")
	run := func(extra ...string) (int, string) {
		var out bytes.Buffer
		args := append([]string{"render", "--target", "dev-cp", "--root", root, "--build", dir}, extra...)
		code := execute(context.Background(), args, strings.NewReader(""), &out)
		return code, out.String()
	}
	if code, out := run("--facts", fixture); code != 0 {
		t.Fatalf("render: %d %s", code, out)
	}
	first, err := os.ReadFile(filepath.Join(dir, "dev-cp/render/bundles/spire-server/manifests.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if code, out := run("--facts", "lock"); code != 0 {
		t.Fatalf("replay: %d %s", code, out)
	}
	again, _ := os.ReadFile(filepath.Join(dir, "dev-cp/render/bundles/spire-server/manifests.yaml"))
	if !bytes.Equal(first, again) {
		t.Fatal("a replay of the lock must give the same bytes")
	}

	var f map[string]any
	data, _ := os.ReadFile(fixture)
	_ = json.Unmarshal(data, &f)
	f["mgmt-signing-pub"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
	changed := filepath.Join(dir, "changed.json")
	data, _ = json.Marshal(f)
	_ = os.WriteFile(changed, data, 0o600)
	if code, out := run("--facts", changed); code == 0 || !strings.Contains(out, "mgmt-signing-pub") {
		t.Fatalf("a changed security fact must stop the render: %d %s", code, out)
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "dev-cp/render/bundles/spire-server/manifests.yaml")); !bytes.Equal(first, after) {
		t.Fatal("a refused render must not write")
	}
	if code, out := run("--facts", changed, "--accept", "mgmt-signing-pub"); code != 0 {
		t.Fatalf("accepted change: %d %s", code, out)
	}
	if code, _ := run("--target", "../x", "--facts", fixture); code == 0 {
		t.Fatal("a target that is not a cluster name must fail")
	}
}
