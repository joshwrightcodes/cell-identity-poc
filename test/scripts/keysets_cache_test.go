package scripts

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// TestKeysetsCachePutKeepsGenesis: the chain cache keeps the version 1.1 link next to the newest 16 links, so the genesis that an
// envd render pins stays in the cache after many recovery changes.
func TestKeysetsCachePutKeepsGenesis(t *testing.T) {
	t.Parallel()
	testtool.Need(t, "jq", "bash")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := t.TempDir()
	envelope := func(counter int) string {
		payload, _ := json.Marshal(map[string]any{"class": "recovery", "env": "dev", "version": map[string]int{"epoch": 1, "counter": counter}})
		out, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.poc.keyset+json", "payload": base64.StdEncoding.EncodeToString(payload), "signatures": []any{}})
		return string(out)
	}
	script := `ROOT="$1" BUILD_ROOT="$2"; source "$ROOT/scripts/keysets-lib.sh"; shift 2; for e in "$@"; do cache_put recovery "$e" || exit 1; done`
	args := []string{"-c", script, "_", root, build}
	for i := 1; i <= 25; i++ {
		args = append(args, envelope(i))
	}
	if out, err := exec.Command("bash", args...).CombinedOutput(); err != nil {
		t.Fatalf("cache_put: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(filepath.Join(build, "keysets", "recovery.chain.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"recovery.json", "recovery.chain.json"} {
		if fi, err := os.Stat(filepath.Join(build, "keysets", name)); err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v %v, want mode 0644", name, fi, err)
		}
	}
	var chain []struct{ Payload string }
	if err := json.Unmarshal(raw, &chain); err != nil {
		t.Fatal(err)
	}
	var counters []int
	for _, l := range chain {
		b, _ := base64.StdEncoding.DecodeString(l.Payload)
		var p struct{ Version struct{ Counter int } }
		_ = json.Unmarshal(b, &p)
		counters = append(counters, p.Version.Counter)
	}
	want := []int{1}
	for i := 10; i <= 25; i++ {
		want = append(want, i)
	}
	if fmt.Sprint(counters) != fmt.Sprint(want) {
		t.Errorf("the chain holds the counters %v, want the genesis 1 and the newest 16 %v", counters, want)
	}
}

// TestKeysetsCachePutWritesChainFirst: when the chain file cannot take the new link, cache_put fails and leaves the cached set as it was, so the
// set file never runs ahead of the chain.
func TestKeysetsCachePutWritesChainFirst(t *testing.T) {
	t.Parallel()
	testtool.Need(t, "jq", "bash")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := t.TempDir()
	envelope := func(counter int) string {
		payload, _ := json.Marshal(map[string]any{"class": "recovery", "env": "dev", "version": map[string]int{"epoch": 1, "counter": counter}})
		out, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.poc.keyset+json", "payload": base64.StdEncoding.EncodeToString(payload), "signatures": []any{}})
		return string(out)
	}
	dir := filepath.Join(build, "keysets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	old := envelope(1) + "\n"
	if err := os.WriteFile(filepath.Join(dir, "recovery.json"), []byte(old), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery.chain.json"), []byte("not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `ROOT="$1" BUILD_ROOT="$2"; source "$ROOT/scripts/keysets-lib.sh"; cache_put recovery "$3"`
	if out, err := exec.Command("bash", "-c", script, "_", root, build, envelope(2)).CombinedOutput(); err == nil {
		t.Fatalf("cache_put succeeded with a chain file that is no JSON: %s", out)
	}
	if got, err := os.ReadFile(filepath.Join(dir, "recovery.json")); err != nil || string(got) != old {
		t.Errorf("recovery.json is %q (%v) after a failed chain write, want the old set %q", got, err, old)
	}
}

// TestKeysetsCachePutRetryAddsNoSecondLink: when the chain already holds the envelope (the set file write failed on the first call), a second call
// brings the set file up to date and leaves the chain as it is.
func TestKeysetsCachePutRetryAddsNoSecondLink(t *testing.T) {
	t.Parallel()
	testtool.Need(t, "jq", "bash")
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	build := t.TempDir()
	envelope := func(counter int) string {
		payload, _ := json.Marshal(map[string]any{"class": "recovery", "env": "dev", "version": map[string]int{"epoch": 1, "counter": counter}})
		out, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.poc.keyset+json", "payload": base64.StdEncoding.EncodeToString(payload), "signatures": []any{}})
		return string(out)
	}
	dir := filepath.Join(build, "keysets")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery.json"), []byte(envelope(1)+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "recovery.chain.json"), []byte("["+envelope(1)+","+envelope(2)+"]"), 0o644); err != nil {
		t.Fatal(err)
	}
	script := `ROOT="$1" BUILD_ROOT="$2"; source "$ROOT/scripts/keysets-lib.sh"; cache_put recovery "$3"`
	if out, err := exec.Command("bash", "-c", script, "_", root, build, envelope(2)).CombinedOutput(); err != nil {
		t.Fatalf("cache_put: %v\n%s", err, out)
	}
	var chain []json.RawMessage
	raw, _ := os.ReadFile(filepath.Join(dir, "recovery.chain.json"))
	if err := json.Unmarshal(raw, &chain); err != nil || len(chain) != 2 {
		t.Errorf("the chain holds %d links (%v), want 2", len(chain), err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "recovery.json")); string(got) != envelope(2)+"\n" {
		t.Errorf("recovery.json is %q, want the second set", got)
	}
}
