package scripts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const islandHubStatus = `{"side":"hub","up":false,"cells":{"dev-cell-1":{"up":true},"dev-cell-2":{"up":false,"down_seconds":90}}}`

// islandStage is stageRoot with a mise that answers "mise run gw -- status" from STUB_GW_STATUS and fails when STUB_GW_FAIL is set.
func islandStage(t *testing.T) (root, calls string) {
	t.Helper()
	root, calls = stageRoot(t)
	stub := `#!/usr/bin/env bash
if [[ "$*" == "run gw -- status" ]]; then
  [[ -z "${STUB_GW_FAIL:-}" ]] || { echo '{"error":"gateway down"}'; exit 1; }
  printf '%s\n' "${STUB_GW_STATUS:-}"
fi
exit 0
`
	if err := os.WriteFile(filepath.Join(root, "bin", "mise"), []byte(stub), 0o755); err != nil {
		t.Fatal(err)
	}
	return root, calls
}

func TestLinkIslandsOK(t *testing.T) {
	t.Parallel()
	noStream := `{"streams":{"dev-cell-1":1}}`
	withStream := `{"streams":{"dev-cell-1":1,"dev-cell-2":1}}`
	t.Run("skips a cell with no tunnel and no stream", func(t *testing.T) {
		t.Parallel()
		root, calls := islandStage(t)
		out, log, err := runStage(t, root, calls, "LINK_ISLANDS_OK=1", "STUB_STATUS="+islandHubStatus, "STUB_GW_STATUS="+noStream)
		if err != nil {
			t.Fatalf("link.sh failed: %v\n%s", err, out)
		}
		if strings.Count(out, "dev-cell-2 is an island") != 1 || strings.Contains(out, "dev-cell-1 is an island") {
			t.Errorf("the island is not logged once, by name:\n%s", out)
		}
		if !strings.Contains(log, "kiali") {
			t.Errorf("link.sh did not apply Kiali:\n%s", log)
		}
	})
	t.Run("fails for a cell with a stream", func(t *testing.T) {
		t.Parallel()
		root, calls := islandStage(t)
		out, _, err := runStage(t, root, calls, "LINK_ISLANDS_OK=1", "STUB_STATUS="+islandHubStatus, "STUB_GW_STATUS="+withStream)
		if err == nil || !strings.Contains(out, "no tunnel from: dev-cell-2.") {
			t.Fatalf("err %v, output:\n%s\nwant a stop that names dev-cell-2", err, out)
		}
	})
	t.Run("fails without the flag", func(t *testing.T) {
		t.Parallel()
		root, calls := islandStage(t)
		out, _, err := runStage(t, root, calls, "STUB_STATUS="+islandHubStatus, "STUB_GW_STATUS="+noStream)
		if err == nil || !strings.Contains(out, "no tunnel from: dev-cell-2.") || strings.Contains(out, "is an island") {
			t.Fatalf("err %v, output:\n%s\nwant a stop that names dev-cell-2", err, out)
		}
	})
	t.Run("fails when the gateway status is not readable", func(t *testing.T) {
		t.Parallel()
		root, calls := islandStage(t)
		out, _, err := runStage(t, root, calls, "LINK_ISLANDS_OK=1", "STUB_STATUS="+islandHubStatus, "STUB_GW_FAIL=1")
		if err == nil || !strings.Contains(out, "no tunnel from: dev-cell-2.") || strings.Contains(out, "is an island") {
			t.Fatalf("err %v, output:\n%s\nwant a stop that names dev-cell-2", err, out)
		}
	})
}
