package facts

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Live fetches facts from the clusters and the Mac. Each fact runs the bash helper that the render
// scripts use today, so the checks of those helpers (pin guards, digest matches) still apply. A port
// of the helpers to Go would remove bash from the render path; the spike keeps them to show the seam.
type Live struct {
	// Root is the repository root.
	Root string
	// BuildRoot is the build directory, build/ by default.
	BuildRoot string
}

// Fetch runs the helper of name.
func (l Live) Fetch(ctx context.Context, name string) (json.RawMessage, error) {
	prefix, arg, _ := strings.Cut(name, "/")
	switch prefix {
	case "cluster":
		return l.clusterFacts(arg)
	case "live-cells":
		return l.lines(ctx, "components/lib/live-cells.sh", "live_cells")
	case "mgmt-signing-pub":
		out, err := l.helper(ctx, "components/lib/mgmt-key.sh", "mgmt_signing_pub")
		if err != nil {
			return nil, err
		}
		return json.Marshal(strings.TrimSpace(out))
	case "operator-keys":
		return l.lines(ctx, "components/lib/operator-key.sh", "operator_pub_keys "+arg)
	case "image":
		out, err := l.helper(ctx, "scripts/ko-image.sh",
			fmt.Sprintf(`ref="$(ko_image %[1]s)" && sum="$(ko_binary_sha256 "$ref" /ko-app/%[1]s)" && printf '%%s\n%%s\n' "$ref" "$sum"`, arg))
		if err != nil {
			return nil, err
		}
		ref, sum, _ := strings.Cut(strings.TrimSpace(out), "\n")
		return json.Marshal(map[string]string{"ref": ref, "sha256": sum})
	case "keytest":
		return l.lines(ctx, "scripts/gate-traces.sh", "keytest_leftover "+arg)
	}
	return nil, fmt.Errorf("no live reader for %s", name)
}

// clusterFacts reads build/<cluster>/facts.env, which scripts/facts.sh writes.
func (l Live) clusterFacts(cluster string) (json.RawMessage, error) {
	build := l.BuildRoot
	if build == "" {
		build = filepath.Join(l.Root, "build")
	}
	data, err := os.ReadFile(filepath.Join(build, cluster, "facts.env"))
	if err != nil {
		return nil, fmt.Errorf("%w. Run: CELL=%s mise run cell:hydrate", err, cluster)
	}
	m := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if ok && k != "" && !strings.HasPrefix(k, "#") {
			m[k] = strings.Trim(v, `'"`)
		}
	}
	return json.Marshal(m)
}

func (l Live) lines(ctx context.Context, lib, call string) (json.RawMessage, error) {
	out, err := l.helper(ctx, lib, call)
	if err != nil {
		return nil, err
	}
	list := []string{}
	for f := range strings.FieldsSeq(out) {
		list = append(list, f)
	}
	return json.Marshal(list)
}

// helper sources lib and runs call in bash, with the repository root as the working directory.
func (l Live) helper(ctx context.Context, lib, call string) (string, error) {
	cmd := exec.CommandContext(ctx, "bash", "-c", `set -euo pipefail; source "$1"; `+call, "_", filepath.Join(l.Root, lib))
	cmd.Dir = l.Root
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("%s: %w: %s", call, err, strings.TrimSpace(stderr.String()))
	}
	return string(out), nil
}
