package scripts

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func (r *rrRig) wroteIntermediate() bool {
	return slices.Contains(r.events(), "write dev-cp/spire-server/intermediate-key") || slices.Contains(r.events(), "write dev-cp/spire-server/intermediate-cert")
}

// TestRotateRootSwitchRequiresAckedSet: switch refuses before the marker and any write when the held set lacks the new root, and, unless
// --emergency, when a cell did not acknowledge the set.
func TestRotateRootSwitchRequiresAckedSet(t *testing.T) {
	t.Parallel()
	t.Run("add timed out on acks", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.cellsOwe(100000)
		if _, _, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "add"); code != 1 {
			t.Fatalf("add: exit %d, want the ack wait to fail", code)
		}
		out, _, code := r.runRoot(nil, "--step", "switch")
		if code != 1 || !strings.Contains(out, "did not all acknowledge") {
			t.Fatalf("switch: exit %d, stdout %q; want a refusal that names the acknowledgements", code, out)
		}
		if r.wroteIntermediate() || r.pkiFile("root.env") != "" || r.pkiFile("root-next.env") == "" {
			t.Error("switch wrote the intermediate or moved the staged root")
		}
		if _, err := os.Stat(filepath.Join(r.build, "pki", "intermediate-rotating")); err == nil {
			t.Error("the marker exists")
		}
	})
	t.Run("the set never adopted the new root", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		genesis := mustRead(t, r.mgmtPath("held-env-roots.env"))
		r.runOK(nil, "--step", "add")
		r.putMgmt("held-env-roots.env", genesis)
		out, _, code := r.runRoot(nil, "--step", "switch")
		if code != 1 || !strings.Contains(out, "does not hold the new root") {
			t.Fatalf("switch: exit %d, stdout %q; want a refusal that names the held set", code, out)
		}
		if r.wroteIntermediate() || r.pkiFile("root.env") != "" {
			t.Error("switch wrote the intermediate or moved the staged root")
		}
		if _, err := os.Stat(filepath.Join(r.build, "pki", "intermediate-rotating")); err == nil {
			t.Error("the marker exists")
		}
	})
	t.Run("an emergency run skips the acknowledgements", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.cellsOwe(100000)
		r.runOK(nil, "--step", "add", "--emergency")
		r.runOK(nil, "--step", "switch", "--emergency")
		if r.pkiFile("root.env") == "" {
			t.Error("root.env does not name the new root")
		}
	})
}

// TestRotateRootRetireResumesRenders: retire records RETIRE_ACKED after the acknowledgements. A run that stops at the renders leaves it
// out, and the next run redoes the renders and the wait. A completed retire is skipped.
func TestRotateRootRetireResumesRenders(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK(nil, "--step", "add")
	r.runOK(nil, "--step", "switch")
	if _, _, code := r.runRoot([]string{"STUB_RENDER_FAIL=1"}, "--step", "retire"); code != 1 {
		t.Fatalf("exit %d, want the render to fail the step", code)
	}
	if got := envValue(r.pkiFile("root.env"), "RETIRE_ACKED"); got != "" {
		t.Fatalf("RETIRE_ACKED is %q after a failed render", got)
	}
	renders := len(callsWith(r.calls(), "render "))
	r.cellsOwe(3)
	res := r.runOK(nil, "--step", "retire")
	if sk, _ := res["skipped"].([]any); len(sk) != 0 {
		t.Errorf("skipped %v, want none: the retire is not done", sk)
	}
	if n := len(callsWith(r.calls(), "render ")); n != renders+2 {
		t.Errorf("%d renders after the resume, want 2 more than %d", n, renders)
	}
	if got := envValue(r.pkiFile("root.env"), "RETIRE_ACKED"); got == "" {
		t.Error("RETIRE_ACKED is missing after a complete retire")
	}
	res = r.runOK(nil, "--step", "retire")
	if sk, _ := res["skipped"].([]any); len(sk) != 1 || sk[0] != "retire" {
		t.Errorf("skipped %v, want retire", sk)
	}
}

// TestRotateRootRetireWaitsForSvidLifetime: retire waits until the lifetime of an SVID has passed since the switch, unless --emergency.
func TestRotateRootRetireWaitsForSvidLifetime(t *testing.T) {
	t.Parallel()
	t.Run("waits", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		if envValue(r.pkiFile("root.env"), "SWITCHED_AT") == "" {
			t.Fatal("root.env holds no SWITCHED_AT")
		}
		start := time.Now()
		_, errOut, code := r.runRoot([]string{"PKI_ROTATE_SVID_TTL=4"}, "--step", "retire")
		if code != 0 || !strings.Contains(errOut, "the old root stays until the SVIDs that it signed expire") || time.Since(start) < 2*time.Second {
			t.Errorf("exit %d after %s, stderr %q; want a wait of about 4 s from the switch", code, time.Since(start), errOut)
		}
	})
	t.Run("the lifetime has passed", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		root := r.pkiFile("root.env")
		root = strings.Replace(root, "SWITCHED_AT="+envValue(root, "SWITCHED_AT"), "SWITCHED_AT=1000", 1)
		if err := os.WriteFile(filepath.Join(r.build, "pki", "root.env"), []byte(root), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := r.runRoot([]string{"PKI_ROTATE_SVID_TTL=3600"}, "--step", "retire"); code != 0 || strings.Contains(errOut, "the old root stays") {
			t.Errorf("exit %d, stderr %q; want no wait", code, errOut)
		}
	})
	t.Run("an emergency run does not wait", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add", "--emergency")
		r.runOK(nil, "--step", "switch", "--emergency")
		if _, errOut, code := r.runRoot([]string{"PKI_ROTATE_SVID_TTL=3600"}, "--step", "retire", "--emergency"); code != 0 || strings.Contains(errOut, "the old root stays") {
			t.Errorf("exit %d, stderr %q; want no wait", code, errOut)
		}
	})
	t.Run("a bad lifetime", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		if out, _, code := r.runRoot([]string{"PKI_ROTATE_SVID_TTL=soon"}, "--step", "retire"); code != 1 || !strings.Contains(out, "PKI_ROTATE_SVID_TTL") {
			t.Errorf("exit %d, stdout %q; want a refusal", code, out)
		}
	})
}

// TestRotateRootFinishesHarnessRestart: a switch that stops after root.env moved and before the harness restart ended leaves
// HARNESS_RESTART=pending. The next run redoes the restart, or fails with the cell:restart command while the bundles are absent.
func TestRotateRootFinishesHarnessRestart(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK(nil, "--step", "add")
	if err := os.RemoveAll(filepath.Join(r.build, "dev-cp")); err != nil {
		t.Fatal(err)
	}
	if _, _, code := r.runRoot(nil, "--step", "switch"); code != 1 {
		t.Fatalf("exit %d, want the harness restart to fail", code)
	}
	if envValue(r.pkiFile("root.env"), "HARNESS_RESTART") != "pending" {
		t.Fatalf("root.env is %q, want HARNESS_RESTART=pending", r.pkiFile("root.env"))
	}
	out, _, code := r.runRoot(nil, "--step", "retire")
	if code != 1 || !strings.Contains(out, "CELL=dev-cp mise run cell:restart") {
		t.Fatalf("exit %d, stdout %q; want the restart command", code, out)
	}
	r.bundles()
	before := len(callsWith(r.calls(), "harness-restart"))
	r.runOK(nil, "--step", "retire")
	if n := len(callsWith(r.calls(), "harness-restart")); n <= before {
		t.Errorf("the harness did not restart on the next run (%d, then %d)", before, n)
	}
	if envValue(r.pkiFile("root.env"), "HARNESS_RESTART") != "" {
		t.Error("HARNESS_RESTART stays after the restart")
	}
}

// TestRotateRootSvidLifetimeSources: with no override, the wait is the larger of SPIRE_SVID_TTL (here the slow-tier marker of the test's own
// build root) and the live agent_ttl, and the rendered value alone when the live read fails.
func TestRotateRootSvidLifetimeSources(t *testing.T) {
	t.Parallel()
	run := func(t *testing.T, marker string, env ...string) (errOut string, elapsed time.Duration) {
		t.Helper()
		r := newRRRig(t)
		if err := os.MkdirAll(filepath.Join(r.build, "gate"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(r.build, "gate", "m9-svid-ttl"), []byte(marker+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		r.runOK([]string{"PKI_ROTATE_SVID_TTL=1"}, "--step", "add")
		r.runOK([]string{"PKI_ROTATE_SVID_TTL=1"}, "--step", "switch")
		start := time.Now()
		_, errOut, code := r.runRoot(append([]string{"PKI_ROTATE_SVID_TTL="}, env...), "--step", "retire")
		if code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		return errOut, time.Since(start)
	}
	t.Run("the slow-tier marker raises the wait", func(t *testing.T) {
		t.Parallel()
		errOut, d := run(t, "5s", "STUB_LIVE_FAIL=1")
		if d < 3*time.Second || !strings.Contains(errOut, "the old root stays") {
			t.Errorf("waited %s, stderr %q; want about 5 s from the switch", d, errOut)
		}
	})
	t.Run("a live value above the rendered one wins", func(t *testing.T) {
		t.Parallel()
		errOut, d := run(t, "1s", "STUB_LIVE_TTL=6s")
		if d < 4*time.Second || strings.Contains(errOut, "could not be read") {
			t.Errorf("waited %s, stderr %q; want about 6 s from the switch", d, errOut)
		}
	})
	t.Run("a failed live read falls back", func(t *testing.T) {
		t.Parallel()
		errOut, d := run(t, "3s", "STUB_LIVE_FAIL=1")
		if d < time.Second || !strings.Contains(errOut, "could not be read, so the wait uses SPIRE_SVID_TTL") {
			t.Errorf("waited %s, stderr %q; want the fallback line and the rendered wait", d, errOut)
		}
	})
}

// TestRotateRootRendersAllowIslands: the renders of retire run the link phase of management with LINK_ISLANDS_OK=1, so a cell in an island
// does not stop it. The render of dev-cp gets no flag.
func TestRotateRootRendersAllowIslands(t *testing.T) {
	t.Parallel()
	r := newRRRig(t)
	r.runOK(nil, "--step", "add")
	r.runOK(nil, "--step", "switch")
	r.runOK(nil, "--step", "retire")
	b, err := os.ReadFile(filepath.Join(r.stub, "link-islands"))
	if err != nil {
		t.Fatalf("no management link ran: %v", err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if line != "management 1" {
			t.Errorf("link run %q, want %q", line, "management 1")
		}
	}
}

func (r *rrRig) cellRenders() []string {
	b, err := os.ReadFile(filepath.Join(r.stub, "cell-renders"))
	if err != nil {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(b)), "\n")
}

var cellHarness = []string{"cell-identity", "argocd-agent", "otel-uplink", "mesh-view"}

func wantRenders(cells ...string) []string {
	var want []string
	for _, c := range cells {
		for _, comp := range cellHarness {
			want = append(want, c+" "+comp)
		}
	}
	return want
}

// TestRotateRootRendersCells: the renders render each harness component of each live cell that is not an island with HARNESS_ONLY, and never
// run a plain cell:up of a cell. A cell in an island is skipped and its commands are printed.
func TestRotateRootRendersCells(t *testing.T) {
	t.Parallel()
	t.Run("every connected cell after add and after retire", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		gw := `STUB_GW_STATUS={"streams":{"dev-cell-1":1,"dev-cell-2":2}}`
		r.runOK([]string{gw}, "--step", "add")
		if got, want := r.cellRenders(), wantRenders("dev-cell-1", "dev-cell-2"); !slices.Equal(got, want) {
			t.Errorf("renders after add %q, want %q", got, want)
		}
		r.runOK([]string{gw}, "--step", "switch")
		r.runOK([]string{gw}, "--step", "retire")
		got := r.cellRenders()
		if want := wantRenders("dev-cell-1", "dev-cell-2", "dev-cell-1", "dev-cell-2"); !slices.Equal(got, want) {
			t.Errorf("renders after retire %q, want %q", got, want)
		}
		if slices.ContainsFunc(got, func(l string) bool { return strings.HasSuffix(l, " plain") }) {
			t.Errorf("a plain cell:up of a cell ran: %q", got)
		}
	})
	t.Run("an island is skipped and its commands are printed", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		got := r.cellRenders()
		_, errOut, code := r.runRoot(nil, "--step", "retire")
		if code != 0 {
			t.Fatalf("exit %d, stderr %q", code, errOut)
		}
		for _, l := range r.cellRenders()[len(got):] {
			if strings.HasPrefix(l, "dev-cell-2 ") {
				t.Errorf("the island dev-cell-2 was rendered: %q", l)
			}
		}
		want := "CELL=dev-cell-2 HARNESS_ONLY=cell-identity mise run cell:up && CELL=dev-cell-2 HARNESS_ONLY=argocd-agent mise run cell:up"
		if !strings.Contains(errOut, "dev-cell-2 is an island") || !strings.Contains(errOut, want) {
			t.Errorf("stderr %q, want the island line with %q", errOut, want)
		}
		if strings.Contains(errOut, "CELL=dev-cell-1 ") {
			t.Errorf("stderr %q names the connected cell dev-cell-1 as an island", errOut)
		}
	})
	t.Run("the exit 4 line holds the commands of the island", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		out, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "retire")
		var line struct {
			Renders []string `json:"renders"`
		}
		if code != 4 || json.Unmarshal([]byte(strings.TrimSpace(out)), &line) != nil || len(line.Renders) != 1 || !strings.HasPrefix(line.Renders[0], "CELL=dev-cell-2 HARNESS_ONLY=cell-identity mise run cell:up") {
			t.Errorf("exit %d, stdout %q, stderr %q; want status 4 and one render line for dev-cell-2", code, out, errOut)
		}
	})
	t.Run("an unreadable gateway fails with the commands", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		_, errOut, code := r.runRoot([]string{"STUB_GW_FAIL=1"}, "--step", "add")
		if code != 1 || !strings.Contains(errOut, "CELL=dev-cell-1 HARNESS_ONLY=cell-identity mise run cell:up") || len(r.cellRenders()) != 0 {
			t.Errorf("exit %d, stderr %q, renders %q; want status 1, the commands and no cell render", code, errOut, r.cellRenders())
		}
	})
	t.Run("a failed render of a cell fails the step", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		_, errOut, code := r.runRoot([]string{"STUB_CELL_RENDER_FAIL=1"}, "--step", "add")
		if code != 1 || !strings.Contains(errOut, "HARNESS_ONLY=cell-identity mise run cell:up failed") {
			t.Errorf("exit %d, stderr %q, want status 1", code, errOut)
		}
	})
}

// TestRotateRootRendersWaitForStreams: a cell that has no stream right after the render of dev-cp is not an island until ISLAND_WAIT passes, so
// the cells that reconnect are rendered. When every live cell has no stream after the wait and not every cell was an island before, the step
// fails and renders no cell. The resume of a retire renders the cells that have a stream after the wait, and the second exit 4 line lists the
// commands again.
func TestRotateRootRendersWaitForStreams(t *testing.T) {
	t.Parallel()
	t.Run("cells that reconnect within the wait are rendered", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK([]string{"STUB_GW_WARM=3", "ISLAND_WAIT=20"}, "--step", "add")
		if got, want := r.cellRenders(), wantRenders("dev-cell-1", "dev-cell-2"); !slices.Equal(got, want) {
			t.Errorf("renders %q, want %q", got, want)
		}
	})
	t.Run("no stream after the wait fails when the cells were connected before", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		_, errOut, code := r.runRoot([]string{`STUB_GW_AFTER_RENDER={"streams":{}}`}, "--step", "add")
		if code != 1 || len(r.cellRenders()) != 0 || !strings.Contains(errOut, "no live cell holds a stream") || !strings.Contains(errOut, "CELL=dev-cell-1 HARNESS_ONLY=cell-identity mise run cell:up") {
			t.Errorf("exit %d, stderr %q, renders %q; want status 1, the commands and no render", code, errOut, r.cellRenders())
		}
	})
	t.Run("every cell in an island before and after is not a failure", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		_, errOut, code := r.runRoot([]string{`STUB_GW_STATUS={"streams":{}}`}, "--step", "add")
		if code != 0 || len(r.cellRenders()) != 0 || !strings.Contains(errOut, "dev-cell-1 is an island") || !strings.Contains(errOut, "dev-cell-2 is an island") {
			t.Errorf("exit %d, stderr %q, renders %q; want status 0, two island lines and no render", code, errOut, r.cellRenders())
		}
	})
	t.Run("a failure of the harness list fails the render", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		real, err := exec.LookPath("yq")
		if err != nil {
			t.Skip("no yq")
		}
		wrapper := "#!/usr/bin/env bash\n[[ -z \"${STUB_YQ_FAIL:-}\" || ! -e \"$STUB_DIR/dev-cp-rendered\" || \"$*\" != *'select(.name =='* ]] || exit 1\nexec " + real + " \"$@\"\n"
		if err := os.WriteFile(filepath.Join(r.bin, "yq"), []byte(wrapper), 0o755); err != nil {
			t.Fatal(err)
		}
		_, errOut, code := r.runRoot([]string{"STUB_YQ_FAIL=1"}, "--step", "add")
		if code != 1 || len(r.cellRenders()) != 0 || !strings.Contains(errOut, "harness components of dev-cell-1 are unknown") {
			t.Errorf("exit %d, stderr %q, renders %q; want status 1 and no render", code, errOut, r.cellRenders())
		}
	})
	t.Run("the resume renders the cells and the second exit 4 lists the commands", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		r.runOK(nil, "--step", "switch")
		r.putMgmt("cells", []byte("dev-cell-2\n"))
		r.putMgmt("ack-delay", []byte("100000"))
		if _, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "retire"); code != 4 {
			t.Fatalf("exit %d, stderr %q, want status 4", code, errOut)
		}
		out, errOut, code := r.runRoot([]string{"PKI_ROTATE_ACK_WAIT=1"}, "--step", "retire")
		var line struct {
			Renders []string `json:"renders"`
		}
		if code != 4 || json.Unmarshal([]byte(strings.TrimSpace(out)), &line) != nil || len(line.Renders) != 1 || !strings.Contains(line.Renders[0], "CELL=dev-cell-2 HARNESS_ONLY=cell-identity") {
			t.Fatalf("exit %d, stdout %q, stderr %q; want status 4 and the commands of dev-cell-2", code, out, errOut)
		}
		before := len(r.cellRenders())
		if err := os.Remove(r.mgmtPath("unacked-env-roots.txt")); err != nil {
			t.Fatal(err)
		}
		r.putMgmt("ack-gets", []byte("0"))
		r.runOK(nil, "--step", "retire")
		if got := r.cellRenders()[before:]; !slices.Equal(got, wantRenders("dev-cell-1")) {
			t.Errorf("renders after the resume %q, want the components of dev-cell-1", got)
		}
	})
}
