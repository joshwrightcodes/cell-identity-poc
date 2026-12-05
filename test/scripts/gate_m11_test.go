package scripts

import (
	"os"
	"strings"
	"testing"
)

// newGateM11Rig is an m9Rig with stubs for the scripts that gate.sh m11 calls: the repair checks of M6 to M11 and the token scan. stub/<m>-check-fail
// makes the check of milestone <m> fail. POC_APPROVER comes from the environment of the call.
func newGateM11Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newGateM10Rig(t)
	r.write("scripts/gate-m11-repair.sh", "#!/usr/bin/env bash\necho \"m11 repair $* approver=${POC_APPROVER:-}\" >>\"$STUB_DIR/calls\"\n"+
		"[[ ! -e \"$STUB_DIR/m11-check-fail\" ]] || { echo 'a trace of m11. Run: mise run gate:m11:repair'; exit 1; }\n")
	return r
}

// TestGateM11Pattern: gate.sh m11 runs one go test with the pattern ^TestM11 and the timeout of harness/versions.env, then scans the logs for a token.
func TestGateM11Pattern(t *testing.T) {
	t.Parallel()
	t.Run("a passing run", func(t *testing.T) {
		t.Parallel()
		r := newGateM11Rig(t)
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11")
		runs := goRuns(r.calls())
		if code != 0 || len(runs) != 1 {
			t.Fatalf("exit %d, %d runs, stderr %s\ncalls %s", code, len(runs), errOut, r.calls())
		}
		if !strings.Contains(runs[0], " -run ^TestM11") || !strings.Contains(runs[0], " -timeout 240m ") || !strings.Contains(runs[0], "-tags e2e") {
			t.Errorf("run %q, want -run ^TestM11 and -timeout 240m", runs[0])
		}
		if !strings.Contains(r.calls(), "scan ") {
			t.Errorf("no token scan:\n%s", r.calls())
		}
	})
	t.Run("the arguments after the milestone", func(t *testing.T) {
		t.Parallel()
		r := newGateM11Rig(t)
		if _, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11", "-run", "TestM11Floor"); code != 0 || !strings.Contains(strings.Join(goRuns(r.calls()), "\n"), " TestM11Floor") {
			t.Fatalf("exit %d, stderr %s, calls %s; want the arguments passed to go test", code, errOut, r.calls())
		}
	})
	t.Run("a failed test", func(t *testing.T) {
		t.Parallel()
		r := newGateM11Rig(t)
		_, _, code := r.run("gate.sh", []string{m10Approver, "STUB_FAIL_TESTS=TestM11"}, "m11")
		if code == 0 || !strings.Contains(r.calls(), "scan ") {
			t.Errorf("exit %d; want a failure, and the token scan after the tests:\n%s", code, r.calls())
		}
	})
	t.Run("a token in a log", func(t *testing.T) {
		t.Parallel()
		r := newGateM11Rig(t)
		r.state("scan-hit", "")
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11")
		if code == 0 || len(goRuns(r.calls())) != 1 || !strings.Contains(errOut, "found a token") {
			t.Fatalf("exit %d, stderr %q; want a failure after the tests", code, errOut)
		}
	})
	t.Run("the slow lifetime", func(t *testing.T) {
		t.Parallel()
		r := newGateM11Rig(t)
		r.marker("1h")
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11")
		if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(errOut, "mise run gate:m9:repair") {
			t.Fatalf("exit %d, stderr %q; want a refusal that names gate:m9:repair", code, errOut)
		}
	})
	t.Run("no approver", func(t *testing.T) {
		t.Parallel()
		r := newGateM11Rig(t)
		_, errOut, code := r.run("gate.sh", nil, "m11")
		if code != 3 || !strings.Contains(errOut, "POC_APPROVER") || strings.Contains(r.calls(), "repair --check") || len(goRuns(r.calls())) != 0 {
			t.Fatalf("exit %d, stderr %q; want exit 3 that names POC_APPROVER, before every check", code, errOut)
		}
	})
	t.Run("an empty limit", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"GATE_M11_BUDGET_MINUTES", "GATE_M11_TEST_TIMEOUT_MINUTES"} {
			r := newGateM11Rig(t)
			r.setVersion(name, "")
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11")
			if code == 0 || !strings.Contains(errOut, name+" is empty in harness/versions.env") || len(goRuns(r.calls())) != 0 {
				t.Errorf("%s: exit %d, stderr %q; want a stop before the tests", name, code, errOut)
			}
		}
	})
}

// TestGateM11Limits: harness/versions.env holds the limits of M11 with a comment that names each as provisional.
func TestGateM11Limits(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../harness/versions.env")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(b), "\n")
	for _, want := range []string{"GATE_M11_BUDGET_MINUTES=120", "GATE_M11_TEST_TIMEOUT_MINUTES=240"} {
		found := false
		for i, l := range lines {
			if l == want {
				found = true
				if i == 0 || !strings.HasPrefix(lines[i-1], "#") || !strings.Contains(lines[i-1], "provisional until the live part") {
					t.Errorf("the line %q has no comment above it that names it provisional until the live part", want)
				}
			}
		}
		if !found {
			t.Errorf("harness/versions.env lacks the line %q", want)
		}
	}
}

// TestGateM11PhaseZero: Phase 0 runs the repair checks of M6 to M11 in order, then the image check, then the tests and the token scan. A failed check
// stops the run before the tests and names its repair.
func TestGateM11PhaseZero(t *testing.T) {
	t.Parallel()
	t.Run("order", func(t *testing.T) {
		t.Parallel()
		r := newGateM11Rig(t)
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11")
		calls := r.calls()
		if code != 0 {
			t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
		}
		order := []int{callAt(calls, "m6 repair --check"), callAt(calls, "m7 repair --check"), callAt(calls, "m8 repair --check"), callAt(calls, "m9 repair --check"),
			callAt(calls, "m10 repair --check"), callAt(calls, "m11 repair --check approver=approver-a"), callAt(calls, "kind-dev-cp -n cell-system get statefulset/bundle-store"),
			callAt(calls, "go test", "-run ^TestM11", " -json "), callAt(calls, "scan ")}
		for i := range order {
			if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
				t.Fatalf("want the checks of M6 to M11, the image check, the tests and the token scan in this order (%v):\n%s", order, calls)
			}
		}
		if strings.Contains(calls, "m15 repair") {
			t.Errorf("gate m11 ran the check of M15:\n%s", calls)
		}
	})
	t.Run("a failed check", func(t *testing.T) {
		t.Parallel()
		for _, m := range []string{"m6", "m7", "m8", "m9", "m10", "m11"} {
			r := newGateM11Rig(t)
			r.state(m+"-check-fail", "")
			out, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11")
			if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(out+errOut, "mise run gate:"+m+":repair") {
				t.Errorf("%s: exit %d, stderr %q; want a stop before the tests that names the repair", m, code, errOut)
			}
		}
	})
}

// TestPocGateSlowIncludesM11: poc-gate.sh slow runs gate:m11 right after gate:m9, a failed gate:m9 stops before it, and the fast tier does not run it.
func TestPocGateSlowIncludesM11(t *testing.T) {
	t.Parallel()
	gates := func(calls string) []string {
		var out []string
		for _, l := range strings.Split(calls, "\n") {
			if f := strings.Fields(l); len(f) >= 3 && f[0] == "mise" && f[1] == "run" && strings.HasPrefix(f[2], "gate:") {
				out = append(out, f[2])
			}
		}
		return out
	}
	r := newM9Rig(t)
	if _, errOut, code := r.run("poc-gate.sh", nil, "slow"); code != 0 {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	if got := gates(r.calls()); strings.Join(got, " ") != "gate:m9 gate:m11" {
		t.Errorf("slow gates %v, want gate:m9 and then gate:m11", got)
	}
	r = newM9Rig(t)
	_, errOut, code := r.run("poc-gate.sh", []string{"STUB_FAIL_GATES=gate:m9"}, "slow")
	if got := gates(r.calls()); code == 0 || indexOf(got, "gate:m11") >= 0 || !strings.Contains(errOut, "gate:m9") {
		t.Errorf("exit %d, gates %v, stderr %q; want a stop at gate:m9 before gate:m11", code, got, errOut)
	}
	r = newM9Rig(t)
	_, errOut, code = r.run("poc-gate.sh", []string{"STUB_FAIL_GATES=gate:m11"}, "slow")
	if code == 0 || !strings.Contains(errOut, "gate:m11") {
		t.Errorf("exit %d, stderr %q; want a failure that names gate:m11", code, errOut)
	}
	r = newM9Rig(t)
	if _, _, code := r.run("poc-gate.sh", nil, "fast"); code != 0 || indexOf(gates(r.calls()), "gate:m11") >= 0 {
		t.Errorf("the fast tier ran gate:m11:\n%s", r.calls())
	}
}

// m11Mise stands in for mise in the repair tests of M11. It logs each call with POC_IMAGES_OVERLAY and CELL. The state in stub/:
//   - held: the cells that mgmtd holds cluster keys for, one on each line. mgmt -- keys held lists them, and approve -- keys removes the cell.
//   - images-keep-overlay: mise run images leaves the overlay line in build/images.env. Without it the run writes a file with no overlay line.
//   - <name>-fail: the call fails, for images, resume, serve, rotate and approve.
const m11Mise = `#!/usr/bin/env bash
d="$STUB_DIR"
echo "mise $* approver=${POC_APPROVER:-} cell=${CELL:-} overlay=${POC_IMAGES_OVERLAY-unset}" >>"$d/calls"
case "$1 $2 $3" in
  "run images "*|"run images")
    [[ ! -e "$d/images-fail" ]] || { echo "error: ko failed" >&2; exit 1; }
    if [[ ! -e "$d/images-keep-overlay" ]]; then
      { grep -v '^# overlay ' "$POC_BUILD_ROOT/images.env" || true; } >"$POC_BUILD_ROOT/images.env.new"
      mv "$POC_BUILD_ROOT/images.env.new" "$POC_BUILD_ROOT/images.env"
    fi ;;
  "run cell:up "*|"run cell:up") ;;
  "run mgmt:resume "*|"run mgmt:resume") [[ ! -e "$d/resume-fail" ]] || { echo '{"error":"the step failed"}'; exit 1; } ;;
  "run keysets --") [[ ! -e "$d/serve-fail" ]] || { echo '{"error":"mgmtd refused"}'; exit 1; }; echo '{"served":"x"}' ;;
  "run pki:rotate-root "*|"run pki:rotate-root") [[ ! -e "$d/rotate-fail" ]] || { echo '{"error":"the step failed"}'; exit 1; } ;;
  "run mgmt --")
    case "$4 $5" in
      "keys held") jq -Rnc '[inputs | select(length > 0) | split(" ") | {cell: .[0], jwksSHA256: (.[1] // "x")}]' "$d/held" 2>/dev/null || echo '[]' ;;
      *) echo "unexpected mgmt call: $*" >&2; exit 2 ;;
    esac ;;
  "run approve --")
    [[ ! -e "$d/approve-fail" ]] || { echo '{"error":"refused"}'; exit 1; }
    cell="$6"; [[ "$5" == keys && "$6" == --cell ]] && cell="$7"
    grep -v "^$cell\( \|\$\)" "$d/held" >"$d/held.new"; mv "$d/held.new" "$d/held"; echo '{"approved":true}' ;;
  "run harness:status "*|"run harness:status")
    [[ ! -e "$d/status-run-fail" ]] || { echo '{"cluster":"dev-cp","ok":false}'; exit 1; }
    echo '{"cluster":"dev-cp","ok":true}' ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

// m11Kubectl lists the e2e namespaces of stub/ns-<cluster>, and a delete removes a name of the prefix m11- from that file.
const m11Kubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
d="$STUB_DIR"
ctx="" prev=""
for a in "$@"; do
  [[ "$prev" == --context ]] && ctx="${a#kind-}"
  prev="$a"
done
case " $* " in
  *" get namespaces -l cell.poc.internal/e2e=true -o name "*) cat "$d/ns-$ctx" 2>/dev/null; exit 0 ;;
  *" delete namespace "*)
    for a in "$@"; do
      [[ "$a" == m11-* ]] || continue
      grep -vx "namespace/$a" "$d/ns-$ctx" >"$d/ns-$ctx.new" || true
      mv "$d/ns-$ctx.new" "$d/ns-$ctx"
    done ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// m11M2Repair stands in for gate-m2-repair.sh. --check fails while stub/m2-trace exists. The repair removes it, and the key check of the cell ends the
// hold of dev-cell-1 (it removes the line from stub/held).
const m11M2Repair = `#!/usr/bin/env bash
echo "m2 repair $*" >>"$STUB_DIR/calls"
if [[ "${1:-}" == --check ]]; then
  [[ ! -e "$STUB_DIR/m2-trace" ]] || { echo "the node names the test key"; exit 1; }
  exit 0
fi
rm -f "$STUB_DIR/m2-trace"
grep -v '^dev-cell-1\( \|$\)' "$STUB_DIR/held" >"$STUB_DIR/held.new"; mv "$STUB_DIR/held.new" "$STUB_DIR/held"
`

// newRepairM11Rig is an m9Rig with the stubs that gate-m11-repair.sh calls: mise, kubectl, the partition tool and gate-m2-repair.sh. The rig has no
// trace. build/images.env holds no overlay line.
func newRepairM11Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newM9Rig(t)
	r.write("bin/mise", m11Mise)
	r.write("bin/kubectl", m11Kubectl)
	r.write("scripts/partition.sh", m9PartitionStub)
	r.write("scripts/gate-m2-repair.sh", m11M2Repair)
	r.state("held", "")
	return r
}

// m11Traces writes every trace that a stopped run can leave: an overlay line, a cut, a restore, two forced classes, a root rotation, held keys of dev-cell-1
// and dev-cell-2, a trace of the key rotation test and a namespace m11- in dev-cell-1 and in dev-cp.
func (r *m9Rig) m11Traces() {
	r.t.Helper()
	r.write("build/images.env", "# commit abc\n# overlay "+strings.Repeat("a", 64)+"\nIMAGE_CELLD=localhost:5001/celld@sha256:"+strings.Repeat("a", 64)+"\n")
	r.state("cuts", "dev-cell-2-control-plane gate-m9-cut-0a1b2c3d\n")
	r.write("build/gate/m11-restore", "state-20261205\n")
	r.write("build/gate/m11-served", "recovery\nenv-roots\n")
	r.write("build/keysets/recovery.json", `{"payloadType":"x"}`+"\n")
	r.write("build/keysets/env-roots.json", `{"payloadType":"x"}`+"\n")
	r.write("build/gate/m11-root", "emergency\n")
	r.state("held", "dev-cell-1\ndev-cell-2 "+m11Sha+"\n")
	r.write("build/gate/m11-held", "dev-cell-2 "+m11Sha+"\n")
	r.state("m2-trace", "")
	r.state("ns-dev-cell-1", "namespace/m11-ab12cd\nnamespace/m10-keep\n")
	r.state("ns-dev-cp", "namespace/m11-ef34ab\n")
}

// m11Sha is the key set digest of the hold that m11Traces records.
const m11Sha = "abababababababababababababababababababababababababababababababab"

// m11Mutations are the call log parts of a repair that changes something.
var m11Mutations = []string{"partition heal", "mise run images", "cell:up", "mgmt:resume", "keysets -- serve", "pki:rotate-root", "approve -- keys", "delete namespace"}

// TestGateM11RepairOrder: gate-m11-repair.sh runs, in this order: a full images run with no overlay and the roll of the cells then dev-cp, the heal of the
// cuts, mgmt:resume, the serve of the cached sets, pki:rotate-root, the approval of the held keys of dev-cell-2, gate-m2-repair.sh, the delete of the m11-
// namespaces and harness:status. It removes each marker.
func TestGateM11RepairOrder(t *testing.T) {
	t.Parallel()
	t.Run("every_trace", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Traces()
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver, "POC_IMAGES_OVERLAY=/x/overlay.json"})
		calls := r.calls()
		if code != 0 {
			t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
		}
		order := []int{
			callAt(calls, "mise run images", "overlay=unset"),
			callAt(calls, "mise run cell:up", "cell=dev-cell-1"),
			callAt(calls, "mise run cell:up", "cell=dev-cell-2"),
			callAt(calls, "mise run cell:up", "cell=dev-cp"),
			callAt(calls, "partition heal --all"),
			callAt(calls, "mise run mgmt:resume"),
			callAt(calls, "mise run keysets -- serve --class recovery --envelope", "build/keysets/recovery.json"),
			callAt(calls, "mise run keysets -- serve --class env-roots --envelope", "build/keysets/env-roots.json"),
			callAt(calls, "mise run pki:rotate-root -- --emergency", "cell=dev-cp"),
			callAt(calls, "mise run approve -- keys --cell dev-cell-2 --yes", "approver=approver-a"),
			callAt(calls, "m2 repair"),
			callAt(calls, "kind-dev-cell-1", "delete namespace m11-ab12cd"),
			callAt(calls, "mise run harness:status"),
		}
		for i := range order {
			if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
				t.Fatalf("want images, the roll of the cells and dev-cp, heal, resume, serve, rotate, approve, m2 repair, delete, harness:status in this order (%v):\n%s", order, calls)
			}
		}
		if d := callAt(calls, "kind-dev-cp", "delete namespace m11-ef34ab"); d < order[10] || d > order[12] {
			t.Errorf("the delete in dev-cp (%d) is out of order:\n%s", d, calls)
		}
		if strings.Contains(calls, "m10-keep") || strings.Contains(calls, "approve -- keys --cell dev-cell-1") {
			t.Errorf("the repair touched a namespace of another prefix, or approved the keys of dev-cell-1:\n%s", calls)
		}
		for _, rel := range []string{"build/gate/m11-restore", "build/gate/m11-served", "build/gate/m11-root"} {
			if r.exists(rel) {
				t.Errorf("%s is still there", rel)
			}
		}
		if strings.Contains(r.read("build/images.env"), "# overlay") {
			t.Errorf("build/images.env still holds an overlay line")
		}
		if _, errOut, code := r.run("gate-m11-repair.sh", nil, "--check"); code != 0 {
			t.Errorf("--check after the repair: exit %d, stderr %s", code, errOut)
		}
	})
	t.Run("overlay_line_first", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Traces()
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver, "POC_IMAGES_OVERLAY=/x/overlay.json"})
		if code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		first := ""
		for _, l := range strings.Split(r.calls(), "\n") {
			if strings.HasPrefix(l, "mise ") || strings.HasPrefix(l, "partition ") || strings.HasPrefix(l, "m2 ") {
				first = l
				break
			}
		}
		if !strings.HasPrefix(first, "mise run images ") || !strings.Contains(first, "overlay=unset") {
			t.Errorf("the first change is %q, want mise run images with no POC_IMAGES_OVERLAY", first)
		}
	})
	t.Run("an_overlay_that_stays", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Traces()
		r.state("images-keep-overlay", "")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code == 0 || !strings.Contains(errOut, "still holds a line # overlay") || strings.Contains(r.calls(), "cell:up") {
			t.Fatalf("exit %d, stderr %q; want a stop before the roll", code, errOut)
		}
	})
}

// TestGateM11RepairSteps: each step runs only for its own trace, and a failed step stops the repair, keeps its marker and names the repair again.
func TestGateM11RepairSteps(t *testing.T) {
	t.Parallel()
	t.Run("no trace", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		if _, errOut, code := r.run("gate-m11-repair.sh", nil); code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		for _, m := range append([]string{"m2 repair \n"}, m11Mutations...) {
			if strings.Contains(r.calls(), m) {
				t.Errorf("a repair with no trace ran %q:\n%s", m, r.calls())
			}
		}
		if !strings.Contains(r.calls(), "mise run harness:status") {
			t.Errorf("no harness:status:\n%s", r.calls())
		}
	})
	for _, tc := range []struct {
		name, fail, marker, want string
		setup                    func(r *m9Rig)
	}{
		{"resume fails", "resume-fail", "build/gate/m11-restore", "mgmt:resume failed", func(r *m9Rig) { r.write("build/gate/m11-restore", "x\n") }},
		{"serve fails", "serve-fail", "build/gate/m11-served", "keysets -- serve for recovery failed", func(r *m9Rig) {
			r.write("build/gate/m11-served", "recovery\n")
			r.write("build/keysets/recovery.json", "{}\n")
		}},
		{"rotate fails", "rotate-fail", "build/gate/m11-root", "pki:rotate-root failed", func(r *m9Rig) { r.write("build/gate/m11-root", "\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM11Rig(t)
			tc.setup(r)
			r.state(tc.fail, "")
			_, errOut, code := r.run("gate-m11-repair.sh", nil)
			if code != 1 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "Run: mise run gate:m11:repair again") || !r.exists(tc.marker) || strings.Contains(r.calls(), "harness:status") {
				t.Errorf("exit %d, stderr %q, marker kept %v; want a stop that keeps the marker and names the repair", code, errOut, r.exists(tc.marker))
			}
		})
	}
	t.Run("a served class with no cached set", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-served", "mgmt-keys\n")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || !strings.Contains(errOut, "build/keysets/mgmt-keys.json holds no cached set") || strings.Contains(r.calls(), "keysets -- serve") {
			t.Errorf("exit %d, stderr %q; want a stop that names the cache", code, errOut)
		}
	})
	t.Run("a served marker with another word", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-served", "rogue\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", nil); code != 1 || !strings.Contains(errOut, "which is no key set class") {
			t.Errorf("exit %d, stderr %q; want a stop", code, errOut)
		}
	})
	t.Run("a root rotation without the word emergency", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-root", "step switch\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", nil); code != 0 || strings.Contains(r.calls(), "--emergency") || !strings.Contains(r.calls(), "mise run pki:rotate-root approver= cell=dev-cp") {
			t.Errorf("exit %d, stderr %s, calls %s; want a plain rotation in dev-cp", code, errOut, r.calls())
		}
	})
	t.Run("held keys of dev-cell-1 are dropped through the API server repair", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-1\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", nil); code != 0 || strings.Contains(r.calls(), "approve -- keys") || !strings.Contains(r.calls(), "m2 repair \n") {
			t.Errorf("exit %d, stderr %s, calls %s; want gate-m2-repair.sh and no approval", code, errOut, r.calls())
		}
	})
	t.Run("a recorded hold is approved and its line removed", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		r.write("build/gate/m11-held", "dev-cell-2 "+m11Sha+"\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || !strings.Contains(r.calls(), "approve -- keys --cell dev-cell-2 --yes approver=approver-a") || r.exists("build/gate/m11-held") {
			t.Errorf("exit %d, stderr %s, calls %s; want an approval and no marker", code, errOut, r.calls())
		}
	})
	t.Run("a recorded hold needs an approver", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		r.write("build/gate/m11-held", "dev-cell-2 "+m11Sha+"\n")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 3 || !strings.Contains(errOut, "POC_APPROVER") || strings.Contains(r.calls(), "approve -- keys") {
			t.Errorf("exit %d, stderr %q; want exit 3 that names POC_APPROVER", code, errOut)
		}
	})
	t.Run("an unrecorded hold is not approved", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || strings.Contains(r.calls(), "approve -- keys") || !strings.Contains(errOut, "mise run approve -- keys --cell dev-cell-2") {
			t.Errorf("exit %d, stderr %q, calls %s; want a failure with the owner command and no approval", code, errOut, r.calls())
		}
	})
	t.Run("a recorded line with another digest is not approved", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		r.write("build/gate/m11-held", "dev-cell-2 "+strings.Repeat("cd", 32)+"\n")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || strings.Contains(r.calls(), "approve -- keys") || !strings.Contains(errOut, "mise run approve -- keys --cell dev-cell-2") || !r.exists("build/gate/m11-held") {
			t.Errorf("exit %d, stderr %q; want a failure and no approval", code, errOut)
		}
		if _, errOut, code := r.run("gate-m11-repair.sh", nil, "--check"); code != 1 || !strings.Contains(errOut, "that no M11 test recorded") {
			t.Errorf("--check: exit %d, stderr %q", code, errOut)
		}
	})
	t.Run("a namespace that stays", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("ns-dev-cp", "namespace/m11-ef34ab\n")
		r.write("bin/kubectl", strings.Replace(m11Kubectl, `mv "$d/ns-$ctx.new" "$d/ns-$ctx"`, `:`, 1))
		_, errOut, code := r.run("gate-m11-repair.sh", []string{"GATE_M11_WAIT=2", "GATE_M11_POLL=1"})
		if code != 1 || !strings.Contains(errOut, "a test namespace m11-* is still there") {
			t.Errorf("exit %d, stderr %q; want a failure after the wait", code, errOut)
		}
	})
}

// TestGateM11RepairCheck: --check changes nothing, exits 0 with no trace, and exits 1 with the repair command for each trace.
func TestGateM11RepairCheck(t *testing.T) {
	t.Parallel()
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("ns-dev-cell-1", "namespace/m10-other\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("exit %d, stderr %q; want exit 0", code, errOut)
		}
	})
	for _, tc := range []struct {
		name, want string
		setup      func(r *m9Rig)
	}{
		{"an overlay line", "holds a line # overlay", func(r *m9Rig) { r.write("build/images.env", "# commit a\n# overlay "+strings.Repeat("a", 64)+"\n") }},
		{"a cut", "gate-m9-cut-0a1b2c3d", func(r *m9Rig) { r.state("cuts", "dev-cell-2-control-plane gate-m9-cut-0a1b2c3d\n") }},
		{"a restore", "m11-restore exists", func(r *m9Rig) { r.write("build/gate/m11-restore", "x\n") }},
		{"a forced class", "m11-served names the class env-roots", func(r *m9Rig) { r.write("build/gate/m11-served", "env-roots\n") }},
		{"a root rotation", "m11-root exists", func(r *m9Rig) { r.write("build/gate/m11-root", "\n") }},
		{"held keys", "mgmtd holds cluster keys for dev-cell-2 (key set x) that no M11 test recorded. The owner releases them with: mise run approve -- keys --cell dev-cell-2",
			func(r *m9Rig) { r.state("held", "dev-cell-2\n") }},
		{"a recorded hold", "that an M11 test recorded", func(r *m9Rig) { r.state("held", "dev-cell-2 x\n"); r.write("build/gate/m11-held", "dev-cell-2 x\n") }},
		{"a trace of the key rotation test", "gate-m2-repair.sh --check: the node names the test key", func(r *m9Rig) { r.state("m2-trace", "") }},
		{"a namespace", "dev-cell-1 holds the test namespace m11-ab12cd", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/m11-ab12cd\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM11Rig(t)
			tc.setup(r)
			out, errOut, code := r.run("gate-m11-repair.sh", nil, "--check")
			if code != 1 || !strings.Contains(out+errOut, tc.want) || !strings.Contains(errOut, "Run: mise run gate:m11:repair") {
				t.Fatalf("exit %d, output %q %q; want exit 1 with %q and the repair command", code, out, errOut, tc.want)
			}
			for _, m := range append([]string{"m2 repair \n"}, m11Mutations...) {
				if strings.Contains(r.calls(), m) {
					t.Errorf("--check ran %q:\n%s", m, r.calls())
				}
			}
			if strings.Contains(r.calls(), "harness:status") {
				t.Errorf("--check ran harness:status:\n%s", r.calls())
			}
		})
	}
	t.Run("every trace at once", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Traces()
		_, errOut, code := r.run("gate-m11-repair.sh", nil, "--check")
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		for _, want := range []string{"# overlay", "gate-m9-cut-", "m11-restore", "m11-served names the class recovery", "m11-served names the class env-roots", "m11-root",
			"cluster keys for dev-cell-1", "cluster keys for dev-cell-2", "the node names the test key", "m11-ab12cd", "m11-ef34ab"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr lacks %q:\n%s", want, errOut)
			}
		}
	})
	t.Run("usage", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		if _, errOut, code := r.run("gate-m11-repair.sh", nil, "--fix"); code == 0 || !strings.Contains(errOut, "usage") {
			t.Errorf("exit %d, stderr %q; want the usage", code, errOut)
		}
	})
}
