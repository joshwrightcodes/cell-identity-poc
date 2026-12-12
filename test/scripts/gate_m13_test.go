package scripts

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// newGateM13Rig is an m9Rig with stubs for the scripts that gate.sh m13 calls: the repair checks of M6 to M13 and the token scan.
// stub/<m>-check-fail makes the check of milestone <m> fail.
func newGateM13Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newGateM12Rig(t)
	r.write("scripts/gate-m13-repair.sh", "#!/usr/bin/env bash\necho \"m13 repair $* approver=${POC_APPROVER:-}\" >>\"$STUB_DIR/calls\"\n"+
		"[[ ! -e \"$STUB_DIR/m13-check-fail\" ]] || { echo 'a trace of m13. Run: mise run gate:m13:repair'; exit 1; }\n")
	return r
}

// TestGateM13Wired: mise.toml defines gate:m13 and gate:m13:repair, and harness/versions.env holds the limits of M13 with a comment that names each one
// provisional until the live part.
func TestGateM13Wired(t *testing.T) {
	t.Parallel()
	toml := readRepoFile(t, "mise.toml")
	for _, want := range []string{"[tasks.\"gate:m13\"]", "run = \"scripts/gate.sh m13\"", "[tasks.\"gate:m13:repair\"]", "run = \"scripts/gate-m13-repair.sh\""} {
		if !strings.Contains(toml, want) {
			t.Errorf("mise.toml lacks %q", want)
		}
	}
	i := strings.Index(toml, "[tasks.\"poc:gate\"]")
	if i < 0 || !strings.Contains(toml[i:], "gate:m10, gate:m12, gate:m15 and gate:m13") {
		t.Errorf("the description of poc:gate does not list gate:m13 after gate:m15")
	}
	env := readRepoFile(t, "harness/versions.env")
	for _, want := range []string{"\nGATE_M13_BUDGET_MINUTES=70\n", "\nGATE_M13_TEST_TIMEOUT_MINUTES=140\n", "\nGATE_M13_FLOOD_BOUND_SECONDS=30\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("harness/versions.env lacks the line %q", strings.TrimSpace(want))
		}
	}
	for _, name := range []string{"GATE_M13_BUDGET_MINUTES=", "GATE_M13_FLOOD_BOUND_SECONDS="} {
		j := strings.Index(env, "\n"+name)
		if j < 0 {
			continue
		}
		above := env[strings.LastIndex(env[:j], "\n# gate:m13")+1 : j]
		if !strings.HasPrefix(above, "# gate:m13") || !strings.Contains(above, "provisional until the live part") {
			t.Errorf("harness/versions.env has no comment above %s that names it provisional until the live part", name)
		}
	}
	if info, err := os.Stat("../../scripts/gate-m13-repair.sh"); err != nil || info.Mode()&0o111 == 0 {
		t.Errorf("scripts/gate-m13-repair.sh is missing or not executable: %v", err)
	}
}

// TestGateM13Phase0Checks: gate.sh m13 names itself in its usage, runs the repair checks of M6 to M13 and the image check, then the tests with the pattern
// ^TestM13 and the limits of harness/versions.env, then the token scan. It needs POC_APPROVER, and an empty limit stops it before the tests.
func TestGateM13Phase0Checks(t *testing.T) {
	t.Parallel()
	t.Run("usage", func(t *testing.T) {
		t.Parallel()
		text := readRepoFile(t, "scripts/gate.sh")
		if strings.Count(text, "m12|m13|m15 [go test arguments]") != 2 {
			t.Errorf("the header and the usage message of gate.sh do not both list m13 after m12")
		}
	})
	t.Run("order", func(t *testing.T) {
		t.Parallel()
		r := newGateM13Rig(t)
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m13")
		calls := r.calls()
		if code != 0 {
			t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
		}
		order := []int{callAt(calls, "m6 repair --check"), callAt(calls, "m7 repair --check"), callAt(calls, "m8 repair --check"), callAt(calls, "m9 repair --check"),
			callAt(calls, "m10 repair --check"), callAt(calls, "m11 repair --check"), callAt(calls, "m12 repair --check approver=approver-a"),
			callAt(calls, "m13 repair --check approver=approver-a"), callAt(calls, "kind-dev-cp -n cell-system get statefulset/bundle-store"),
			callAt(calls, "go test", "-run ^TestM13", " -json "), callAt(calls, "scan ")}
		for i := range order {
			if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
				t.Fatalf("want the checks of M6 to M13, the image check, the tests and the token scan in this order (%v):\n%s", order, calls)
			}
		}
		runs := goRuns(calls)
		if len(runs) != 1 || !strings.Contains(runs[0], " -timeout 140m ") || !strings.Contains(runs[0], "-tags e2e") {
			t.Errorf("runs %q, want one run with -timeout 140m", runs)
		}
		if strings.Contains(calls, "m15 repair") || strings.Contains(calls, "kms:serve -- status") {
			t.Errorf("gate m13 ran the check of M15 or the status of kmsd:\n%s", calls)
		}
	})
	t.Run("the other gates", func(t *testing.T) {
		t.Parallel()
		for _, m := range []string{"m10", "m11", "m12"} {
			r := newGateM13Rig(t)
			if _, errOut, code := r.run("gate.sh", []string{m10Approver}, m); code != 0 || strings.Contains(r.calls(), "m13 repair") {
				t.Errorf("%s: exit %d, stderr %q; want a pass with no check of M13:\n%s", m, code, errOut, r.calls())
			}
		}
	})
	t.Run("a failed check", func(t *testing.T) {
		t.Parallel()
		for _, m := range []string{"m6", "m7", "m8", "m9", "m10", "m11", "m12", "m13"} {
			r := newGateM13Rig(t)
			r.state(m+"-check-fail", "")
			out, errOut, code := r.run("gate.sh", []string{m10Approver}, "m13")
			if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(out+errOut, "mise run gate:"+m+":repair") {
				t.Errorf("%s: exit %d, stderr %q; want a stop before the tests that names the repair", m, code, errOut)
			}
		}
	})
	t.Run("no approver", func(t *testing.T) {
		t.Parallel()
		r := newGateM13Rig(t)
		_, errOut, code := r.run("gate.sh", nil, "m13")
		if code != 3 || !strings.Contains(errOut, "POC_APPROVER") || strings.Contains(r.calls(), "repair --check") || len(goRuns(r.calls())) != 0 {
			t.Fatalf("exit %d, stderr %q; want exit 3 that names POC_APPROVER, before every check", code, errOut)
		}
	})
	t.Run("an empty limit", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"GATE_M13_BUDGET_MINUTES", "GATE_M13_TEST_TIMEOUT_MINUTES"} {
			r := newGateM13Rig(t)
			r.setVersion(name, "")
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m13")
			if code == 0 || !strings.Contains(errOut, name+" is empty in harness/versions.env") || len(goRuns(r.calls())) != 0 {
				t.Errorf("%s: exit %d, stderr %q; want a stop before the tests", name, code, errOut)
			}
		}
	})
	t.Run("a token in a log", func(t *testing.T) {
		t.Parallel()
		r := newGateM13Rig(t)
		r.state("scan-hit", "")
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m13")
		if code == 0 || len(goRuns(r.calls())) != 1 || !strings.Contains(errOut, "found a token") {
			t.Fatalf("exit %d, stderr %q; want a failure after the tests", code, errOut)
		}
	})
}

// TestPocGateFastRunsM13: the fast tier runs gate:m13 after its last other gate, gate:m15, and stops there when it fails. The slow tier does not run it.
func TestPocGateFastRunsM13(t *testing.T) {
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
	if _, errOut, code := r.run("poc-gate.sh", nil, "fast"); code != 0 {
		t.Fatalf("exit %d, stderr %s", code, errOut)
	}
	got := gates(r.calls())
	if i15, i13 := indexOf(got, "gate:m15"), indexOf(got, "gate:m13"); i15 < 0 || i13 != i15+1 || i13 != len(got)-1 {
		t.Errorf("gates %v, want gate:m13 right after gate:m15, as the last gate", got)
	}
	r = newM9Rig(t)
	_, errOut, code := r.run("poc-gate.sh", []string{"STUB_FAIL_GATES=gate:m13"}, "fast")
	if got := gates(r.calls()); code == 0 || indexOf(got, "gate:m13") < 0 || !strings.Contains(errOut, "gate:m13 failed") || !strings.Contains(errOut, "gate:m15") {
		t.Errorf("exit %d, gates %v, stderr %q; want a failure that names gate:m13 and lists gate:m15 as passed", code, got, errOut)
	}
	r = newM9Rig(t)
	if _, _, code := r.run("poc-gate.sh", nil, "slow"); code != 0 || indexOf(gates(r.calls()), "gate:m13") >= 0 {
		t.Errorf("the slow tier ran gate:m13:\n%s", r.calls())
	}
}

// m13Mise stands in for mise in the repair tests of M13. It logs each call with CELL. The state in stub/:
//   - spire:rotate-datastore-password runs for CELL=dev-cp, removes build/gate/m13-rotation, and makes every server pod Ready again. rotate-fail makes it fail.
//   - harness:status passes unless status-run-fail exists.
const m13Mise = `#!/usr/bin/env bash
d="$STUB_DIR"
echo "mise $* cell=${CELL:-}" >>"$d/calls"
case "$1 $2" in
  "run spire:rotate-datastore-password")
    [[ "${CELL:-}" == dev-cp && ! -e "$d/rotate-fail" ]] || { echo '{"error":"the rotation failed"}'; exit 1; }
    rm -f "$POC_BUILD_ROOT/gate/m13-rotation" "$d"/server-down-*
    echo '{"rotated":true}' ;;
  "run harness:status")
    [[ ! -e "$d/status-run-fail" ]] || { echo '{"cluster":"dev-cp","ok":false}'; exit 1; }
    echo '{"cluster":"dev-cp","ok":true}' ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

// m13Kubectl plays dev-cp and the clusters for gate-m13-repair.sh. The state in stub/:
//   - ns-<cluster>: the e2e namespaces of the cluster, as namespace/<name> lines. A delete removes a name of the prefix m13-.
//   - server-down-<pod>: the pod is not Ready until the file goes. server-wait-<pod>: the number of reads that still say not Ready.
//   - uncordon-fail: kubectl uncordon fails. ns-list-fail: the list of namespaces fails.
//   - probe-pod-<cluster>-<run>: the UID of the attestprobe pod of the run. A delete of the objects of the run removes it. probe-delete-fail: that delete fails.
//   - agents: the JSON of spire-server agent list (default no agent). evict-fail: spire-server agent evict fails.
//   - np-clusterip: NetworkPolicy spire-system/m13-clusterip-source exists. A delete removes the file. np-delete-fail: that delete fails.
const m13Kubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
d="$STUB_DIR"
ctx="" prev=""
for a in "$@"; do
  [[ "$prev" == --context ]] && ctx="${a#kind-}"
  prev="$a"
done
case " $* " in
  *" get namespaces -l cell.poc.internal/e2e=true -o name "*)
    [[ ! -e "$d/ns-list-fail" ]] || { echo "refused" >&2; exit 1; }
    cat "$d/ns-$ctx" 2>/dev/null; exit 0 ;;
  *" delete namespace "*)
    for a in "$@"; do
      [[ "$a" == m13-* ]] || continue
      grep -vx "namespace/$a" "$d/ns-$ctx" >"$d/ns-$ctx.new" || true
      mv "$d/ns-$ctx.new" "$d/ns-$ctx"
    done ;;
  *" uncordon "*) [[ ! -e "$d/uncordon-fail" ]] || { echo "error: node not found" >&2; exit 1; } ;;
  *" -n cell-identity-system get pods -l cell.poc.internal/attestprobe="*)
    run="$(printf '%s\n' "$*" | sed -n 's/.*cell.poc.internal\/attestprobe=\([^ ]*\).*/\1/p')"
    cat "$d/probe-pod-$ctx-$run" 2>/dev/null; exit 0 ;;
  *" -n cell-identity-system delete jobs,networkpolicies -l cell.poc.internal/attestprobe="*)
    [[ ! -e "$d/probe-delete-fail" ]] || { echo "refused" >&2; exit 1; }
    run="$(printf '%s\n' "$*" | sed -n 's/.*cell.poc.internal\/attestprobe=\([^ ]*\).*/\1/p')"
    rm -f "$d/probe-pod-$ctx-$run" ;;
  *" -n spire-system get pods -l app.kubernetes.io/name=spire-server -o json "*)
    echo '{"items":[{"metadata":{"name":"spire-server-0"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
  *" -n spire-system get networkpolicy m13-clusterip-source --ignore-not-found -o name "*)
    [[ ! -e "$d/np-clusterip" ]] || echo "networkpolicy.networking.k8s.io/m13-clusterip-source" ;;
  *" -n spire-system delete networkpolicy m13-clusterip-source --ignore-not-found "*)
    [[ ! -e "$d/np-delete-fail" ]] || { echo "refused" >&2; exit 1; }
    rm -f "$d/np-clusterip" ;;
  *"/spire-server agent list "*) cat "$d/agents" 2>/dev/null || echo '{"agents":[]}' ;;
  *"/spire-server agent evict "*) [[ ! -e "$d/evict-fail" ]] || { echo "rpc error" >&2; exit 1; } ;;
  *" get pod spire-server-"[0-9]" -o json "*)
    pod="$(printf '%s\n' "$*" | grep -o 'spire-server-[0-9]' | head -n 1)" ready=True
    [[ ! -e "$d/server-down-$pod" ]] || ready=False
    if [[ -e "$d/server-wait-$pod" ]]; then
      n="$(cat "$d/server-wait-$pod")"
      if ((n > 0)); then echo $((n - 1)) >"$d/server-wait-$pod"; ready=False; fi
    fi
    printf '{"metadata":{"name":"%s","uid":"u-%s"},"status":{"conditions":[{"type":"Ready","status":"%s"}]}}\n' "$pod" "$pod" "$ready" ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// newRepairM13Rig is an m9Rig with the stubs that gate-m13-repair.sh calls: mise and kubectl. The rig has no trace, and both servers are Ready.
func newRepairM13Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newM9Rig(t)
	r.write("bin/mise", m13Mise)
	r.write("bin/kubectl", m13Kubectl)
	return r
}

// m13Traces writes every file trace that a stopped run can leave: two cordoned nodes, a rotation that stopped at the step, and a namespace m13- in dev-cell-1 and in
// dev-cp (and m12-keep, m130-keep and x-m13-keep, which stay).
func (r *m9Rig) m13Traces(step string) {
	r.t.Helper()
	r.write("build/gate/m13-cordon", "dev-cp-worker\ndev-cp-worker2\n")
	r.write("build/gate/m13-rotation", "STARTED=2026-12-12T01:02:03Z\nSTEP="+step+"\n")
	r.state("ns-dev-cell-1", "namespace/m13-ab12cd\nnamespace/m12-keep\nnamespace/m130-keep\nnamespace/x-m13-keep\n")
	r.state("ns-dev-cp", "namespace/m13-ef34gh\n")
	r.state("np-clusterip", "")
}

// TestGateM13RepairOrder: gate-m13-repair.sh uncordons the nodes, waits until each server is Ready, finishes the rotation, deletes the m13- namespaces, waits 70 s and
// runs harness:status, in this order. It removes each file.
func TestGateM13RepairOrder(t *testing.T) {
	t.Parallel()
	r := newRepairM13Rig(t)
	r.m13Traces("start")
	r.state("server-wait-spire-server-1", "2\n")
	_, errOut, code := r.run("gate-m13-repair.sh", nil)
	calls := r.calls()
	if code != 0 {
		t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
	}
	order := []int{
		callAt(calls, "kind-dev-cp uncordon dev-cp-worker"),
		callAt(calls, "kind-dev-cp uncordon dev-cp-worker2"),
		callAt(calls, "get pod spire-server-1 -o json"),
		callAt(calls, "mise run spire:rotate-datastore-password", "cell=dev-cp"),
		callAt(calls, "kind-dev-cp", "delete networkpolicy m13-clusterip-source"),
		callAt(calls, "kind-dev-cell-1", "delete namespace m13-ab12cd"),
		callAt(calls, "sleep 70"),
		callAt(calls, "mise run harness:status"),
	}
	for i := range order {
		if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
			t.Fatalf("want uncordon, wait for the servers, rotation, delete of the ClusterIP policy, delete of the namespaces, sleep 70, harness:status in this order (%v):\n%s", order, calls)
		}
	}
	if !strings.Contains(calls, "kind-dev-cp") || callAt(calls, "kind-dev-cp", "delete namespace m13-ef34gh") < 0 || strings.Contains(calls, "m12-keep") || strings.Contains(calls, "m130-keep") || strings.Contains(calls, "x-m13-keep") {
		t.Errorf("the repair did not delete m13-ef34gh of dev-cp, or it touched another prefix:\n%s", calls)
	}
	for _, rel := range []string{"m13-cordon", "m13-rotation"} {
		if r.exists("build/gate/" + rel) {
			t.Errorf("build/gate/%s is still there", rel)
		}
	}
	if r.exists("stub/np-clusterip") {
		t.Error("NetworkPolicy spire-system/m13-clusterip-source is still there")
	}
	if _, errOut, code := r.run("gate-m13-repair.sh", nil, "--check"); code != 0 {
		t.Errorf("--check after the repair: exit %d, stderr %s", code, errOut)
	}
}

// TestGateM13RepairRotationFirst: a rotation that changed the role comes before the wait for the servers, because they can be down for that reason.
func TestGateM13RepairRotationFirst(t *testing.T) {
	t.Parallel()
	for _, step := range []string{"altered", "patched", "restarted-spire-server-0"} {
		r := newRepairM13Rig(t)
		r.m13Traces(step)
		r.state("server-down-spire-server-0", "")
		_, errOut, code := r.run("gate-m13-repair.sh", nil)
		calls := r.calls()
		if code != 0 {
			t.Fatalf("%s: exit %d\nstderr %s\ncalls %s", step, code, errOut, calls)
		}
		rot, wait := callAt(calls, "mise run spire:rotate-datastore-password"), callAt(calls, "get pod spire-server-0 -o json")
		if rot < 0 || wait < rot || callAt(calls, "kind-dev-cp uncordon") > rot {
			t.Errorf("%s: want the uncordon, then the rotation, then the wait for the servers (%d, %d):\n%s", step, rot, wait, calls)
		}
	}
}

// TestGateM13RepairRotationAtStart: a record at the step start with a server that stays down does not stop the repair at the wait. The rotation script decides.
func TestGateM13RepairRotationAtStart(t *testing.T) {
	t.Parallel()
	r := newRepairM13Rig(t)
	r.write("build/gate/m13-rotation", "STARTED=2026-12-12T01:02:03Z\nSTEP=start\n")
	r.state("server-down-spire-server-0", "")
	_, errOut, code := r.run("gate-m13-repair.sh", []string{"GATE_M13_WAIT=10"})
	if code != 0 || callAt(r.calls(), "mise run spire:rotate-datastore-password") < 0 || r.exists("build/gate/m13-rotation") {
		t.Fatalf("exit %d, stderr %s\ncalls %s\nwant the rotation to run and finish", code, errOut, r.calls())
	}
	r = newRepairM13Rig(t)
	r.state("server-down-spire-server-0", "")
	if _, errOut, code := r.run("gate-m13-repair.sh", []string{"GATE_M13_WAIT=10"}); code == 0 || !strings.Contains(errOut, "is still not Ready after 10s") {
		t.Errorf("with no record: exit %d, stderr %q; want a stop at the wait", code, errOut)
	}
}

// TestGateM13RepairWithoutDevCp: with no cluster dev-cp, the repair reads no server pod and does not wait for one.
func TestGateM13RepairWithoutDevCp(t *testing.T) {
	t.Parallel()
	r := newRepairM13Rig(t)
	r.state("ns-dev-cell-1", "namespace/m13-ab12cd\n")
	_, errOut, code := r.run("gate-m13-repair.sh", []string{"STUB_KIND=management dev-cell-1"})
	if code != 0 || strings.Contains(r.calls(), "get pod spire-server") || strings.Contains(r.calls(), "networkpolicy") || callAt(r.calls(), "kind-dev-cell-1", "delete namespace m13-ab12cd") < 0 {
		t.Errorf("exit %d, stderr %s\ncalls %s\nwant no server read, no NetworkPolicy call and the namespace deleted", code, errOut, r.calls())
	}
	if _, errOut, code := r.run("gate-m13-repair.sh", []string{"STUB_KIND=management dev-cell-1"}, "--check"); code != 0 || strings.Contains(r.calls(), "networkpolicy") {
		t.Errorf("--check: exit %d, stderr %s\ncalls %s\nwant a pass with no NetworkPolicy call", code, errOut, r.calls())
	}
}

// TestGateM13RefillWaitCoversTheSourceBucket: the default of GATE_M13_REFILL_WAIT is at least per_source_failures x per_source_refill of server.conf plus 10 s.
func TestGateM13RefillWaitCoversTheSourceBucket(t *testing.T) {
	t.Parallel()
	conf := readRepoFile(t, "components/spire-server/server.conf")
	failures := regexp.MustCompile(`per_source_failures\s*=\s*(\d+)`).FindStringSubmatch(conf)
	refill := regexp.MustCompile(`per_source_refill\s*=\s*"(\d+)s"`).FindStringSubmatch(conf)
	def := regexp.MustCompile(`GATE_M13_REFILL_WAIT:-(\d+)`).FindStringSubmatch(readRepoFile(t, "scripts/gate-m13-repair.sh"))
	if failures == nil || refill == nil || def == nil {
		t.Fatalf("a value is missing: failures %v, refill %v, default %v", failures, refill, def)
	}
	f, _ := strconv.Atoi(failures[1])
	rf, _ := strconv.Atoi(refill[1])
	d, _ := strconv.Atoi(def[1])
	if d < f*rf+10 {
		t.Errorf("the default wait is %d s, want at least %d x %d + 10 s", d, f, rf)
	}
}

// TestGateM13RepairSteps: each step runs only for its own trace, and a failed step keeps its file and names the repair again.
func TestGateM13RepairSteps(t *testing.T) {
	t.Parallel()
	t.Run("no trace", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		_, errOut, code := r.run("gate-m13-repair.sh", nil)
		if code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		for _, bad := range []string{"uncordon", "rotate-datastore-password", "delete namespace"} {
			if strings.Contains(r.calls(), bad) {
				t.Errorf("the repair ran %q with no trace:\n%s", bad, r.calls())
			}
		}
		if !strings.Contains(r.calls(), "sleep 70") || !strings.Contains(r.calls(), "mise run harness:status") {
			t.Errorf("no wait of 70 s or no harness:status:\n%s", r.calls())
		}
	})
	t.Run("the refill wait", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		if _, errOut, code := r.run("gate-m13-repair.sh", []string{"GATE_M13_REFILL_WAIT=7"}); code != 0 || !strings.Contains(r.calls(), "sleep 7\n") || strings.Contains(r.calls(), "sleep 70") {
			t.Errorf("exit %d, stderr %s; want a wait of 7 s\n%s", code, errOut, r.calls())
		}
	})
	for _, tc := range []struct {
		name  string
		setup func(r *m9Rig)
		file  string
		want  string
	}{
		{"uncordon fails", func(r *m9Rig) { r.m13Traces("start"); r.state("uncordon-fail", "") }, "m13-cordon", "could not uncordon the node dev-cp-worker"},
		{"a server stays down", func(r *m9Rig) {
			r.write("build/gate/m13-cordon", "dev-cp-worker\n")
			r.state("server-down-spire-server-0", "")
		}, "", "is still not Ready after"},
		{"the rotation fails", func(r *m9Rig) { r.m13Traces("start"); r.state("rotate-fail", "") }, "m13-rotation", "spire:rotate-datastore-password failed"},
		{"the ClusterIP policy delete fails", func(r *m9Rig) { r.state("np-clusterip", ""); r.state("np-delete-fail", "") }, "", "could not delete the NetworkPolicy spire-system/m13-clusterip-source of dev-cp"},
		{"a namespace stays", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/m13-ab12cd\n") }, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM13Rig(t)
			tc.setup(r)
			if tc.name == "a namespace stays" {
				r.write("bin/kubectl", strings.Replace(m13Kubectl, `mv "$d/ns-$ctx.new" "$d/ns-$ctx"`, `:`, 1))
			}
			_, errOut, code := r.run("gate-m13-repair.sh", []string{"GATE_M13_WAIT=10"})
			if tc.name == "a namespace stays" {
				tc.want = "a test namespace m13-* is still there after 10s"
			}
			if code == 0 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "Run: mise run gate:m13:repair again") {
				t.Errorf("exit %d, stderr %q; want a failure that says %q and names the repair again", code, errOut, tc.want)
			}
			if tc.file != "" && !r.exists("build/gate/"+tc.file) {
				t.Errorf("build/gate/%s is gone after a failed step", tc.file)
			}
			if strings.Contains(r.calls(), "harness:status") || strings.Contains(r.calls(), "sleep 70") {
				t.Errorf("the repair went on after a failed step:\n%s", r.calls())
			}
		})
	}
	t.Run("a line that is no node", func(t *testing.T) {
		t.Parallel()
		for _, args := range [][]string{nil, {"--check"}} {
			r := newRepairM13Rig(t)
			r.write("build/gate/m13-cordon", "dev-cp-worker\n--all\n")
			_, errOut, code := r.run("gate-m13-repair.sh", nil, args...)
			if code == 0 || !strings.Contains(errOut, "'--all', which is no node name") || strings.Contains(r.calls(), "uncordon") || !r.exists("build/gate/m13-cordon") {
				t.Errorf("%v: exit %d, stderr %q, calls:\n%s\nwant a stop that uncordons nothing and keeps the file", args, code, errOut, r.calls())
			}
		}
	})
}

// TestGateM13RepairCheck: --check reports each trace with the repair command, changes nothing, and passes with no trace.
func TestGateM13RepairCheck(t *testing.T) {
	t.Parallel()
	mutations := []string{"uncordon", "rotate-datastore-password", "delete namespace", "delete networkpolicy", "delete jobs", "agent evict", "sleep", "harness:status"}
	t.Run("no trace", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		if _, errOut, code := r.run("gate-m13-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
	})
	for _, tc := range []struct {
		name  string
		setup func(r *m9Rig)
		want  string
	}{
		{"cordon", func(r *m9Rig) { r.write("build/gate/m13-cordon", "dev-cp-worker\n") }, "build/gate/m13-cordon names the node dev-cp-worker"},
		{"rotation", func(r *m9Rig) { r.write("build/gate/m13-rotation", "STEP=altered\n") }, "build/gate/m13-rotation exists"},
		{"a server not Ready", func(r *m9Rig) { r.state("server-down-spire-server-1", "") }, "the SPIRE server spire-server-1 of dev-cp is not Ready"},
		{"namespace", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/m13-ab12cd\n") }, "dev-cell-1 holds the test namespace m13-ab12cd"},
		{"another prefix", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/m12-ab12cd\n") }, ""},
		{"a longer prefix", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/m130-keep\n") }, ""},
		{"a prefix inside the name", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/x-m13-keep\n") }, ""},
		{"probes", func(r *m9Rig) { r.write("build/gate/m13-probes", m13ProbeA+"\n") }, "build/gate/m13-probes names the attestprobe run aaaa1111 of dev-cell-1"},
		{"the ClusterIP policy", func(r *m9Rig) { r.state("np-clusterip", "") }, "dev-cp holds the NetworkPolicy spire-system/m13-clusterip-source"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM13Rig(t)
			tc.setup(r)
			_, errOut, code := r.run("gate-m13-repair.sh", nil, "--check")
			if tc.want == "" {
				if code != 0 {
					t.Errorf("exit %d, stderr %q; want a pass", code, errOut)
				}
				return
			}
			if code != 1 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "Run: mise run gate:m13:repair") {
				t.Errorf("exit %d, stderr %q; want a failure that says %q and names the repair", code, errOut, tc.want)
			}
			for _, bad := range mutations {
				if strings.Contains(r.calls(), bad) {
					t.Errorf("--check ran %q:\n%s", bad, r.calls())
				}
			}
			for _, f := range []string{"m13-cordon", "m13-rotation", "m13-probes"} {
				if strings.Contains(tc.name, strings.TrimPrefix(f, "m13-")) && !r.exists("build/gate/"+f) {
					t.Errorf("--check removed build/gate/%s", f)
				}
			}
		})
	}
	t.Run("a bad server count", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		r.write("cells/dev-cp.env", strings.Replace(r.read("cells/dev-cp.env"), "SPIRE_SERVER_REPLICAS=2", "SPIRE_SERVER_REPLICAS=0", 1))
		_, errOut, code := r.run("gate-m13-repair.sh", nil, "--check")
		if code == 0 || !strings.Contains(errOut, "is not a server count") {
			t.Errorf("exit %d, stderr %q; want a failure for the server count", code, errOut)
		}
	})
	t.Run("usage", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		if _, errOut, code := r.run("gate-m13-repair.sh", nil, "--fix"); code == 0 || !strings.Contains(errOut, "usage") {
			t.Errorf("exit %d, stderr %q; want a usage message", code, errOut)
		}
	})
}

const (
	m13UIDA   = "11111111-2222-3333-4444-555555555555"
	m13UIDB   = "66666666-7777-8888-9999-000000000000"
	m13UIDM2  = "abababab-cdcd-efef-0101-232323232323"
	m13ProbeA = "dev-cell-1 aaaa1111 " + m13UIDA
	m13ProbeB = "dev-cell-1 bbbb2222 -"
)

// m13ProbeTraces writes two attestprobe runs of an M13 test to build/gate/m13-probes, one with the pod UID and one whose UID is on its live pod. The agent list
// holds their agents, the agent of a running M2 probe (pod m13UIDM2, run label cccc3333), an agent of another cell with the UID of the first run, and a real agent.
func (r *m9Rig) m13ProbeTraces() {
	r.t.Helper()
	r.write("build/gate/m13-probes", m13ProbeA+"\n"+m13ProbeB+"\n")
	r.state("probe-pod-dev-cell-1-bbbb2222", m13UIDB)
	r.state("probe-pod-dev-cell-1-cccc3333", m13UIDM2)
	agent := func(path string) string {
		return `{"id":{"trust_domain":"dev.env.poc.internal","path":"` + path + `"},"x509svid_expires_at":"1800000000"}`
	}
	r.state("agents", `{"agents":[`+strings.Join([]string{
		agent("/spire/agent/cluster_jwt/dev-cell-1/" + m13UIDA + "/" + strings.Repeat("a", 32)),
		agent("/spire/agent/cluster_jwt/dev-cell-1/" + m13UIDA + "/" + strings.Repeat("b", 32)),
		agent("/spire/agent/cluster_jwt/dev-cell-1/" + m13UIDB + "/" + strings.Repeat("c", 32)),
		agent("/spire/agent/cluster_jwt/dev-cell-1/" + m13UIDM2 + "/" + strings.Repeat("d", 32)),
		agent("/spire/agent/cluster_jwt/dev-cell-2/" + m13UIDA + "/" + strings.Repeat("e", 32)),
		agent("/spire/agent/k8s_psat/dev-cp/pod/u-envd"),
	}, ",")+`]}`)
}

// TestGateM13RepairProbes: for each run of build/gate/m13-probes, the repair deletes the Job and the NetworkPolicy of that run label only, and evicts the agents of
// that probe pod only, after the namespaces and before the refill wait. A run with no UID in its line takes the UID of its pod. The objects and the agent of a
// running M2 probe stay. A failed step keeps the file, and --check reports each line.
func TestGateM13RepairProbes(t *testing.T) {
	t.Parallel()
	t.Run("repair", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		r.m13ProbeTraces()
		r.state("ns-dev-cell-1", "namespace/m13-ab12cd\n")
		_, errOut, code := r.run("gate-m13-repair.sh", nil)
		calls := r.calls()
		if code != 0 {
			t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
		}
		order := []int{
			callAt(calls, "kind-dev-cell-1", "delete namespace m13-ab12cd"),
			callAt(calls, "kind-dev-cell-1 -n cell-identity-system delete jobs,networkpolicies -l cell.poc.internal/attestprobe=aaaa1111 "),
			callAt(calls, "spire-server agent evict", m13UIDA+"/"+strings.Repeat("a", 32)),
			callAt(calls, "kind-dev-cell-1 -n cell-identity-system get pods -l cell.poc.internal/attestprobe=bbbb2222 "),
			callAt(calls, "kind-dev-cell-1 -n cell-identity-system delete jobs,networkpolicies -l cell.poc.internal/attestprobe=bbbb2222 "),
			callAt(calls, "spire-server agent evict", m13UIDB+"/"+strings.Repeat("c", 32)),
			callAt(calls, "sleep 70"),
			callAt(calls, "mise run harness:status"),
		}
		for i := range order {
			if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
				t.Fatalf("want the namespaces, run aaaa1111, run bbbb2222 (UID from its pod), the refill wait and harness:status in this order (%v):\n%s", order, calls)
			}
		}
		evicts := 0
		for _, l := range strings.Split(calls, "\n") {
			if strings.Contains(l, "spire-server agent evict") {
				evicts++
			}
		}
		if evicts != 3 {
			t.Errorf("want 3 evicts (two agents of %s, one of %s), got %d:\n%s", m13UIDA, m13UIDB, evicts, calls)
		}
		for _, keep := range []string{"cccc3333", m13UIDM2, "dev-cell-2/" + m13UIDA, "k8s_psat", "attestprobe -o", "attestprobe --"} {
			if strings.Contains(calls, keep) {
				t.Errorf("the repair touched %q, which belongs to no M13 run:\n%s", keep, calls)
			}
		}
		if r.exists("build/gate/m13-probes") {
			t.Errorf("build/gate/m13-probes is still there: %q", r.read("build/gate/m13-probes"))
		}
		if _, errOut, code := r.run("gate-m13-repair.sh", nil, "--check"); code != 0 {
			t.Errorf("--check after the repair: exit %d, stderr %s", code, errOut)
		}
	})
	t.Run("check", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		r.m13ProbeTraces()
		_, errOut, code := r.run("gate-m13-repair.sh", nil, "--check")
		for _, want := range []string{"the attestprobe run aaaa1111 of dev-cell-1 (pod " + m13UIDA + ")", "the attestprobe run bbbb2222 of dev-cell-1 (pod -)"} {
			if code != 1 || !strings.Contains(errOut, want) {
				t.Errorf("exit %d, stderr %q; want a failure that says %q", code, errOut, want)
			}
		}
		if strings.Contains(r.calls(), "attestprobe") || strings.Contains(r.calls(), "agent ") || !r.exists("build/gate/m13-probes") {
			t.Errorf("--check read or changed the probe objects:\n%s", r.calls())
		}
	})
	t.Run("a run with no pod left", func(t *testing.T) {
		t.Parallel()
		r := newRepairM13Rig(t)
		r.write("build/gate/m13-probes", m13ProbeB+"\n")
		_, errOut, code := r.run("gate-m13-repair.sh", nil)
		calls := r.calls()
		if code != 0 || callAt(calls, "delete jobs,networkpolicies -l cell.poc.internal/attestprobe=bbbb2222 ") < 0 || strings.Contains(calls, "agent list") ||
			!strings.Contains(errOut, "has no probe pod left") || r.exists("build/gate/m13-probes") {
			t.Errorf("exit %d, stderr %q\ncalls %s\nwant the objects deleted, no agent read, and the line removed", code, errOut, calls)
		}
	})
	for _, tc := range []struct{ name, fail, want string }{
		{"the delete fails", "probe-delete-fail", "could not delete the attestprobe objects of the run aaaa1111 in dev-cell-1"},
		{"an evict fails", "evict-fail", "could not evict the probe agent spiffe://dev.env.poc.internal/spire/agent/cluster_jwt/dev-cell-1/" + m13UIDA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM13Rig(t)
			r.m13ProbeTraces()
			r.state(tc.fail, "")
			_, errOut, code := r.run("gate-m13-repair.sh", nil)
			if code == 0 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "Run: mise run gate:m13:repair again") {
				t.Errorf("exit %d, stderr %q; want a failure that says %q and names the repair again", code, errOut, tc.want)
			}
			if got := r.read("build/gate/m13-probes"); !strings.Contains(got, m13ProbeA) || !strings.Contains(got, m13ProbeB) {
				t.Errorf("build/gate/m13-probes lost a line after a failed step: %q", got)
			}
			if strings.Contains(r.calls(), "harness:status") || strings.Contains(r.calls(), "sleep 70") {
				t.Errorf("the repair went on after a failed step:\n%s", r.calls())
			}
		})
	}
	t.Run("a line that is no run", func(t *testing.T) {
		t.Parallel()
		for _, line := range []string{"dev-cell-1 aaaa1111", "dev-cell-1 --all -", "dev-cell-1 aaaa1111 " + m13UIDA + " x", "Dev-cell-1 aaaa1111 -"} {
			for _, args := range [][]string{nil, {"--check"}} {
				r := newRepairM13Rig(t)
				r.write("build/gate/m13-probes", m13ProbeA+"\n"+line+"\n")
				_, errOut, code := r.run("gate-m13-repair.sh", nil, args...)
				if code == 0 || !strings.Contains(errOut, "which is not <cell> <run> <pod UID or ->") || strings.Contains(r.calls(), "delete jobs") ||
					strings.Contains(r.calls(), "agent evict") || !r.exists("build/gate/m13-probes") {
					t.Errorf("%q %v: exit %d, stderr %q, calls:\n%s\nwant a stop that deletes nothing and keeps the file", line, args, code, errOut, r.calls())
				}
			}
		}
	})
}

// TestGateM13ClusterIPPolicyNamed: gate-m13-repair.sh deletes the NetworkPolicy of spire-system by the name that TestM13ClusterIPSource gives it.
func TestGateM13ClusterIPPolicyNamed(t *testing.T) {
	t.Parallel()
	const name = "m13-clusterip-source"
	if !strings.Contains(readRepoFile(t, "scripts/gate-m13-repair.sh"), "\nclusterip_policy=\""+name+"\"\n") {
		t.Errorf("gate-m13-repair.sh does not set clusterip_policy=%q", name)
	}
	if !regexp.MustCompile(`\bm13ClusterIPPolicy\s*=\s*"` + name + `"`).MatchString(readRepoFile(t, "test/e2e/m13_limits_test.go")) {
		t.Errorf("test/e2e/m13_limits_test.go does not set m13ClusterIPPolicy = %q", name)
	}
}
