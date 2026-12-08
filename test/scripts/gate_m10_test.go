package scripts

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// m10Pub is a public key in the form that approvers.sh accepts: 32 bytes as standard base64.
const m10Pub = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="

// m10Approver is the approver that the gate tests choose.
const m10Approver = "POC_APPROVER=approver-a"

// newGateM10Rig is an m9Rig with stubs for the scripts that gate.sh m10 calls: the repair checks of M6 to M10 and the token scan. A stub of
// gate-m10-repair.sh records the approver that it saw. stub/<m>-check-fail makes the check of milestone <m> fail.
func newGateM10Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newGateM9Rig(t)
	if err := os.Remove(filepath.Join(r.root, ".envrc.local")); err != nil {
		t.Fatal(err)
	}
	r.write("scripts/gate-m10-repair.sh", "#!/usr/bin/env bash\necho \"m10 repair $* approver=${POC_APPROVER:-}\" >>\"$STUB_DIR/calls\"\n"+
		"[[ ! -e \"$STUB_DIR/m10-check-fail\" ]] || { echo 'a trace of m10. Run: mise run gate:m10:repair'; exit 1; }\n")
	return r
}

// TestGateM10Pattern: gate.sh m10 runs one go test with the pattern ^TestM10 and the timeout of harness/versions.env, then scans the logs
// for a token. A failed test still gets the scan, and a token fails the run after the tests.
func TestGateM10Pattern(t *testing.T) {
	t.Parallel()
	t.Run("a passing run", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10")
		runs := goRuns(r.calls())
		if code != 0 || len(runs) != 1 {
			t.Fatalf("exit %d, %d runs, stderr %s\ncalls %s", code, len(runs), errOut, r.calls())
		}
		if !strings.Contains(runs[0], " -run ^TestM10") || !strings.Contains(runs[0], " -timeout 130m ") || !strings.Contains(runs[0], "-tags e2e") {
			t.Errorf("run %q, want -run ^TestM10 and -timeout 130m", runs[0])
		}
		if !strings.Contains(r.calls(), "scan ") {
			t.Errorf("no token scan:\n%s", r.calls())
		}
	})
	t.Run("the arguments after the milestone", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		if _, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10", "-run", "TestM10Floor"); code != 0 || !strings.Contains(strings.Join(goRuns(r.calls()), "\n"), " TestM10Floor") {
			t.Fatalf("exit %d, stderr %s, calls %s; want the arguments passed to go test", code, errOut, r.calls())
		}
	})
	t.Run("a failed test", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		_, _, code := r.run("gate.sh", []string{m10Approver, "STUB_FAIL_TESTS=TestM10"}, "m10")
		if code == 0 || !strings.Contains(r.calls(), "scan ") {
			t.Errorf("exit %d; want a failure, and the token scan after the tests:\n%s", code, r.calls())
		}
	})
	t.Run("a token in a log", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		r.state("scan-hit", "")
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10")
		if code == 0 || len(goRuns(r.calls())) != 1 || !strings.Contains(errOut, "found a token") {
			t.Fatalf("exit %d, stderr %q; want a failure after the tests", code, errOut)
		}
	})
	t.Run("the slow lifetime", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		r.marker("1h")
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10")
		if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(errOut, "mise run gate:m9:repair") {
			t.Fatalf("exit %d, stderr %q; want a refusal that names gate:m9:repair", code, errOut)
		}
	})
}

// TestGateM10PhaseZero: Phase 0 runs the repair checks of M6, M7, M8, M9 and M10 in order, then the image check of M8, then the tests and the token scan.
// A failed check stops the run before the tests and names its repair. A stale image stops it too, and it asks for no agent-ban.
func TestGateM10PhaseZero(t *testing.T) {
	t.Parallel()
	t.Run("order", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10")
		calls := r.calls()
		if code != 0 {
			t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
		}
		order := []int{callAt(calls, "m6 repair --check"), callAt(calls, "m7 repair --check"), callAt(calls, "m8 repair --check"), callAt(calls, "m9 repair --check"),
			callAt(calls, "m10 repair --check"), callAt(calls, "kind-dev-cp -n cell-system get statefulset/bundle-store"), callAt(calls, "go test", "-run ^TestM10", " -json "), callAt(calls, "scan ")}
		for i := range order {
			if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
				t.Fatalf("want the checks of M6 to M10, the image check, the tests and the token scan in this order (%v):\n%s", order, calls)
			}
		}
		for _, want := range []string{"kind-dev-cp -n envd-system get deployment/envd", "kind-dev-cell-1 -n cell-identity-system get deployment/celld",
			"kind-dev-cell-2 -n argocd get deployment/argocd-repo-server", "kind-dev-cp -n argocd get deployment/argocd-repo-server"} {
			if !strings.Contains(calls, want) {
				t.Errorf("the image check did not read %q", want)
			}
		}
		if strings.Contains(calls, "m15 repair") {
			t.Errorf("gate m10 ran the check of M15:\n%s", calls)
		}
	})
	t.Run("a failed check", func(t *testing.T) {
		t.Parallel()
		for _, m := range []string{"m6", "m7", "m8", "m9", "m10"} {
			r := newGateM10Rig(t)
			r.state(m+"-check-fail", "")
			out, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10")
			if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(out+errOut, "mise run gate:"+m+":repair") {
				t.Errorf("%s: exit %d, stderr %q; want a stop before the tests that names the repair", m, code, errOut)
			}
		}
	})
	t.Run("a stale image", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		r.state("stale", "cell-system statefulset/bundle-store dev-cell-1")
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10")
		if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(errOut, "CELL=dev-cell-1 mise run cell:up") {
			t.Fatalf("exit %d, stderr %q; want a stop before the tests", code, errOut)
		}
	})
}

// TestGateM10Approver: gate.sh m10 exports POC_APPROVER to its checks, from the environment or from .envrc.local, and it has no default. Without it, the gate
// stops with status 3 before any check and test.
func TestGateM10Approver(t *testing.T) {
	t.Parallel()
	t.Run("from the environment", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		if _, errOut, code := r.run("gate.sh", []string{"POC_APPROVER=approver-b"}, "m10"); code != 0 || !strings.Contains(r.calls(), "m10 repair --check approver=approver-b") {
			t.Fatalf("exit %d, stderr %q, calls %s; want the approver in the check", code, errOut, r.calls())
		}
	})
	t.Run("from .envrc.local", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		r.write(".envrc.local", "export POC_APPROVER='approver-c'\n")
		if _, errOut, code := r.run("gate.sh", nil, "m10"); code != 0 || !strings.Contains(r.calls(), "m10 repair --check approver=approver-c") {
			t.Fatalf("exit %d, stderr %q, calls %s; want the approver of .envrc.local in the check", code, errOut, r.calls())
		}
	})
	t.Run("unset", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		_, errOut, code := r.run("gate.sh", nil, "m10")
		if code != 3 || !strings.Contains(errOut, "POC_APPROVER") || strings.Contains(r.calls(), "repair --check") || len(goRuns(r.calls())) != 0 {
			t.Fatalf("exit %d, stderr %q, calls %s; want exit 3 that names POC_APPROVER, before every check", code, errOut, r.calls())
		}
	})
	t.Run("a file that sets nothing", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		r.write(".envrc.local", "export POC_AUTHOR=x\n")
		if _, _, code := r.run("gate.sh", nil, "m10"); code != 3 {
			t.Fatalf("exit %d, want 3", code)
		}
	})
}

// TestGateM10Budget: harness/versions.env holds the limits of M10 that the live runs set, 65 minutes and a timeout of 130 minutes. No line keeps the
// provisional mark. gate.sh m10 stops before every check and test when one is empty, and it passes a changed timeout on.
func TestGateM10Budget(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../harness/versions.env")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	for _, want := range []string{"GATE_M10_BUDGET_MINUTES=65", "GATE_M10_TEST_TIMEOUT_MINUTES=130"} {
		if !strings.Contains(text, "\n"+want+"\n") {
			t.Errorf("harness/versions.env lacks the line %q", want)
		}
	}
	if strings.Contains(text, "provisional until two clean live runs") {
		t.Errorf("harness/versions.env still marks the limits of M10 as provisional")
	}
	for _, name := range []string{"GATE_M10_BUDGET_MINUTES", "GATE_M10_TEST_TIMEOUT_MINUTES"} {
		t.Run("empty "+name, func(t *testing.T) {
			t.Parallel()
			r := newGateM10Rig(t)
			r.setVersion(name, "")
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10")
			if code == 0 || !strings.Contains(errOut, name+" is empty in harness/versions.env") || strings.Contains(r.calls(), "repair --check") || len(goRuns(r.calls())) != 0 {
				t.Fatalf("exit %d, stderr %q; want a stop that names %s before every check and test", code, errOut, name)
			}
		})
	}
	t.Run("another timeout", func(t *testing.T) {
		t.Parallel()
		r := newGateM10Rig(t)
		r.setVersion("GATE_M10_TEST_TIMEOUT_MINUTES", "260")
		if _, errOut, code := r.run("gate.sh", []string{m10Approver}, "m10"); code != 0 || !strings.Contains(strings.Join(goRuns(r.calls()), "\n"), " -timeout 260m ") {
			t.Fatalf("exit %d, stderr %q, calls %s; want -timeout 260m", code, errOut, r.calls())
		}
	})
}

// m10Mise stands in for mise in the repair tests of M10. The state in stub/:
//   - dir-ids: the IDs that the directory of mgmtd holds (default approver-a approver-b approver-c). mgmt -- approvers get prints them in the payload
//     of the envelope, with a pending proposal while stub/pending exists, and fails with no_directory while stub/no-directory exists.
//     mgmt -- approvers restore drops stub/pending.
//   - mgmt-version: the directory version of mgmtd as <epoch>.<counter> (default none). cell-versions: one "<cell> <version or none>" line for each bound
//     cell, shown for the first gap-reads reads of mgmt -- status (default 1000), and the version of mgmtd after that.
//   - ops: one "<id> <state> <served>" line for each bundle.apply operation. A line with the state open shows for the first open-reads reads of
//     the list, and no more after that. op close removes the line of an expired operation. stub/op-list-fail makes the list fail.
//   - <name>-fail: the call fails, for restore, propose, publish and status.
const m10Mise = `#!/usr/bin/env bash
d="$STUB_DIR"
echo "mise $* approver=${POC_APPROVER:-} cell=${CELL:-}" >>"$d/calls"
case "$1 $2 $3" in
  "run approvers --")
    case "$4" in
      restore) [[ ! -e "$d/restore-fail" ]] || { echo '{"error":"nothing to restore"}'; exit 1; }; echo '{"restored":true}' ;;
      propose) [[ ! -e "$d/propose-fail" ]] || { echo '{"error":"mgmtd holds a pending directory"}'; exit 1; }; echo '{"proposed":true}' ;;
      *) echo "unexpected approvers call: $*" >&2; exit 2 ;;
    esac ;;
  "run mgmt --")
    case "$4" in
      approvers)
        case "$5" in
          get)
            [[ ! -e "$d/no-directory" ]] || { echo '{"error":"no_directory"}'; exit 1; }
            ids="$(cat "$d/dir-ids" 2>/dev/null || echo "approver-a approver-b approver-c")"
            jq -nc --arg ids "$ids" --argjson pending "$([[ -e "$d/pending" ]] && echo '{"payload":"x"}' || echo null)" \
              '{version: {epoch: 1, counter: 3}, envelope: {payload: ({approvers: [$ids | split(" ")[] | select(length > 0) | {id: .}]} | tojson | @base64)}, pending: $pending}' ;;
          restore) cat >/dev/null; rm -f "$d/pending"; echo '{"restored":true}' ;;
          *) echo "unexpected approvers call: $*" >&2; exit 2 ;;
        esac ;;
      status)
        [[ ! -e "$d/status-fail" ]] || { echo '{"error":"mgmtd is not Ready"}'; exit 1; }
        mv_="$(cat "$d/mgmt-version" 2>/dev/null || true)"
        reads="$(cat "$d/gap-reads" 2>/dev/null || echo 1000)"
        lines=""
        if [[ -s "$d/cell-versions" && "$reads" -gt 0 ]]; then lines="$(cat "$d/cell-versions")"; echo $((reads - 1)) >"$d/gap-reads"
        elif [[ -n "$mv_" ]]; then lines="$(printf 'dev-cell-1 %s\ndev-cell-2 %s\n' "$mv_" "$mv_")"; fi
        jq -nc --arg mv "$mv_" --arg lines "$lines" --argjson now "$(cat "$d/now")" 'def v: if . == "none" or . == "" then null else {epoch: (split(".")[0] | tonumber), counter: (split(".")[1] | tonumber)} end;
          {approvers: ($mv | v), cells: [$lines | split("\n")[] | select(length > 0) | split(" ") | {name: .[0], bound: true, lastStatusAt: ($now | todate), approvers: (.[1] | v)}]}' ;;
      op)
        case "$5" in
          list)
            [[ ! -e "$d/op-list-fail" ]] || { echo '{"error":"mgmtd is not Ready"}'; exit 1; }
            reads="$(cat "$d/open-reads" 2>/dev/null || echo 0)"
            jq -Rn --argjson reads "$reads" '{ops: [inputs | select(length > 0) | split(" ") | select(.[1] != "open" or $reads > 0)
              | {id: .[0], cell: "dev-cell-1", kind: "bundle.apply", state: .[1], served: (.[2] == "true")}]}' "$d/ops" 2>/dev/null || echo '{"ops":[]}'
            ((reads <= 0)) || echo $((reads - 1)) >"$d/open-reads" ;;
          close) grep -v "^$6 " "$d/ops" >"$d/ops.new"; mv "$d/ops.new" "$d/ops"; echo '{"closed":true}' ;;
          *) echo "unexpected op call: $*" >&2; exit 2 ;;
        esac ;;
      *) echo "unexpected mgmt call: $*" >&2; exit 2 ;;
    esac ;;
  "run bundle --")
    [[ ! -e "$d/publish-fail" ]] || { echo "error: bundle_open: a set is open" >&2; echo "[bundle] ERROR task failed" >&2; exit 1; }
    echo '{"outcome":"applied"}' ;;
  "run cell:restart"*) ;;
  "run harness:status "*|"run harness:status")
    [[ ! -e "$d/status-run-fail" ]] || { echo '{"cluster":"dev-cp","ok":false}'; exit 1; }
    echo '{"cluster":"dev-cp","ok":true}' ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

// m10Kubectl stands in for kubectl in the repair tests of M10. It lists the e2e namespaces of stub/ns-<cluster>, and a delete removes a name of the
// prefix m10- from that file, unless stub/ns-stuck exists. The guard annotation of ConfigMap bundle-state is the content of stub/guard-<cluster>,
// and an annotate that ends in a minus removes that file. The Applications of argocd are the lines of stub/apps-<cluster>, and a line
// <namespace> in stub/marker-<cluster> means that the ConfigMap m10-marker exists in that namespace.
const m10Kubectl = `#!/usr/bin/env bash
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
    [[ ! -e "$d/ns-stuck" ]] || exit 0
    for a in "$@"; do
      [[ "$a" == m10-* ]] || continue
      grep -vx "namespace/$a" "$d/ns-$ctx" >"$d/ns-$ctx.new" || true
      mv "$d/ns-$ctx.new" "$d/ns-$ctx"
    done ;;
  *" -n argocd get applications -o json "*)
    { cat "$d/apps-$ctx" 2>/dev/null || true; } | jq -Rsc '{items: (split("\n") | map(select(. != "") | {metadata: {name: .}}))}'; exit 0 ;;
  *" delete configmap -l cell.poc.internal/e2e=true --field-selector metadata.name=m10-marker "*)
    ns=""; prev=""
    for a in "$@"; do [[ "$prev" == -n ]] && ns="$a"; prev="$a"; done
    grep -vx -- "$ns" "$d/marker-$ctx" >"$d/marker-$ctx.new" 2>/dev/null || true
    mv "$d/marker-$ctx.new" "$d/marker-$ctx" 2>/dev/null || true; exit 0 ;;
  *" get configmap m10-marker "*)
    ns=""; prev=""
    for a in "$@"; do [[ "$prev" == -n ]] && ns="$a"; prev="$a"; done
    if grep -qx -- "$ns" "$d/marker-$ctx" 2>/dev/null; then echo configmap/m10-marker; fi; exit 0 ;;
  *" get configmap bundle-state "*) cat "$d/guard-$ctx" 2>/dev/null; exit 0 ;;
  *" annotate configmap bundle-state cell.poc.internal/root-guard- "*) rm -f "$d/guard-$ctx" ;;
  *" patch configmap approval-state "*)
    case " $* " in *" --field-manager=harness-floor "*) ;; *) echo "approval-state patch without --field-manager=harness-floor: $*" >&2; exit 2 ;; esac
    prev=""
    for a in "$@"; do
      [[ "$prev" == -p ]] && jq -r '.data["floor.json"]' <<<"$a" >"$d/floor-$ctx"
      prev="$a"
    done ;;
  *" get configmap approval-state "*) cat "$d/floor-$ctx" 2>/dev/null; exit 0 ;;
  *" patch deployment/celld --subresource=scale "*|*" wait --for=delete pod "*|*" rollout status deployment/celld "*) ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// newRepairM10Rig is an m9Rig with the stubs that gate-m10-repair.sh calls: mise, kubectl, the partition tool, and a keys.env that holds
// approver-c as an application approver.
func newRepairM10Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newM9Rig(t)
	r.write("bin/mise", m10Mise)
	r.write("bin/kubectl", m10Kubectl)
	r.write("scripts/partition.sh", m9PartitionStub)
	r.state("ops", "")
	r.write("build/approvers/keys.env", fmt.Sprintf("APPROVER_APPROVER_C_NAME=remote/approver-c\nAPPROVER_APPROVER_C_PUB=%s\nAPPROVER_APPROVER_C_ROLES=app\n", m10Pub))
	return r
}

// m10Traces writes every trace that a stopped run can leave: a cut, a forced directory, a removed approver, an expired and an open operation, a
// recorded target, a guard pause in dev-cell-2 and a namespace m10- in dev-cell-1 and in dev-cp.
func (r *m9Rig) m10Traces() {
	r.t.Helper()
	r.state("cuts", "dev-cell-2-control-plane gate-m9-cut-0a1b2c3d\n")
	r.write("build/gate/m10-forced", "2026-12-01T10:00:00Z\n")
	r.write("build/gate/m10-removed", "approver-c\n")
	r.state("dir-ids", "approver-a approver-b\n")
	r.state("ops", "0123456789abcdef0123456789abcdef expired true\nfedcba9876543210fedcba9876543210 open true\n")
	r.state("open-reads", "2\n")
	r.write("build/gate/m10-targets", "dev-cell-1\n")
	r.write("build/gate/m10-floors", "dev-cell-1 1.2\n")
	r.state("pending", "")
	r.state("mgmt-version", "1.3\n")
	r.state("cell-versions", "dev-cell-1 1.2\ndev-cell-2 none\n")
	r.state("gap-reads", "2\n")
	r.state("guard-dev-cell-2", "paused")
	r.state("ns-dev-cell-1", "namespace/m10-ab12cd\nnamespace/m9-keep\n")
	r.state("ns-dev-cp", "namespace/m10-ef34ab\n")
}

// m10Mutations are the call log parts of a repair that changes something.
var m10Mutations = []string{"partition heal", "approvers -- restore", "approvers -- propose", "approvers restore", "patch configmap", "patch deployment", "cell:restart", "mgmt -- op close", "bundle -- publish", "annotate configmap", "delete namespace"}

// TestGateM10RepairOrder: gate-m10-repair.sh heals every cut, restores a forced directory, adds a removed approver again, closes the expired operations and
// waits for the open one, publishes each recorded target as POC_APPROVER, removes a guard pause, deletes the m10- namespaces and runs harness:status, in that
// order. It leaves the namespaces of other prefixes, and it removes each marker.
func TestGateM10RepairOrder(t *testing.T) {
	t.Parallel()
	r := newRepairM10Rig(t)
	r.m10Traces()
	_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
	calls := r.calls()
	if code != 0 {
		t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
	}
	heal := callAt(calls, "partition heal --all")
	restore := callAt(calls, "mise run approvers -- restore")
	dropPending := callAt(calls, "mise run mgmt -- approvers restore")
	propose := callAt(calls, "mise run approvers -- propose --add approver-c:app:"+m10Pub)
	closeOp := callAt(calls, "mise run mgmt -- op close 0123456789abcdef0123456789abcdef")
	lastList := lastCallAt(calls, "mise run mgmt -- op list")
	publish := callAt(calls, "mise run bundle -- publish --target dev-cell-1 --wait", "approver=approver-a")
	annotate := callAt(calls, "kind-dev-cell-2", "annotate configmap bundle-state cell.poc.internal/root-guard-")
	d1 := callAt(calls, "kind-dev-cell-1", "delete namespace m10-ab12cd")
	d2 := callAt(calls, "kind-dev-cp", "delete namespace m10-ef34ab")
	status := callAt(calls, "mise run harness:status")
	floor := callAt(calls, "kind-dev-cell-1 -n cell-ops-system patch configmap approval-state")
	restart := callAt(calls, "kind-dev-cell-1 -n cell-identity-system patch deployment/celld --subresource=scale", `"replicas":1`)
	order := []int{heal, restore, dropPending, propose, closeOp, lastList, floor, restart, publish, annotate, d1, status}
	for i := range order {
		if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
			t.Fatalf("want heal, restore, drop the pending directory, propose, close, the last read of the operations, floor, celld restart, publish, annotate, delete, harness:status (%v):\n%s", order, calls)
		}
	}
	if d2 < annotate || d2 > status {
		t.Errorf("the delete in dev-cp (%d) is out of order:\n%s", d2, calls)
	}
	if n := strings.Count(calls, "mise run mgmt -- op list"); n < 4 {
		t.Errorf("%d reads of the operations, want reads until the open operation ended:\n%s", n, calls)
	}
	if strings.Contains(calls, "m9-keep") || strings.Contains(calls, "publish --target dev-cell-2") || strings.Contains(calls, "publish --target dev-cp") {
		t.Errorf("the repair touched a target or a namespace that no test recorded:\n%s", calls)
	}
	for _, rel := range []string{"build/gate/m10-forced", "build/gate/m10-removed", "build/gate/m10-targets", "build/gate/m10-floors", "stub/guard-dev-cell-2"} {
		if r.exists(rel) {
			t.Errorf("%s is still there", rel)
		}
	}
	if _, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver}, "--check"); code != 0 {
		t.Errorf("--check after the repair: exit %d, stderr %s", code, errOut)
	}
}

// TestGateM10RepairSteps: each step runs only for its own trace, and a failed step stops the repair, keeps its marker and names the repair again.
func TestGateM10RepairSteps(t *testing.T) {
	t.Parallel()
	t.Run("no trace", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		if _, errOut, code := r.run("gate-m10-repair.sh", nil); code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		for _, m := range m10Mutations {
			if strings.Contains(r.calls(), m) && m != "partition heal" {
				t.Errorf("a repair with no trace ran %q:\n%s", m, r.calls())
			}
		}
		if !strings.Contains(r.calls(), "harness:status") {
			t.Errorf("the repair did not read harness:status")
		}
	})
	t.Run("an approver that the directory holds", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-removed", "approver-c\n")
		if _, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "propose") || r.exists("build/gate/m10-removed") {
			t.Fatalf("exit %d, stderr %s, calls %s; want no proposal and no marker", code, errOut, r.calls())
		}
	})
	t.Run("an approver with no key entry", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-removed", "approver-b\n")
		r.state("dir-ids", "approver-a approver-c\n")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		if code == 0 || strings.Contains(r.calls(), "propose") || !r.exists("build/gate/m10-removed") || !strings.Contains(errOut, "approver-b") || !strings.Contains(errOut, "mise run gate:m10:repair") {
			t.Fatalf("exit %d, stderr %q; want a stop that names approver-b and keeps the marker", code, errOut)
		}
	})
	t.Run("a failed restore", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-forced", "x\n")
		r.write("build/gate/m10-targets", "dev-cell-1\n")
		r.state("restore-fail", "")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		if code == 0 || !r.exists("build/gate/m10-forced") || strings.Contains(r.calls(), "bundle -- publish") || !strings.Contains(errOut, "approvers -- restore failed") || !strings.Contains(errOut, "mise run gate:m10:repair again") {
			t.Fatalf("exit %d, stderr %q; want a stop that keeps the marker, before the publish", code, errOut)
		}
	})
	t.Run("a failed proposal", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-removed", "approver-c\n")
		r.state("dir-ids", "approver-a approver-b\n")
		r.state("propose-fail", "")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		if code == 0 || !r.exists("build/gate/m10-removed") || !strings.Contains(errOut, "propose --add for approver-c failed") {
			t.Fatalf("exit %d, stderr %q; want a stop that keeps the marker", code, errOut)
		}
	})
	t.Run("an operation that stays open", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("ops", "fedcba9876543210fedcba9876543210 open true\n")
		r.state("open-reads", "1000\n")
		r.write("build/gate/m10-targets", "dev-cell-1\n")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver, "GATE_M10_OPEN_WAIT=10", "GATE_M10_POLL=5"})
		if code == 0 || strings.Contains(r.calls(), "bundle -- publish") || !strings.Contains(errOut, "still open after 10s") || !r.exists("build/gate/m10-targets") {
			t.Fatalf("exit %d, stderr %q; want a stop before the publish that names the wait", code, errOut)
		}
	})
	t.Run("a publish without an approver", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-targets", "dev-cell-1\n")
		_, errOut, code := r.run("gate-m10-repair.sh", nil)
		if code != 3 || strings.Contains(r.calls(), "bundle -- publish") || !strings.Contains(errOut, "POC_APPROVER") || !r.exists("build/gate/m10-targets") {
			t.Fatalf("exit %d, stderr %q; want exit 3 that names POC_APPROVER, with no publish", code, errOut)
		}
	})
	t.Run("a failed publish", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-targets", "dev-cell-1\n")
		r.state("guard-dev-cell-2", "paused")
		r.state("publish-fail", "")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		if code == 0 || !r.exists("build/gate/m10-targets") || !strings.Contains(errOut, "bundle_open") || strings.Contains(r.calls(), "annotate") {
			t.Fatalf("exit %d, stderr %q; want a stop that names bundle_open, keeps the file and removes no pause", code, errOut)
		}
	})
	t.Run("a target that is not live", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-targets", "dev-cell-1\ndev-cell-2\n")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver, "STUB_KIND=management dev-cp rogue dev-cell-2"})
		calls := r.calls()
		if code != 0 || strings.Contains(calls, "publish --target dev-cell-1") || !strings.Contains(calls, "publish --target dev-cell-2 --wait") {
			t.Fatalf("exit %d, stderr %q, calls %s; want a publish of dev-cell-2 only", code, errOut, calls)
		}
	})
	t.Run("a dev-cp guard pause", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("guard-dev-cp", "paused")
		if _, errOut, code := r.run("gate-m10-repair.sh", nil); code != 0 || r.exists("stub/guard-dev-cp") || !strings.Contains(r.calls(), "kind-dev-cp -n envd-system annotate") {
			t.Fatalf("exit %d, stderr %q, calls %s; want the pause of dev-cp removed in envd-system", code, errOut, r.calls())
		}
	})
	t.Run("a namespace stays", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("ns-dev-cell-1", "namespace/m10-ab12cd\n")
		r.state("ns-stuck", "")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{"GATE_M10_WAIT=10", "GATE_M10_POLL=5"})
		if code == 0 || !strings.Contains(errOut, "still there after 10s") {
			t.Fatalf("exit %d, stderr %q; want a failure that names the wait", code, errOut)
		}
	})
	t.Run("harness:status fails", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("status-run-fail", "")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{"HARNESS_STATUS_WAIT=0"})
		if code == 0 || !strings.Contains(errOut, "harness:status reports a bad value") {
			t.Fatalf("exit %d, stderr %q; want a failure that names harness:status", code, errOut)
		}
	})
	t.Run("a marker that holds a bad line", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-targets", "dev-cell-1; rm -rf x\n")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		if code == 0 || strings.Contains(r.calls(), "bundle -- publish") || !strings.Contains(errOut, "which is no name") {
			t.Fatalf("exit %d, stderr %q; want a stop that names the bad line", code, errOut)
		}
	})
}

// TestGateM10RepairCheck: --check lists each trace with the repair command, changes nothing, and exits 1. It exits 0 when it finds none. An
// expired operation is a trace, and so is an open one.
func TestGateM10RepairCheck(t *testing.T) {
	t.Parallel()
	t.Run("none", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("ns-dev-cell-1", "namespace/m9-other\n")
		if _, errOut, code := r.run("gate-m10-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("exit %d, stderr %q; want exit 0", code, errOut)
		}
	})
	for _, tc := range []struct {
		name, want string
		setup      func(r *m9Rig)
	}{
		{"a cut", "gate-m9-cut-0a1b2c3d", func(r *m9Rig) { r.state("cuts", "dev-cell-2-control-plane gate-m9-cut-0a1b2c3d\n") }},
		{"a forced directory", "m10-forced", func(r *m9Rig) { r.write("build/gate/m10-forced", "x\n") }},
		{"a removed approver", "m10-removed names approver-c", func(r *m9Rig) { r.write("build/gate/m10-removed", "approver-c\n") }},
		{"a recorded target", "m10-targets names dev-cell-1", func(r *m9Rig) { r.write("build/gate/m10-targets", "dev-cell-1\n") }},
		{"an expired operation", "0123456789abcdef0123456789abcdef expired", func(r *m9Rig) { r.state("ops", "0123456789abcdef0123456789abcdef expired true\n") }},
		{"an open operation", "fedcba9876543210fedcba9876543210 is open", func(r *m9Rig) {
			r.state("ops", "fedcba9876543210fedcba9876543210 open true\n")
			r.state("open-reads", "1000\n")
		}},
		{"a guard pause", "bundle-state of dev-cell-2 carries the annotation cell.poc.internal/root-guard", func(r *m9Rig) { r.state("guard-dev-cell-2", "paused") }},
		{"a leftover Application", "dev-cell-1 holds the Application apps-sample", func(r *m9Rig) { r.state("apps-dev-cell-1", "apps-sample\nplatform\n") }},
		{"a leftover marker ConfigMap", "dev-cell-1 holds the ConfigMap m10-marker in apps-sample", func(r *m9Rig) { r.state("marker-dev-cell-1", "apps-sample\n") }},
		{"a namespace", "dev-cell-1 holds the test namespace m10-ab12cd", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/m10-ab12cd\n") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM10Rig(t)
			tc.setup(r)
			out, errOut, code := r.run("gate-m10-repair.sh", nil, "--check")
			if code != 1 || !strings.Contains(out+errOut, tc.want) || !strings.Contains(errOut, "Run: mise run gate:m10:repair") {
				t.Fatalf("exit %d, output %q %q; want exit 1 with %q and the repair command", code, out, errOut, tc.want)
			}
			for _, m := range m10Mutations {
				if strings.Contains(r.calls(), m) && m != "partition heal" {
					t.Errorf("--check ran %q:\n%s", m, r.calls())
				}
			}
			if strings.Contains(r.calls(), "partition heal") || strings.Contains(r.calls(), "harness:status") {
				t.Errorf("--check changed something or ran harness:status:\n%s", r.calls())
			}
		})
	}
	t.Run("every trace at once", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.m10Traces()
		_, errOut, code := r.run("gate-m10-repair.sh", nil, "--check")
		if code != 1 {
			t.Fatalf("exit %d, want 1", code)
		}
		for _, want := range []string{"gate-m9-cut-", "m10-forced", "m10-removed", "m10-targets", "is open", "expired with no final result", "root-guard", "m10-ab12cd", "m10-ef34ab"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr lacks %q:\n%s", want, errOut)
			}
		}
	})
	t.Run("the list of operations fails", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("op-list-fail", "")
		if _, errOut, code := r.run("gate-m10-repair.sh", nil, "--check"); code == 0 || !strings.Contains(errOut, "could not list the operations") {
			t.Fatalf("exit %d, stderr %q; want a failure that names the list", code, errOut)
		}
	})
	t.Run("usage", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		if _, errOut, code := r.run("gate-m10-repair.sh", nil, "--fix"); code == 0 || !strings.Contains(errOut, "usage") {
			t.Errorf("exit %d, stderr %q; want the usage", code, errOut)
		}
	})
}

// TestGateM10RepairProbes: with no breadcrumb, a probe object in one target makes the repair publish that target only, as POC_APPROVER.
// A rig with no probe and no breadcrumb publishes nothing.
func TestGateM10RepairProbes(t *testing.T) {
	t.Parallel()
	t.Run("publishes the probed target", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("apps-dev-cell-1", "apps-sample\n")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		calls := r.calls()
		if code != 0 || callAt(calls, "mise run bundle -- publish --target dev-cell-1 --wait", "approver=approver-a") < 0 {
			t.Fatalf("exit %d, stderr %s\ncalls %s", code, errOut, calls)
		}
		for _, other := range []string{"dev-cell-2", "dev-cp"} {
			if strings.Contains(calls, "publish --target "+other) {
				t.Errorf("published %s, which holds no probe:\n%s", other, calls)
			}
		}
	})
	t.Run("publishes for a marker ConfigMap", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("marker-dev-cell-2", "apps-sample\n")
		if _, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver}); code != 0 || callAt(r.calls(), "mise run bundle -- publish --target dev-cell-2 --wait") < 0 {
			t.Fatalf("exit %d, stderr %s\ncalls %s", code, errOut, r.calls())
		}
		publish := callAt(r.calls(), "mise run bundle -- publish --target dev-cell-2 --wait")
		del := callAt(r.calls(), "kind-dev-cell-2 -n apps-sample delete configmap -l cell.poc.internal/e2e=true")
		if del < publish || del < 0 {
			t.Fatalf("the marker was not deleted after the publish (publish %d, delete %d):\n%s", publish, del, r.calls())
		}
		if _, errOut, code := r.run("gate-m10-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("--check after the repair exit %d, stderr %s", code, errOut)
		}
	})
	t.Run("needs POC_APPROVER", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("apps-dev-cell-1", "apps-sample\n")
		if _, _, code := r.run("gate-m10-repair.sh", []string{"POC_APPROVER="}); code != 3 || strings.Contains(r.calls(), "bundle -- publish") {
			t.Fatalf("exit %d, want 3 with no publish:\n%s", code, r.calls())
		}
	})
	t.Run("a clean rig", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		if _, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "bundle -- publish") {
			t.Fatalf("exit %d, stderr %s\ncalls %s", code, errOut, r.calls())
		}
		if _, errOut, code := r.run("gate-m10-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("--check exit %d, stderr %s", code, errOut)
		}
	})
}

// TestPocGateFastIncludesM10: poc-gate.sh fast runs gate:m10 right after gate:m8 and before gate:m15, and a failed gate:m10 stops the tier.
// The slow tier does not run it.
func TestPocGateFastIncludesM10(t *testing.T) {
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
	i8, i10, i12, i15 := indexOf(got, "gate:m8"), indexOf(got, "gate:m10"), indexOf(got, "gate:m12"), indexOf(got, "gate:m15")
	if i8 < 0 || i10 != i8+1 || i12 != i10+1 || i15 != i12+1 {
		t.Errorf("gates %v, want gate:m10 right after gate:m8 and before gate:m12 and gate:m15", got)
	}
	r = newM9Rig(t)
	_, errOut, code := r.run("poc-gate.sh", []string{"STUB_FAIL_GATES=gate:m10"}, "fast")
	if got := gates(r.calls()); code == 0 || indexOf(got, "gate:m12") >= 0 || indexOf(got, "gate:m15") >= 0 || !strings.Contains(errOut, "gate:m10") {
		t.Errorf("exit %d, gates %v, stderr %q; want a stop at gate:m10", code, got, errOut)
	}
	r = newM9Rig(t)
	if _, _, code := r.run("poc-gate.sh", nil, "slow"); code != 0 || indexOf(gates(r.calls()), "gate:m10") >= 0 {
		t.Errorf("the slow tier ran gate:m10:\n%s", r.calls())
	}
}

// harnessNoDirectoryMise stands in for mise in TestHarnessStopsWithoutDirectory. It logs each call. mgmt -- approvers get answers no_directory until
// approvers -- restore ran, and a restore fails while restore-fail exists. Every other call passes.
const harnessNoDirectoryMise = `#!/usr/bin/env bash
echo "mise $* | CELL=${CELL:-}" >>"$STUB_LOG"
state="$(dirname "$STUB_LOG")/directory"
case "$*" in
  "run mgmt -- approvers get")
    [[ ! -e "$(dirname "$STUB_LOG")/get-fail" ]] || { echo '{"error":"mgmtd did not answer"}'; exit 1; }
    [[ -e "$state" || -e "$(dirname "$STUB_LOG")/held" ]] || { echo '{"error":"no_directory"}'; exit 1; } ;;
  "run approvers -- restore")
    [[ ! -e "$(dirname "$STUB_LOG")/restore-fail" ]] || { echo '{"error":"there is no build/approvers/directory.json"}'; exit 1; }
    : >"$state" ;;
esac
exit 0
`

// TestHarnessStopsWithoutDirectory: harness:up reads the directory of mgmtd before the portal request. While mgmtd holds none and build/approvers/directory.json
// exists, it runs approvers -- restore and goes on. With no cache it stops before the portal step, runs no restore (a cell could hold a planted directory),
// names the owner action and lists the commands to run after it. A directory that mgmtd holds costs one read. A read that fails stops the run with its own message.
func TestHarnessStopsWithoutDirectory(t *testing.T) {
	t.Parallel()
	setup := func(t *testing.T, files ...string) (root, calls string) {
		root, calls = harnessRoot(t)
		if err := os.WriteFile(root+"/bin/mise", []byte(harnessNoDirectoryMise), 0o755); err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			if err := os.MkdirAll(filepath.Dir(root+"/"+f), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(root+"/"+f, []byte("{}\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return root, calls
	}
	const cache = "build/approvers/directory.json"
	t.Run("a directory that mgmtd holds", func(t *testing.T) {
		t.Parallel()
		root, calls := setup(t, "held")
		log, errOut, err := runHarness(t, root, calls, "up")
		if err != nil || strings.Contains(log, "approvers -- restore") || !strings.Contains(log, "mgmt -- approvers get") {
			t.Fatalf("err %v, calls\n%s\nstderr %s; want one read and no restore", err, log, errOut)
		}
	})
	t.Run("a restore from the cache", func(t *testing.T) {
		t.Parallel()
		root, calls := setup(t, cache)
		log, errOut, err := runHarness(t, root, calls, "up")
		if err != nil {
			t.Fatalf("harness up failed: %v\n%s", err, errOut)
		}
		get, restore, request := callAt(log, "mgmt -- approvers get"), callAt(log, "approvers -- restore"), callAt(log, "portal -- request")
		if get < 0 || restore < get || request < restore {
			t.Fatalf("want the read, the restore and then the portal request (%d, %d, %d):\n%s", get, restore, request, log)
		}
	})
	t.Run("a cache that mgmtd refuses", func(t *testing.T) {
		t.Parallel()
		root, calls := setup(t, cache, "restore-fail")
		log, errOut, err := runHarness(t, root, calls, "up")
		if err == nil || strings.Contains(log, "portal -- request") || !strings.Contains(errOut, "refused the directory") {
			t.Fatalf("err %v, calls\n%s\nstderr %s; want a stop before the portal step", err, log, errOut)
		}
	})
	t.Run("no cache", func(t *testing.T) {
		t.Parallel()
		root, calls := setup(t)
		log, errOut, err := runHarness(t, root, calls, "up")
		if err == nil {
			t.Fatalf("harness up passed with no directory to restore:\n%s", log)
		}
		if strings.Contains(log, "approvers -- restore") || strings.Contains(log, "portal -- request") || strings.Contains(log, "bundle -- publish") {
			t.Errorf("the run restored a directory with no cache, or went on after the stop:\n%s", log)
		}
		for _, want := range []string{"mise run approvers -- init", "approver:create-key", "a person runs: mise run approvers -- restore", "mise run portal -- request --cell dev-cell-1 --cell dev-cell-2"} {
			if !strings.Contains(errOut, want) {
				t.Errorf("stderr lacks %q:\n%s", want, errOut)
			}
		}
		if hint := hintLines(t, errOut); len(hint) != 5 || hint[0] != "mise run approvers -- restore" {
			t.Errorf("hint %v, want the restore, the request, the wait, the full link and the publish", hint)
		}
	})
	t.Run("a read that fails", func(t *testing.T) {
		t.Parallel()
		root, calls := setup(t, "get-fail", cache)
		log, errOut, err := runHarness(t, root, calls, "up")
		if err == nil || strings.Contains(log, "approvers -- restore") || strings.Contains(log, "portal -- request") || !strings.Contains(errOut, "mise run harness:status") {
			t.Fatalf("err %v, calls\n%s\nstderr %s; want a stop with no restore", err, log, errOut)
		}
	})
}

// TestGateM10RepairPending: an interrupted removal leaves a pending directory. The repair posts the held directory again, which drops it, before it adds
// the approver again, and --check reports the pending directory.
func TestGateM10RepairPending(t *testing.T) {
	t.Parallel()
	t.Run("repair", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-removed", "approver-c\n")
		r.state("dir-ids", "approver-a approver-b\n")
		r.state("pending", "")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		calls := r.calls()
		drop, propose := callAt(calls, "mise run mgmt -- approvers restore"), callAt(calls, "mise run approvers -- propose --add approver-c:app:")
		if code != 0 || drop < 0 || propose < drop || r.exists("stub/pending") {
			t.Fatalf("exit %d, stderr %s, calls %s; want the pending directory dropped before the proposal", code, errOut, calls)
		}
	})
	t.Run("only a pending directory", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("pending", "")
		if _, errOut, code := r.run("gate-m10-repair.sh", nil); code != 0 || r.exists("stub/pending") || strings.Contains(r.calls(), "approvers -- restore") {
			t.Fatalf("exit %d, stderr %s, calls %s; want the pending directory dropped through mgmt only", code, errOut, r.calls())
		}
	})
	t.Run("check", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("pending", "")
		_, errOut, code := r.run("gate-m10-repair.sh", nil, "--check")
		if code != 1 || !strings.Contains(errOut, "pending approver directory") || strings.Contains(r.calls(), "approvers restore") {
			t.Fatalf("exit %d, stderr %q; want a report of the pending directory and no change", code, errOut)
		}
	})
	t.Run("the held directory is read from its payload", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-removed", "approver-c\n")
		r.state("pending", "")
		if _, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "propose") {
			t.Fatalf("exit %d, stderr %s; want no proposal for an approver that the payload holds", code, errOut)
		}
	})
}

// TestGateM10RepairFloors: build/gate/m10-floors names each target whose floor a test raised, with the floor before. The repair writes it into the approval
// state, restarts celld, and removes the file, all before the publish. --check reports it, and a bad line stops the script.
func TestGateM10RepairFloors(t *testing.T) {
	t.Parallel()
	t.Run("repair", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-floors", "dev-cell-1 1.2\n")
		r.write("build/gate/m10-targets", "dev-cell-1\n")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver})
		calls := r.calls()
		patch := callAt(calls, "kind-dev-cell-1 -n cell-ops-system patch configmap approval-state", `\"counter\":2`)
		if patch < 0 {
			patch = callAt(calls, "kind-dev-cell-1 -n cell-ops-system patch configmap approval-state", "counter")
		}
		down := callAt(calls, "kind-dev-cell-1 -n cell-identity-system patch deployment/celld --subresource=scale", `"replicas":0`)
		gone := callAt(calls, "kind-dev-cell-1 -n cell-identity-system wait --for=delete pod")
		restart := callAt(calls, "kind-dev-cell-1 -n cell-identity-system patch deployment/celld --subresource=scale", `"replicas":1`)
		ready := callAt(calls, "kind-dev-cell-1 -n cell-identity-system rollout status deployment/celld")
		publish := callAt(calls, "mise run bundle -- publish --target dev-cell-1")
		if code != 0 || down < 0 || gone < down || patch < gone || restart < patch || ready < restart || publish < ready || r.exists("build/gate/m10-floors") {
			t.Fatalf("exit %d, stderr %s, calls %s; want scale to 0, wait, the floor, scale to 1, the rollout and then the publish, and no file", code, errOut, calls)
		}
		if !strings.Contains(calls, "patch configmap approval-state --type=merge --field-manager=harness-floor") {
			t.Errorf("the floor write carries no --field-manager=harness-floor:\n%s", calls)
		}
		if !strings.Contains(calls, "epoch") || !strings.Contains(calls, "floor.json") {
			t.Errorf("the patch carries no floor.json with an epoch:\n%s", calls)
		}
	})
	t.Run("check", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-floors", "dev-cell-1 1.2\n")
		_, errOut, code := r.run("gate-m10-repair.sh", nil, "--check")
		if code != 1 || !strings.Contains(errOut, "m10-floors names dev-cell-1") || !strings.Contains(errOut, "Run: mise run gate:m10:repair") || strings.Contains(r.calls(), "patch") {
			t.Fatalf("exit %d, stderr %q; want a report and no change", code, errOut)
		}
	})
	t.Run("a bad line", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-floors", "dev-cell-1 high\n")
		_, errOut, code := r.run("gate-m10-repair.sh", nil)
		if code == 0 || strings.Contains(r.calls(), "patch") || !strings.Contains(errOut, "no '<target> <epoch>.<counter>'") {
			t.Fatalf("exit %d, stderr %q; want a stop that names the form", code, errOut)
		}
	})
}

// TestGateM10RepairCells: after a change of the directory the repair waits until each bound cell with a recent status reports the version of mgmtd, and it
// fails with the cell names when one does not. --check reports a cell with another version, and none while mgmtd holds no directory.
func TestGateM10RepairCells(t *testing.T) {
	t.Parallel()
	t.Run("a cell that catches up", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-forced", "x\n")
		r.state("mgmt-version", "1.3\n")
		r.state("cell-versions", "dev-cell-1 1.2\ndev-cell-2 1.3\n")
		r.state("gap-reads", "3\n")
		_, errOut, code := r.run("gate-m10-repair.sh", nil)
		if code != 0 || strings.Count(r.calls(), "mise run mgmt -- status") < 4 {
			t.Fatalf("exit %d, stderr %s, calls %s; want status reads until the cell caught up", code, errOut, r.calls())
		}
	})
	t.Run("a cell that stays behind", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.write("build/gate/m10-forced", "x\n")
		r.state("mgmt-version", "1.3\n")
		r.state("cell-versions", "dev-cell-1 1.3\ndev-cell-2 none\n")
		_, errOut, code := r.run("gate-m10-repair.sh", []string{"GATE_M10_DIRECTORY_WAIT=10", "GATE_M10_POLL=5"})
		if code == 0 || !strings.Contains(errOut, "after 10s") || !strings.Contains(errOut, "dev-cell-2 none 1.3") || !strings.Contains(errOut, "harness:status") {
			t.Fatalf("exit %d, stderr %q; want a failure that names the cell and its versions", code, errOut)
		}
	})
	t.Run("a cell that is too far behind names the recovery", func(t *testing.T) {
		t.Parallel()
		for name, tc := range map[string]struct {
			cell string
			far  bool
		}{
			"nine changes":    {"dev-cell-2 1.3", true},
			"eight changes":   {"dev-cell-2 1.4", false},
			"another epoch":   {"dev-cell-2 0.12", true},
			"no directory":    {"dev-cell-2 none", false},
			"one change only": {"dev-cell-2 1.11", false},
		} {
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				r := newRepairM10Rig(t)
				r.write("build/gate/m10-forced", "x\n")
				r.state("mgmt-version", "1.12\n")
				r.state("cell-versions", "dev-cell-1 1.12\n"+tc.cell+"\n")
				_, errOut, code := r.run("gate-m10-repair.sh", []string{"GATE_M10_DIRECTORY_WAIT=10", "GATE_M10_POLL=5"})
				recovers := strings.Contains(errOut, "scripts/harness-replicas.sh dev-cell-2 cell-identity-system deployment/celld 0") && strings.Contains(errOut, "delete configmap approval-state") && strings.Contains(errOut, "mise x -- kubectl") && strings.Contains(errOut, "wait --for=delete pod") && strings.Contains(errOut, "drops the held floor")
				if code == 0 || !strings.Contains(errOut, "after 10s") || recovers != tc.far {
					t.Fatalf("exit %d, stderr %q; want the recovery named: %v", code, errOut, tc.far)
				}
			})
		}
	})
	t.Run("no change, no wait", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("mgmt-version", "1.3\n")
		if _, errOut, code := r.run("gate-m10-repair.sh", nil); code != 0 || strings.Count(r.calls(), "mise run mgmt -- status") != 0 {
			t.Fatalf("exit %d, stderr %s, calls %s; want no wait", code, errOut, r.calls())
		}
	})
	t.Run("check", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("mgmt-version", "1.3\n")
		r.state("cell-versions", "dev-cell-1 1.3\ndev-cell-2 1.1\n")
		_, errOut, code := r.run("gate-m10-repair.sh", nil, "--check")
		if code != 1 || !strings.Contains(errOut, "dev-cell-2 reports the approver directory version 1.1, and mgmtd holds version 1.3") || strings.Contains(errOut, "dev-cell-1 reports") {
			t.Fatalf("exit %d, stderr %q; want the report of dev-cell-2 only", code, errOut)
		}
	})
	t.Run("check with a cell that is ahead", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("mgmt-version", "1.3\n")
		r.state("cell-versions", "dev-cell-1 1.4\ndev-cell-2 1.3\n")
		if _, errOut, code := r.run("gate-m10-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("exit %d, stderr %q; want a pass", code, errOut)
		}
	})
	t.Run("check with no directory at mgmtd", func(t *testing.T) {
		t.Parallel()
		r := newRepairM10Rig(t)
		r.state("cell-versions", "dev-cell-1 none\ndev-cell-2 none\n")
		if _, errOut, code := r.run("gate-m10-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("exit %d, stderr %q; want a pass", code, errOut)
		}
	})
}

// TestGateM10RepairUnserved: an expired operation that no served set used is information in --check, as in gate-m8-repair.sh, and the repair closes it.
func TestGateM10RepairUnserved(t *testing.T) {
	t.Parallel()
	r := newRepairM10Rig(t)
	r.state("ops", "0123456789abcdef0123456789abcdef expired false\n")
	_, errOut, code := r.run("gate-m10-repair.sh", nil, "--check")
	if code != 0 || !strings.Contains(errOut, "info: the operation 0123456789abcdef0123456789abcdef expired and was never served") {
		t.Fatalf("exit %d, stderr %q; want a pass with an info line", code, errOut)
	}
	if _, errOut, code := r.run("gate-m10-repair.sh", nil); code != 0 || !strings.Contains(r.calls(), "mgmt -- op close 0123456789abcdef0123456789abcdef") {
		t.Fatalf("exit %d, stderr %s; want the operation closed", code, errOut)
	}
}

// TestGateM10RepairAddNeedsApprover: step 3 needs POC_APPROVER too. Without it the script exits with status 3 before any proposal.
func TestGateM10RepairAddNeedsApprover(t *testing.T) {
	t.Parallel()
	r := newRepairM10Rig(t)
	r.write("build/gate/m10-removed", "approver-c\n")
	r.state("dir-ids", "approver-a approver-b\n")
	_, errOut, code := r.run("gate-m10-repair.sh", nil)
	if code != 3 || strings.Contains(r.calls(), "propose") || !strings.Contains(errOut, "POC_APPROVER") {
		t.Fatalf("exit %d, stderr %q; want exit 3 that names POC_APPROVER", code, errOut)
	}
	r = newRepairM10Rig(t)
	r.write("build/gate/m10-removed", "approver-c\n")
	r.state("dir-ids", "approver-a approver-b\n")
	r.state("propose-fail", "")
	if _, errOut, code := r.run("gate-m10-repair.sh", []string{m10Approver}); code == 0 || !strings.Contains(errOut, "mgmtd holds a pending directory") {
		t.Fatalf("exit %d, stderr %q; want the cause of the failed proposal", code, errOut)
	}
}

// TestGateApproverForCellSets: the Go helpers of M8, M9 and M15 approve cell sets as POC_APPROVER, so gate.sh m8, m9 and m15 export it from the
// environment or from .envrc.local, and stop with status 3 before any check and test without it.
func TestGateApproverForCellSets(t *testing.T) {
	t.Parallel()
	for _, m := range []string{"m8", "m9", "m15"} {
		t.Run(m, func(t *testing.T) {
			t.Parallel()
			newRig := func() *m9Rig {
				r := newGateM15Rig(t)
				if err := os.Remove(filepath.Join(r.root, ".envrc.local")); err != nil {
					t.Fatal(err)
				}
				return r
			}
			r := newRig()
			_, errOut, code := r.run("gate.sh", nil, m)
			if code != 3 || !strings.Contains(errOut, "POC_APPROVER") || strings.Contains(r.calls(), "repair --check") || len(goRuns(r.calls())) != 0 {
				t.Fatalf("exit %d, stderr %q, calls %s; want exit 3 that names POC_APPROVER, before every check", code, errOut, r.calls())
			}
			r = newRig()
			r.write(".envrc.local", "export POC_APPROVER='approver-c'\n")
			if _, errOut, code := r.run("gate.sh", nil, m); code != 0 || len(goRuns(r.calls())) == 0 {
				t.Fatalf("exit %d, stderr %q, calls %s; want a run with the approver of .envrc.local", code, errOut, r.calls())
			}
		})
	}
}
