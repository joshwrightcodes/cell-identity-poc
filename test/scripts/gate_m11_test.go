package scripts

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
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
	t.Run("the disruptive tests need their variable", func(t *testing.T) {
		t.Parallel()
		const (
			root    = "TestM11RootRotationIsland"
			key     = "TestM11PlannedKeyRotation|TestM11QuorumKeyRemoval"
			restore = "TestM11OldBackupRefused"
		)
		for _, tc := range []struct {
			env  []string
			skip string
		}{
			{nil, "-skip ^(" + root + "|" + key + "|" + restore + ")$"},
			{[]string{"GATE_M11_ROOT=0", "GATE_M11_MGMTKEY=", "GATE_M11_RESTORE=0"}, "-skip ^(" + root + "|" + key + "|" + restore + ")$"},
			{[]string{"GATE_M11_ROOT=1"}, "-skip ^(" + key + "|" + restore + ")$"},
			{[]string{"GATE_M11_MGMTKEY=1"}, "-skip ^(" + root + "|" + restore + ")$"},
			{[]string{"GATE_M11_RESTORE=1"}, "-skip ^(" + root + "|" + key + ")$"},
			{[]string{"GATE_M11_ROOT=1", "GATE_M11_MGMTKEY=1", "GATE_M11_RESTORE=1"}, ""},
		} {
			r := newGateM11Rig(t)
			_, errOut, code := r.run("gate.sh", append([]string{m10Approver}, tc.env...), "m11")
			runs := goRuns(r.calls())
			if code != 0 || len(runs) != 1 || (tc.skip == "" && strings.Contains(runs[0], "-skip")) || (tc.skip != "" && !strings.HasSuffix(runs[0], tc.skip)) {
				t.Errorf("env %v: exit %d, runs %q, stderr %s; want the flag %q", tc.env, code, runs, errOut, tc.skip)
			}
		}
	})
	t.Run("a run that names a gated test needs its variable", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			run, flag string
			env       []string
		}{
			{"TestM11RootRotationIsland", "GATE_M11_ROOT", nil},
			{"TestM11PlannedKeyRotation|TestM11QuorumKeyRemoval", "GATE_M11_MGMTKEY", []string{"GATE_M11_ROOT=1"}},
			{"TestM11QuorumKeyRemoval", "GATE_M11_MGMTKEY", nil},
			{"TestM11OldBackupRefused", "GATE_M11_RESTORE", nil},
			{"TestM11Old", "GATE_M11_RESTORE", []string{"GATE_M11_ROOT=1", "GATE_M11_MGMTKEY=1"}},
		} {
			for _, form := range [][]string{{"-run", tc.run}, {"-run=" + tc.run}} {
				r := newGateM11Rig(t)
				_, errOut, code := r.run("gate.sh", append([]string{m10Approver}, tc.env...), append([]string{"m11"}, form...)...)
				if code == 0 || !strings.Contains(errOut, tc.flag+"=1") || len(goRuns(r.calls())) != 0 {
					t.Errorf("%v: exit %d, stderr %q, runs %q; want a failure that names %s and no go test", form, code, errOut, goRuns(r.calls()), tc.flag)
				}
				r = newGateM11Rig(t)
				_, errOut, code = r.run("gate.sh", append([]string{m10Approver, tc.flag + "=1"}, tc.env...), append([]string{"m11"}, form...)...)
				if code != 0 || len(goRuns(r.calls())) != 1 {
					t.Errorf("%v with %s=1: exit %d, stderr %s; want one go test", form, tc.flag, code, errOut)
				}
			}
		}
	})
	t.Run("a run pattern is a regular expression", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			run  string
			fail bool
		}{
			{"TestM11Quorum", true},
			{"TestM11.*Key", true},
			{"^TestM11Planned", true},
			{"TestM11QuorumKeyRemoval/two_quorum", true},
			{"TestM11KeysetRules", false},
			{"TestM11Rotation$", false},
			{"^TestM11Keyset", false},
		} {
			r := newGateM11Rig(t)
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m11", "-test.run", tc.run)
			if (code != 0) != tc.fail || (tc.fail && !strings.Contains(errOut, "GATE_M11_MGMTKEY=1")) || (len(goRuns(r.calls())) == 1) == tc.fail {
				t.Errorf("-run %q: exit %d, stderr %q, runs %q; want fail %v", tc.run, code, errOut, goRuns(r.calls()), tc.fail)
			}
		}
	})
	t.Run("the timeout covers the tests of the flags that are set", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			env  []string
			want string
		}{{nil, " -timeout 240m "}, {[]string{"GATE_M11_ROOT=1"}, " -timeout 490m "}, {[]string{"GATE_M11_MGMTKEY=1"}, " -timeout 450m "}, {[]string{"GATE_M11_ROOT=1", "GATE_M11_MGMTKEY=1"}, " -timeout 700m "},
			{[]string{"GATE_M11_RESTORE=1"}, " -timeout 540m "}, {[]string{"GATE_M11_ROOT=1", "GATE_M11_MGMTKEY=1", "GATE_M11_RESTORE=1"}, " -timeout 1000m "}} {
			r := newGateM11Rig(t)
			_, errOut, code := r.run("gate.sh", append([]string{m10Approver}, tc.env...), "m11")
			runs := goRuns(r.calls())
			if code != 0 || len(runs) != 1 || !strings.Contains(runs[0], tc.want) {
				t.Errorf("env %v: exit %d, runs %q, stderr %s; want %q", tc.env, code, runs, errOut, tc.want)
			}
		}
	})
	t.Run("the budget covers the tests of the flags that are set", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			env  []string
			pass bool
		}{{nil, false}, {[]string{"GATE_M11_RESTORE=1"}, true}} {
			r := newGateM11Rig(t)
			r.setVersion("GATE_M11_BUDGET_MINUTES", "0")
			_, errOut, code := r.run("gate.sh", append([]string{m10Approver, "STUB_TEST_SLEEP=2"}, tc.env...), "m11")
			if (code == 0) != tc.pass || (!tc.pass && !strings.Contains(errOut, "over the budget of 0 minutes")) || (tc.pass && strings.Contains(errOut, "over the budget")) {
				t.Errorf("env %v: exit %d, stderr %q; want pass %v", tc.env, code, errOut, tc.pass)
			}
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
	calls := r.calls()
	for gate, want := range map[string]string{"gate:m9": "ROOT= MGMTKEY= RESTORE=", "gate:m11": "ROOT= MGMTKEY=1 RESTORE=1"} {
		if !strings.Contains(calls, "env "+gate+" "+want+"\n") {
			t.Errorf("the slow tier ran %s without %q:\n%s", gate, want, calls)
		}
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

// m11Mise stands in for mise in the repair tests of M11. It logs each call with POC_IMAGES_OVERLAY, CELL and LINK_ONLY. The state in stub/:
//   - held: the cells that mgmtd holds cluster keys for, one "<cell> <sha>" on each line. mgmt -- keys held lists them, and approve -- keys removes the
//     cell, and refuses when --expect-sha differs from the digest of the hold. held-swap replaces held after the first read of keys held.
//   - keysets.json: the answer of mgmt -- keysets get. keysets restore keeps each envelope that it receives in restored, and clears forced for its class.
//   - images-keep-overlay: mise run images leaves the overlay line in build/images.env. Without it the run writes a file with no overlay line.
//   - cellup-fail: mise run cell:up fails for the cell that the file names, or for every cell when the file is empty.
//   - status.json: the answer of mgmt -- status. gw-plane-key: the key that the gateway pins (KEY1 when absent). plane-key: the key that the other planes hold (KEY1 when absent, which equals mgmt -- pubkey); the step planes removes it, unless planes-noop exists. mgmtkey-fail: mgmt -- rotate-signing-key fails.
//   - gw.json: the answer of gw -- status (both cells connected by default). publish-fail-<cell>: mise run bundle -- publish --target <cell> fails. verify-fail-<cell>: mise run bundle -- verify --target <cell> fails (it passes by default).
//   - <name>-fail: the call fails, for images, resume, restore-state, restore, rotate and approve. restore-keeps-forced: a restore leaves forced in place.
const m11Mise = `#!/usr/bin/env bash
d="$STUB_DIR"
echo "mise $* approver=${POC_APPROVER:-} cell=${CELL:-} overlay=${POC_IMAGES_OVERLAY-unset} link=${LINK_ONLY:-} only=${HARNESS_ONLY:-}" >>"$d/calls"
case "$1 $2 $3" in
  "run images "*|"run images")
    [[ ! -e "$d/images-fail" ]] || { echo "error: ko failed" >&2; exit 1; }
    if [[ ! -e "$d/images-keep-overlay" ]]; then
      { grep -v '^# overlay ' "$POC_BUILD_ROOT/images.env" || true; } >"$POC_BUILD_ROOT/images.env.new"
      mv "$POC_BUILD_ROOT/images.env.new" "$POC_BUILD_ROOT/images.env"
    fi ;;
  "run cell:up "*|"run cell:up")
    if [[ -e "$d/cellup-fail" ]]; then
      only="$(cat "$d/cellup-fail")"
      [[ -n "$only" && "$only" != "${CELL:-}" ]] || { echo "error: cell:up failed" >&2; exit 1; }
    fi ;;
  "run cell:link "*|"run cell:link") [[ ! -e "$d/celllink-fail" ]] || { echo "error: cell:link failed" >&2; exit 1; } ;;
  "run mgmt:restore-state "*) [[ ! -e "$d/restore-state-fail" ]] || { echo '{"error":"the step failed"}'; exit 1; } ;;
  "run mgmt:resume "*|"run mgmt:resume") [[ ! -e "$d/resume-fail" ]] || { echo '{"error":"the step failed"}'; exit 1; } ;;
  "run pki:rotate-root "*|"run pki:rotate-root") [[ ! -e "$d/rotate-wait" ]] || { echo '{"msg":"pki-rotate-root waits for acknowledgements","unacked":["dev-cell-2","dev-cell-3"]}'; exit 4; }
    [[ ! -e "$d/rotate-fail" ]] || { echo '{"error":"the step failed"}'; exit 1; } ;;
  "run mgmt --")
    case "$4 $5" in
      "keys held")
        jq -Rnc '[inputs | select(length > 0) | split(" ") | {cell: .[0], jwksSHA256: (.[1] // "x")}]' "$d/held" 2>/dev/null || echo '[]'
        [[ ! -e "$d/held-swap" ]] || mv "$d/held-swap" "$d/held" ;;
      "keysets get") cat "$d/keysets.json" 2>/dev/null || echo '{"classes":{}}' ;;
      "status "*) cat "$d/status.json" 2>/dev/null || echo '{}' ;;
      "pubkey "*|"pubkey") [[ ! -e "$d/pubkey-fail" ]] || { echo '{"error":"mgmtd is down"}' >&2; exit 1; }; echo '{"spec.pub":"KEY1"}' ;;
      "rotate-signing-key "*)
        [[ ! -e "$d/mgmtkey-fail" ]] || { echo '{"error":"the step failed"}'; exit 1; }
        if [[ " $* " == *" --step planes "* && ! -e "$d/planes-noop" ]]; then rm -f "$d/plane-key"; fi ;;
      "keysets restore")
        body="$(cat)"
        [[ ! -e "$d/restore-fail" ]] || { echo '{"error":"mgmtd refused"}'; exit 1; }
        printf '%s\n' "$body" >>"$d/restored"
        if [[ ! -e "$d/restore-keeps-forced" && -f "$d/keysets.json" ]]; then
          jq -c --argjson b "$body" '.classes |= with_entries(.key as $k | if ([$b[] | .payload | @base64d | fromjson | .class] | index($k)) != null then .value.forced = null else . end)' "$d/keysets.json" >"$d/keysets.new"
          mv "$d/keysets.new" "$d/keysets.json"
        fi
        echo '{"restored":true}' ;;
      *) echo "unexpected mgmt call: $*" >&2; exit 2 ;;
    esac ;;
  "run hostsvc:serve --")
    if [[ "$4" == status && -f "$d/hostsvc-status.json" ]]; then cat "$d/hostsvc-status.json"; fi
    if [[ "$4 $5" == "spec --reset" && -e "$d/spec-reset-fail" ]]; then echo '{"error":"a step runs a stage"}'; exit 1; fi ;;
  "run gw --") cat "$d/gw.json" 2>/dev/null || echo '{"streams":{"dev-cell-1":1,"dev-cell-2":1}}' ;;
  "run bundle --")
    target=""; args=("$@")
    if [[ "$4" == verify ]]; then
      for ((i = 0; i < ${#args[@]}; i++)); do [[ "${args[i]}" == --target ]] && target="${args[i+1]}"; done
      [[ -e "$d/verify-fail-$target" ]] || exit 0
      echo '{"error":"signed only by the key that the quorum removed"}'; exit 1
    fi
    for ((i = 0; i < ${#args[@]}; i++)); do [[ "${args[i]}" == --target ]] && target="${args[i+1]}"; done
    [[ ! -e "$d/publish-fail-$target" ]] || { echo '{"error":"the set did not apply"}'; exit 1; } ;;
  "run approve --")
    [[ ! -e "$d/approve-fail" ]] || { echo '{"error":"refused"}'; exit 1; }
    cell="" expect="" args=("$@")
    for ((i = 0; i < ${#args[@]}; i++)); do
      case "${args[i]}" in --cell) cell="${args[i+1]}" ;; --expect-sha) expect="${args[i+1]}" ;; esac
    done
    if [[ -n "$expect" ]]; then
      cur="$(awk -v c="$cell" '$1 == c { print $2 }' "$d/held")"
      [[ "${cur:-x}" == "$expect" ]] || { echo '{"error":"mgmtd holds another key set"}'; exit 1; }
    fi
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
  *" -n gateway-system get configmap mgmt-spec-key "*) cat "$d/gw-plane-key" 2>/dev/null || echo KEY1; exit 0 ;;
  *" get configmap mgmt-signing-pub "*|*" get configmap mgmt-spec-key "*) cat "$d/plane-key" 2>/dev/null || echo KEY1; exit 0 ;;
  *" get pod mgmtd-0 "*)
    n="$(cat "$d/mgmtd-not-ready" 2>/dev/null || echo 0)"
    if ((n > 0)); then echo $((n - 1)) >"$d/mgmtd-not-ready"; exit 0; fi
    echo True; exit 0 ;;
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
	r.write("scripts/partition.sh", strings.Replace(m9PartitionStub, "  list) while", `  list) [[ ! -e "$d/list-fail" ]] || exit 1; while`, 1))
	r.write("bin/docker", strings.Replace(m9Docker, `  "inspect -f "*)`+"\n", `  "inspect -f "*)`+"\n"+`    [[ ! -e "$d/inspect-fail" ]] || { echo "no runtime" >&2; exit 1; }`+"\n", 1))
	r.write("scripts/gate-m2-repair.sh", m11M2Repair)
	r.state("held", "")
	return r
}

// m11Env is an envelope of the class with a tag that tells two envelopes of one class apart.
func m11Env(class, tag string) string {
	payload := base64.StdEncoding.EncodeToString([]byte(`{"class":"` + class + `","tag":"` + tag + `"}`))
	return `{"payloadType":"x","payload":"` + payload + `","signatures":[]}`
}

// m11Keysets writes the answer of mgmt -- keysets get: every class holds the envelope m11Env(class, "held"), and each forced class has a forced field.
func (r *m9Rig) m11Keysets(forced ...string) {
	r.t.Helper()
	classes := map[string]any{}
	for _, c := range []string{"recovery", "mgmt-keys", "env-roots"} {
		entry := map[string]any{"version": map[string]int{"epoch": 1, "counter": 1}, "envelope": json.RawMessage(m11Env(c, "held"))}
		for _, f := range forced {
			if f == c {
				entry["forced"] = json.RawMessage(m11Env(c, "forced"))
			}
		}
		classes[c] = entry
	}
	b, err := json.Marshal(map[string]any{"classes": classes})
	if err != nil {
		r.t.Fatal(err)
	}
	r.state("keysets.json", string(b)+"\n")
}

// m11MgmtKeys writes the state of the mgmtd key for gate-m11-repair.sh: the held mgmt-keys set has the number of keys, a pending set exists
// when pending is true, and mgmt -- status shows a staged key when staged is true.
func (r *m9Rig) m11MgmtKeys(keys int, pending, quorum, staged bool) {
	r.t.Helper()
	r.m11MgmtKeysFirst("KEY1", keys, pending, quorum, staged)
}

// m11MgmtKeysFirst is m11MgmtKeys with the data of the first key, which the stub of mgmt -- pubkey answers as KEY1.
func (r *m9Rig) m11MgmtKeysFirst(first string, keys int, pending, quorum, staged bool) {
	r.t.Helper()
	var list []map[string]string
	for i := 0; i < keys; i++ {
		data := "x"
		if i == 0 {
			data = first
		}
		list = append(list, map[string]string{"id": "k" + string(rune('a'+i)), "data": data})
	}
	payload, err := json.Marshal(map[string]any{"class": "mgmt-keys", "keys": list})
	if err != nil {
		r.t.Fatal(err)
	}
	env := `{"payloadType":"x","payload":"` + base64.StdEncoding.EncodeToString(payload) + `","signatures":[]}`
	view := map[string]any{"classes": map[string]any{"mgmt-keys": map[string]any{"envelope": json.RawMessage(env)}}}
	if pending {
		view["pending"] = map[string]any{"mgmt-keys": json.RawMessage(env)}
		if quorum {
			view["quorumOnly"] = map[string]bool{"mgmt-keys": true}
		}
	}
	b, err := json.Marshal(view)
	if err != nil {
		r.t.Fatal(err)
	}
	r.state("keysets.json", string(b)+"\n")
	status := `{}`
	if staged {
		status = `{"stagedKey":"abcd"}`
	}
	r.state("status.json", status+"\n")
}

// m11Traces writes every trace that a stopped run can leave: an overlay line, a cut, a restore, two forced classes (with an older cached set), a root
// rotation in flight, held keys of dev-cell-1 and dev-cell-2, a trace of the key rotation test and a namespace m11- in dev-cell-1 and in dev-cp.
func (r *m9Rig) m11Traces() {
	r.t.Helper()
	r.write("build/images.env", "# commit abc\n# overlay "+strings.Repeat("a", 64)+"\nIMAGE_CELLD=localhost:5001/celld@sha256:"+strings.Repeat("a", 64)+"\n")
	r.state("cuts", "dev-cell-2-control-plane gate-m9-cut-0a1b2c3d\n")
	r.write("build/gate/m11-restore", "state-20261205\n")
	r.write("build/gate/m11-served", "recovery\nenv-roots\n")
	r.m11Keysets("recovery", "env-roots")
	r.write("build/keysets/recovery.json", m11Env("recovery", "cached")+"\n")
	r.write("build/keysets/env-roots.json", m11Env("env-roots", "cached")+"\n")
	r.write("build/gate/m11-root", "mode=emergency")
	r.write("build/gate/m11-mgmtkey", "mode=emergency")
	r.write("build/pki/root-next.env", "NEW_SHA256=x\n")
	r.state("held", "dev-cell-1\ndev-cell-2 "+m11Sha+"\n")
	r.write("build/gate/m11-held", "dev-cell-2 "+m11Sha+"\n")
	r.state("m2-trace", "")
	r.state("ns-dev-cell-1", "namespace/m11-ab12cd\nnamespace/m10-keep\n")
	r.state("ns-dev-cp", "namespace/m11-ef34ab\n")
}

// m11Sha is the key set digest of the hold that m11Traces records.
const m11Sha = "abababababababababababababababababababababababababababababababab"

// m11Mutations are the call log parts of a repair that changes something.
var m11Mutations = []string{"partition heal", "mise run images", "cell:up", "cell:link", "mgmt:resume", "keysets restore", "keysets -- serve", "pki:rotate-root", "rotate-signing-key", "approve -- keys", "delete namespace"}

// TestGateM11RepairOrder: gate-m11-repair.sh runs, in this order: a full images run with no overlay and the roll of the cells, dev-cp and the management
// workloads, the heal of the cuts, mgmt:resume, the restore of the held sets of mgmtd, pki:rotate-root, the approval of the held keys of dev-cell-2,
// gate-m2-repair.sh, the delete of the m11- namespaces and harness:status. It removes each marker.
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
			callAt(calls, "mise run cell:link", "cell=management", "link=mgmt-api"),
			callAt(calls, "partition heal --all"),
			callAt(calls, "mise run mgmt:resume"),
			callAt(calls, "mise run mgmt -- keysets restore"),
			callAt(calls, "mise run pki:rotate-root -- --emergency", "cell=dev-cp"),
			callAt(calls, "mise run approve -- keys --cell dev-cell-2 --expect-sha "+m11Sha+" --yes", "approver=approver-a"),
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
		for _, rel := range []string{"build/gate/m11-restore", "build/gate/m11-served", "build/gate/m11-root", "build/gate/m11-mgmtkey", "build/gate/m11-roll"} {
			if r.exists(rel) {
				t.Errorf("%s is still there", rel)
			}
		}
		restored := r.read("stub/restored")
		for _, c := range []string{"recovery", "env-roots"} {
			if !strings.Contains(restored, "["+m11Env(c, "held")+"]") || strings.Contains(restored, m11Env(c, "cached")) {
				t.Errorf("the restore of %s did not post the envelope that mgmtd holds, or it posted the cached set:\n%s", c, restored)
			}
		}
		if strings.Contains(restored, "mgmt-keys") || strings.Contains(calls, "keysets -- serve") {
			t.Errorf("the repair restored a class that is not forced, or served a set:\n%s\n%s", restored, calls)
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
		{"restore fails", "restore-fail", "build/gate/m11-served", "keysets restore for recovery failed", func(r *m9Rig) {
			r.write("build/gate/m11-served", "recovery\n")
			r.m11Keysets("recovery")
		}},
		{"rotate fails", "rotate-fail", "build/gate/m11-root", "pki:rotate-root failed", func(r *m9Rig) {
			r.write("build/gate/m11-root", "mode=planned")
			r.write("build/pki/root-next.env", "NEW_SHA256=x\n")
		}},
		{"mgmt key rotation fails", "mgmtkey-fail", "build/gate/m11-mgmtkey", "rotate-signing-key failed", func(r *m9Rig) {
			r.write("build/gate/m11-mgmtkey", "mode=emergency")
			r.m11MgmtKeys(1, true, true, true)
		}},
		{"a forced envelope that stays", "restore-keeps-forced", "build/gate/m11-served", "still serves a forced envelope for recovery", func(r *m9Rig) {
			r.write("build/gate/m11-served", "recovery\n")
			r.m11Keysets("recovery")
		}},
		{"cell:up fails", "cellup-fail", "build/gate/m11-roll", "CELL=dev-cell-1 mise run cell:up failed", func(r *m9Rig) {
			r.write("build/images.env", "# overlay "+strings.Repeat("a", 64)+"\n")
			r.state("cellup-fail", "dev-cell-1")
		}},
		{"cell:link fails", "celllink-fail", "build/gate/m11-roll", "cell:link failed", func(r *m9Rig) {
			r.write("build/images.env", "# overlay "+strings.Repeat("a", 64)+"\n")
		}},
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
	t.Run("a served class that mgmtd holds no set for", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-served", "mgmt-keys\n")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || !strings.Contains(errOut, "mgmtd holds no mgmt-keys set") || strings.Contains(r.calls(), "keysets restore") {
			t.Errorf("exit %d, stderr %q; want a stop that names the class", code, errOut)
		}
	})
	t.Run("a forced class with no marker is not restored and fails with the owner command", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Keysets("mgmt-keys")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || r.exists("stub/restored") || strings.Contains(r.calls(), "keysets restore") ||
			!strings.Contains(errOut, "the repair left forced key set classes") || !strings.Contains(errOut, "forced envelope for the class mgmt-keys, and build/gate/m11-served does not name it") || !strings.Contains(errOut, "mise run mgmt -- keysets restore") {
			t.Errorf("exit %d, stderr %q, calls %s; want a failure with the owner command and no restore", code, errOut, r.calls())
		}
	})
	t.Run("the final message names both leftovers", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Keysets("mgmt-keys")
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || !strings.Contains(errOut, "the repair left held cluster keys and forced key set classes") {
			t.Errorf("exit %d, stderr %q; want a message that names both", code, errOut)
		}
	})
	t.Run("a marked class is restored and an unmarked forced class is left", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Keysets("recovery", "mgmt-keys")
		r.write("build/gate/m11-served", "recovery\n")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		restored := r.read("stub/restored")
		if code != 1 || !strings.Contains(restored, "["+m11Env("recovery", "held")+"]") || strings.Contains(restored, "mgmt-keys") || r.exists("build/gate/m11-served") ||
			!strings.Contains(errOut, "forced envelope for the class mgmt-keys") || strings.Contains(errOut, "for the class recovery") {
			t.Errorf("exit %d, stderr %q, restored %q; want recovery restored, mgmt-keys reported, exit 1", code, errOut, restored)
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
	t.Run("a root rotation in flight continues", func(t *testing.T) {
		t.Parallel()
		for name, setup := range map[string]func(r *m9Rig){
			"a staged root":       func(r *m9Rig) { r.write("build/pki/root-next.env", "NEW_SHA256=x\n") },
			"switched, not acked": func(r *m9Rig) { r.write("build/pki/root.env", "ROOT_SHA256=x\nSWITCHED_AT=1700000000\n") },
		} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-root", "mode=planned")
			setup(r)
			_, errOut, code := r.run("gate-m11-repair.sh", nil)
			if code != 0 || strings.Contains(r.calls(), "--emergency") || !strings.Contains(r.calls(), "mise run pki:rotate-root approver= cell=dev-cp") || r.exists("build/gate/m11-root") {
				t.Errorf("%s: exit %d, stderr %s, calls %s; want a plain rotation in dev-cp and no marker", name, code, errOut, r.calls())
			}
		}
	})
	t.Run("a retire that waits for a cell keeps the marker and starts nothing new", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-root", "mode=planned")
		r.write("build/pki/root.env", "ROOT_SHA256=x\nSWITCHED_AT=1700000000\nRETIRE_SET=1.3\n")
		r.state("rotate-wait", "1")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || !r.exists("build/gate/m11-root") || !strings.Contains(errOut, "waits for dev-cell-2,dev-cell-3 to acknowledge") || strings.Contains(r.calls(), "--emergency") {
			t.Errorf("exit %d, stderr %s, calls %s; want status 1, the marker kept and a plain rotate call", code, errOut, r.calls())
		}
	})
	t.Run("a stale root marker is removed with a log line", func(t *testing.T) {
		t.Parallel()
		for name, setup := range map[string]func(r *m9Rig){
			"no root files": func(r *m9Rig) {},
			"retire acked": func(r *m9Rig) {
				r.write("build/pki/root.env", "ROOT_SHA256=x\nSWITCHED_AT=1700000000\nRETIRE_ACKED=7\n")
			},
			"not switched": func(r *m9Rig) { r.write("build/pki/root.env", "ROOT_SHA256=x\n") },
		} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-root", "mode=emergency")
			setup(r)
			_, errOut, code := r.run("gate-m11-repair.sh", nil)
			if code != 0 || strings.Contains(r.calls(), "pki:rotate-root") || r.exists("build/gate/m11-root") || !strings.Contains(errOut, "no root rotation is in flight") {
				t.Errorf("%s: exit %d, stderr %s, calls %s; want no rotation, a log line and no marker", name, code, errOut, r.calls())
			}
		}
	})
	t.Run("a root marker with another content fails", func(t *testing.T) {
		t.Parallel()
		for _, content := range []string{"emergency\n", "step switch\n", "mode=planned extra", "mode=Emergency", "mode=emergency mode=planned", "\n", ""} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-root", content)
			r.write("build/pki/root-next.env", "NEW_SHA256=x\n")
			_, errOut, code := r.run("gate-m11-repair.sh", nil)
			if code != 1 || !strings.Contains(errOut, "neither mode=planned nor mode=emergency") || strings.Contains(r.calls(), "pki:rotate-root") || !r.exists("build/gate/m11-root") {
				t.Errorf("marker %q: exit %d, stderr %q, calls %s; want a stop that keeps the marker", content, code, errOut, r.calls())
			}
		}
	})
	t.Run("a rotation of the mgmtd key in flight continues", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name, mode, want        string
			pending, quorum, staged bool
		}{
			{"planned, staged", "mode=planned", "mise run mgmt -- rotate-signing-key --yes approver=", true, false, true},
			{"emergency, staged and quorum", "mode=emergency", "mise run mgmt -- rotate-signing-key --yes --emergency approver=", true, true, true},
			{"emergency, quorum set only", "mode=emergency", "mise run mgmt -- rotate-signing-key --yes --emergency approver=", true, true, false},
		} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-mgmtkey", tc.mode)
			r.m11MgmtKeys(1, tc.pending, tc.quorum, tc.staged)
			_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
			calls := r.calls()
			if code != 0 || strings.Count(calls, "rotate-signing-key") != 1 || !strings.Contains(calls, tc.want) || strings.Contains(calls, "--step") || r.exists("build/gate/m11-mgmtkey") {
				t.Errorf("%s: exit %d, stderr %s, calls %s; want one run of rotate-signing-key (%q) and no marker", tc.name, code, errOut, calls, tc.want)
			}
		}
	})
	t.Run("a stage that does not match the marker is an owner action", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			name, mode      string
			keys            int
			pending, quorum bool
		}{
			{"planned, pending set and no staged key", "mode=planned", 1, true, false},
			{"emergency, planned stage", "mode=emergency", 1, true, false},
			{"emergency, staged planned key and an adopted set of two keys", "mode=emergency", 2, false, false},
		} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-mgmtkey", tc.mode)
			r.m11MgmtKeys(tc.keys, tc.pending, tc.quorum, tc.keys > 1)
			_, errOut, code := r.run("gate-m11-repair.sh", nil)
			if code != 1 || !strings.Contains(errOut, "does not match the stage of mgmtd. The owner decides with: mise run mgmt -- keysets get") || !strings.Contains(errOut, "a rotation of the mgmtd key that needs the owner") ||
				strings.Contains(r.calls(), "rotate-signing-key") || !r.exists("build/gate/m11-mgmtkey") {
				t.Errorf("%s: exit %d, stderr %q, calls %s; want status 1, the owner command, the marker kept and no rotation", tc.name, code, errOut, r.calls())
			}
		}
	})
	t.Run("a planned rotation after the commit runs sync, planes and retire in this order", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=planned")
		r.m11MgmtKeys(2, true, false, false)
		r.state("plane-key", "KEY0\n")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		calls := r.calls()
		sync := callAt(calls, "mise run hostsvc:serve -- sync")
		planes := callAt(calls, "rotate-signing-key --step planes")
		retire := callAt(calls, "rotate-signing-key --yes --step retire")
		if code != 0 || sync < 0 || planes < sync || retire < planes || strings.Count(calls, "rotate-signing-key") != 2 || strings.Count(calls, "hostsvc:serve -- sync") != 2 || r.exists("build/gate/m11-mgmtkey") {
			t.Errorf("exit %d, stderr %s, calls %s; want sync, planes and retire once each in this order and no marker", code, errOut, calls)
		}
	})
	t.Run("nothing in flight with planes on the old key runs sync and planes before the marker goes", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"mode=planned", "mode=emergency"} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-mgmtkey", mode)
			r.m11MgmtKeys(1, false, false, false)
			r.state("plane-key", "KEY0\n")
			_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
			calls := r.calls()
			sync := callAt(calls, "mise run hostsvc:serve -- sync")
			planes := callAt(calls, "rotate-signing-key --step planes")
			retire := callAt(calls, "rotate-signing-key --yes --step retire")
			if code != 0 || sync < 0 || planes < sync || (mode == "mode=planned") != (retire > planes) || strings.Count(calls, "rotate-signing-key") != 1+strings.Count(calls, "--yes --step retire") || r.exists("build/gate/m11-mgmtkey") {
				t.Errorf("%s: exit %d, stderr %s, calls %s; want sync and planes, the retire step only for a planned rotation, and no marker", mode, code, errOut, calls)
			}
		}
	})
	t.Run("an emergency rotation that finished publishes each connected cell again", func(t *testing.T) {
		t.Parallel()
		publish := func(cell string) string {
			return "mise run bundle -- publish --target " + cell + " --wait approver=approver-a"
		}
		for name, tc := range map[string]struct {
			setup      func(r *m9Rig)
			published  []string
			absent     []string
			wantCode   int
			wantLeft   []string
			wantMarker bool
		}{
			"dev-cp and both cells connected": {func(r *m9Rig) {
				r.state("verify-fail-dev-cp", "")
				r.state("verify-fail-dev-cell-1", "")
				r.state("verify-fail-dev-cell-2", "")
			}, []string{"dev-cp", "dev-cell-1", "dev-cell-2"}, nil, 0, nil, false},
			"a cell in an island stays in left": {func(r *m9Rig) {
				r.state("verify-fail-dev-cell-1", "")
				r.state("verify-fail-dev-cell-2", "")
				r.state("gw.json", `{"streams":{"dev-cell-1":1,"dev-cell-2":0}}`)
			},
				[]string{"dev-cell-1"}, []string{"dev-cell-2"}, 1, []string{"dev-cell-2 is in an island", "mise run bundle -- publish --target dev-cell-2 --wait"}, true},
			"a failed publish stays in left": {func(r *m9Rig) {
				r.state("verify-fail-dev-cell-1", "")
				r.state("verify-fail-dev-cell-2", "")
				r.state("publish-fail-dev-cell-1", "")
			},
				[]string{"dev-cell-1", "dev-cell-2"}, nil, 1, []string{"the publish of dev-cell-1 failed"}, true},
		} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-mgmtkey", "mode=emergency")
			r.m11MgmtKeys(1, false, false, false)
			tc.setup(r)
			_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
			calls := r.calls()
			for _, c := range tc.published {
				if !strings.Contains(calls, publish(c)) {
					t.Errorf("%s: no publish of %s:\n%s", name, c, calls)
				}
			}
			for _, c := range tc.absent {
				if strings.Contains(calls, "publish --target "+c) {
					t.Errorf("%s: a publish of the island cell %s:\n%s", name, c, calls)
				}
			}
			for _, w := range tc.wantLeft {
				if !strings.Contains(errOut, w) {
					t.Errorf("%s: stderr lacks %q:\n%s", name, w, errOut)
				}
			}
			if code != tc.wantCode || r.exists("build/gate/m11-mgmtkey") != tc.wantMarker {
				t.Errorf("%s: exit %d, marker %v, want exit %d, marker %v\n%s", name, code, r.exists("build/gate/m11-mgmtkey"), tc.wantCode, tc.wantMarker, errOut)
			}
		}
	})
	t.Run("a cell whose root verifies is not published, and needs no approver", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=emergency")
		r.m11MgmtKeys(1, false, false, false)
		if _, errOut, code := r.run("gate-m11-repair.sh", nil); code != 0 || strings.Contains(r.calls(), "publish --target") {
			t.Errorf("exit %d, stderr %s, calls %s; want no publish and no approver", code, errOut, r.calls())
		}
		r = newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=emergency")
		r.m11MgmtKeys(1, false, false, false)
		r.state("verify-fail-dev-cell-2", "")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 0 || strings.Contains(r.calls(), "publish --target dev-cell-1") || !strings.Contains(r.calls(), "publish --target dev-cell-2 --wait approver=approver-a") {
			t.Errorf("exit %d, stderr %s, calls %s; want a publish of dev-cell-2 only", code, errOut, r.calls())
		}
	})
	t.Run("a planned rotation publishes no cell", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=planned")
		r.m11MgmtKeys(1, false, false, false)
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "bundle --") {
			t.Errorf("exit %d, stderr %s, calls %s; want no publish", code, errOut, r.calls())
		}
	})
	t.Run("planes that stay on the old key keep the marker", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=emergency")
		r.m11MgmtKeys(1, false, false, false)
		r.state("plane-key", "KEY0\n")
		r.state("planes-noop", "")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || !strings.Contains(errOut, "the planes still do not hold the key") || !r.exists("build/gate/m11-mgmtkey") {
			t.Errorf("exit %d, stderr %q; want a stop that keeps the marker", code, errOut)
		}
	})
	t.Run("a mgmtkey marker with nothing in flight and the planes on the key is removed", func(t *testing.T) {
		t.Parallel()
		for _, mode := range []string{"mode=planned", "mode=emergency"} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-mgmtkey", mode)
			r.m11MgmtKeys(1, false, false, false)
			_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
			wantRetire := 0
			if mode == "mode=planned" {
				wantRetire = 1
			}
			if code != 0 || strings.Count(r.calls(), "rotate-signing-key --yes --step retire") != wantRetire || strings.Contains(r.calls(), "rotate-signing-key --step") || strings.Count(r.calls(), "mise run hostsvc:serve -- sync") != 2 || r.exists("build/gate/m11-mgmtkey") {
				t.Errorf("%s: exit %d, stderr %s, calls %s; want %d runs of the retire step, one sync and no marker", mode, code, errOut, r.calls(), wantRetire)
			}
		}
	})
	t.Run("a planned marker whose retire step fails keeps the marker", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=planned")
		r.m11MgmtKeys(1, false, false, false)
		r.state("mgmtkey-fail", "")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || !strings.Contains(errOut, "the republish of the signed sets failed") || !r.exists("build/gate/m11-mgmtkey") {
			t.Errorf("exit %d, stderr %q; want a left item, exit 1 and the marker kept", code, errOut)
		}
	})
	t.Run("a planned marker with no held mgmt-keys key names the cause and runs no retire step", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=planned")
		r.m11MgmtKeys(0, false, false, false)
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || !strings.Contains(errOut, "holds 0 keys in its mgmt-keys set") || strings.Contains(r.calls(), "--step retire") || !r.exists("build/gate/m11-mgmtkey") {
			t.Errorf("exit %d, stderr %q, calls %s; want the cause, no retire step and the marker kept", code, errOut, r.calls())
		}
	})
	t.Run("a planned marker whose held key is not the signing key names the cause and runs no retire step", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-mgmtkey", "mode=planned")
		r.m11MgmtKeysFirst("OTHER", 1, false, false, false)
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || !strings.Contains(errOut, "is not the key that mgmtd signs with") || strings.Contains(r.calls(), "--step retire") || !r.exists("build/gate/m11-mgmtkey") {
			t.Errorf("exit %d, stderr %q, calls %s; want the cause, no retire step and the marker kept", code, errOut, r.calls())
		}
	})
	t.Run("a mgmtkey marker with another content fails", func(t *testing.T) {
		t.Parallel()
		for _, content := range []string{"emergency\n", "mode=Planned", "mode=planned extra", "\n", ""} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-mgmtkey", content)
			r.m11MgmtKeys(1, true, true, true)
			_, errOut, code := r.run("gate-m11-repair.sh", nil)
			if code != 1 || !strings.Contains(errOut, "neither mode=planned nor mode=emergency") || strings.Contains(r.calls(), "rotate-signing-key") || !r.exists("build/gate/m11-mgmtkey") {
				t.Errorf("marker %q: exit %d, stderr %q, calls %s; want a stop that keeps the marker", content, code, errOut, r.calls())
			}
		}
	})
	t.Run("a stopped roll goes on", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/images.env", "# commit a\n# overlay "+strings.Repeat("a", 64)+"\n")
		r.state("cellup-fail", "dev-cell-2")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || !strings.Contains(errOut, "CELL=dev-cell-2 mise run cell:up failed") || !r.exists("build/gate/m11-roll") || strings.Contains(r.read("build/images.env"), "# overlay") {
			t.Fatalf("first run: exit %d, stderr %q; want a stop in the roll with the roll marker and no overlay line", code, errOut)
		}
		if out, errOut, code := r.run("gate-m11-repair.sh", nil, "--check"); code != 1 || !strings.Contains(out+errOut, "build/gate/m11-roll exists") {
			t.Errorf("--check in between: exit %d, output %q %q; want the roll marker reported", code, out, errOut)
		}
		if err := os.Remove(filepath.Join(r.root, "stub/cellup-fail")); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := r.run("gate-m11-repair.sh", nil); code != 0 {
			t.Fatalf("second run: exit %d, stderr %s", code, errOut)
		}
		calls := r.calls()
		if n := strings.Count(calls, "mise run images"); n != 1 {
			t.Errorf("%d runs of mise run images, want 1 (the second run only rolls)", n)
		}
		if strings.Count(calls, "mise run cell:up approver= cell=dev-cell-1") != 2 || strings.Count(calls, "cell=dev-cell-2") < 2 || !strings.Contains(calls, "mise run cell:link approver= cell=management") || r.exists("build/gate/m11-roll") {
			t.Errorf("the second run did not roll every workload, or kept the marker:\n%s", calls)
		}
		if _, errOut, code := r.run("gate-m11-repair.sh", nil, "--check"); code != 0 {
			t.Errorf("--check after the roll: exit %d, stderr %s", code, errOut)
		}
	})
	t.Run("a failed read of the live cells stops the roll", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/images.env", "# overlay "+strings.Repeat("a", 64)+"\n")
		r.state("inspect-fail", "")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || !strings.Contains(errOut, "the live cells are unknown") || strings.Contains(r.calls(), "cell:up") || strings.Contains(r.calls(), "cell:link") || !r.exists("build/gate/m11-roll") || strings.Contains(r.calls(), "harness:status") {
			t.Errorf("exit %d, stderr %q, calls %s; want a stop with the roll marker and no roll", code, errOut, r.calls())
		}
	})
	t.Run("a failed list of the cuts stops the repair", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "x\n")
		r.state("list-fail", "")
		_, errOut, code := r.run("gate-m11-repair.sh", nil)
		if code != 1 || !strings.Contains(errOut, "could not list its rules") || strings.Contains(r.calls(), "mgmt:resume") || strings.Contains(r.calls(), "partition heal") || !r.exists("build/gate/m11-restore") {
			t.Errorf("exit %d, stderr %q, calls %s; want a stop before the later steps", code, errOut, r.calls())
		}
	})
	t.Run("mgmt:resume needs the restore marker", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.m11Traces()
		if err := os.Remove(filepath.Join(r.root, "build/gate/m11-restore")); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "mgmt:resume") {
			t.Errorf("exit %d, stderr %s, calls %s; want no mgmt:resume with no marker", code, errOut, r.calls())
		}
	})
	t.Run("a reset line undoes the reset before the resume and restores no backup", func(t *testing.T) {
		t.Parallel()
		const backup = "state.json.backup-20261205T101500.000Z"
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset "+backup+" OLDKEY\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 {
			t.Fatalf("exit %d, stderr %s, calls %s", code, errOut, r.calls())
		}
		calls := r.calls()
		undo, resume := callAt(calls, "mise run mgmt:restore-state -- --undo-reset OLDKEY"), callAt(calls, "mise run mgmt:resume")
		if undo < 0 || resume < undo || strings.Count(calls, "mgmt:restore-state") != 1 || strings.Contains(calls, "--from") || strings.Contains(calls, "mise run cell:up") || r.exists("build/gate/m11-restore") {
			t.Errorf("undo at %d and resume at %d; want one undo before the resume, no --from, no cell:up while the planes hold the key, and no marker:\n%s", undo, resume, calls)
		}
	})
	t.Run("a reset line renders envd only before the resume when the planes pin another key", func(t *testing.T) {
		t.Parallel()
		const backup = "state.json.backup-20261205T101500.000Z"
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset "+backup+" OLDKEY\n")
		r.state("plane-key", "OLD\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 {
			t.Fatalf("exit %d, stderr %s, calls %s", code, errOut, r.calls())
		}
		calls := r.calls()
		order := []int{callAt(calls, "mise run mgmt:restore-state"), callAt(calls, "mise run cell:up", "cell=dev-cp", "only=envd"), callAt(calls, "mise run mgmt:resume")}
		if order[0] < 0 || order[1] < order[0] || order[2] < order[1] || strings.Count(calls, "mise run cell:up") != 1 {
			t.Errorf("want the undo, one HARNESS_ONLY=envd cell:up of dev-cp and the resume in this order, and no full cell:up (%v):\n%s", order, calls)
		}
	})
	t.Run("a rerun after a completed undo renders envd when the planes pin another key", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset state.json.backup-20261205T101500.000Z KEY1\n")
		r.state("plane-key", "RESETKEY\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 {
			t.Fatalf("exit %d, stderr %s, calls %s", code, errOut, r.calls())
		}
		calls := r.calls()
		envd, resume := callAt(calls, "mise run cell:up", "cell=dev-cp", "only=envd"), callAt(calls, "mise run mgmt:resume")
		if strings.Contains(calls, "mgmt:restore-state") || envd < 0 || resume < envd || strings.Count(calls, "mise run cell:up") != 1 {
			t.Errorf("want no undo, one envd-only render before the resume (%d, %d) and no full cell:up:\n%s", envd, resume, calls)
		}
	})
	t.Run("a reset line renders dev-cp in full after the resume when the gateway pins another key", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset state.json.backup-20261205T101500.000Z OLDKEY\n")
		r.state("gw-plane-key", "OLD\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 {
			t.Fatalf("exit %d, stderr %s, calls %s", code, errOut, r.calls())
		}
		calls := r.calls()
		envd, resume, full := callAt(calls, "mise run cell:up", "only=envd"), callAt(calls, "mise run mgmt:resume"), fullCellUpAt(calls)
		if envd < 0 || resume < envd || full < resume {
			t.Errorf("want the envd render (%d), the resume (%d) and the full cell:up of dev-cp (%d) in this order:\n%s", envd, resume, full, calls)
		}
	})
	t.Run("a failed undo stops with an owner message and does not fall back", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset state.json.backup-20261205T101500.000Z OLDKEY\n")
		r.state("restore-state-fail", "")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		calls := r.calls()
		if code != 1 || !strings.Contains(errOut, "--undo-reset failed") || !strings.Contains(errOut, "restores no backup") || strings.Contains(calls, "--from") || strings.Contains(calls, "mgmt:resume") || strings.Contains(calls, "mise run cell:up") || !r.exists("build/gate/m11-restore") {
			t.Errorf("exit %d, stderr %q, calls %s; want a stop with the owner message, one undo call, no resume, no cell:up and the marker kept", code, errOut, calls)
		}
	})
	t.Run("build/gate/m10-targets names gate:m10:repair", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m10-targets", "dev-cell-1\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || !strings.Contains(errOut, "mise run gate:m10:repair") {
			t.Errorf("exit %d, stderr %q; want the name of gate:m10:repair", code, errOut)
		}
		r2 := newRepairM11Rig(t)
		if _, errOut, code := r2.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(errOut, "gate:m10:repair") {
			t.Errorf("exit %d, stderr %q; want no name of gate:m10:repair with no marker", code, errOut)
		}
	})
	t.Run("the host service syncs before harness:status", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 {
			t.Fatalf("exit %d, stderr %s, calls %s", code, errOut, r.calls())
		}
		calls := r.calls()
		sync, status := callAt(calls, "mise run hostsvc:serve -- sync"), callAt(calls, "mise run harness:status")
		if sync < 0 || status < sync {
			t.Errorf("sync at %d and harness:status at %d; want the sync first:\n%s", sync, status, calls)
		}
	})
	t.Run("a host service spec above mgmtd is reset after the resume", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\n")
		r.state("status.json", `{"signed":{"epoch":2,"counter":2}}`+"\n")
		r.state("hostsvc-status.json", `{"running":true,"spec_revision":{"epoch":3,"counter":1}}`+"\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 {
			t.Fatalf("exit %d, stderr %s, calls %s", code, errOut, r.calls())
		}
		calls := r.calls()
		resume, reset := callAt(calls, "mise run mgmt:resume"), callAt(calls, "mise run hostsvc:serve -- spec --reset")
		if resume < 0 || reset < resume || strings.Count(calls, "spec --reset") != 1 || r.exists("build/gate/m11-restore") {
			t.Errorf("resume at %d and reset at %d; want one spec --reset after the resume and no marker:\n%s", resume, reset, calls)
		}
	})
	t.Run("a host service spec at the signed revision is kept", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\n")
		r.state("status.json", `{"signed":{"epoch":2,"counter":2}}`+"\n")
		r.state("hostsvc-status.json", `{"running":true,"spec_revision":{"epoch":2,"counter":2}}`+"\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "spec --reset") {
			t.Errorf("exit %d, stderr %s, calls %s; want no spec --reset", code, errOut, r.calls())
		}
	})
	t.Run("a refused spec reset keeps the marker", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\n")
		r.state("status.json", `{"signed":{"epoch":2,"counter":2}}`+"\n")
		r.state("hostsvc-status.json", `{"running":true,"spec_revision":{"epoch":3,"counter":1}}`+"\n")
		r.state("spec-reset-fail", "1\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 1 || !strings.Contains(errOut, "spec --reset failed") || !r.exists("build/gate/m11-restore") {
			t.Errorf("exit %d, stderr %s; want exit 1, the failure and the marker", code, errOut)
		}
	})
	t.Run("a reset line with the live key needs no undo", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset state.json.backup-20261205T101500.000Z KEY1\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "mgmt:restore-state") || !strings.Contains(r.calls(), "mise run mgmt:resume") || r.exists("build/gate/m11-restore") {
			t.Errorf("exit %d, stderr %s, calls %s; want the resume, no restore-state and no marker", code, errOut, r.calls())
		}
	})
	t.Run("a reset line with mgmtd down names the next step", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset state.json.backup-20261205T101500.000Z OLDKEY\n")
		r.state("pubkey-fail", "")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || !strings.Contains(errOut, "mise run gate:m4:repair") || strings.Contains(r.calls(), "mgmt:restore-state") || !r.exists("build/gate/m11-restore") {
			t.Errorf("exit %d, stderr %q, calls %s; want a stop that names gate:m4:repair, with the marker kept", code, errOut, r.calls())
		}
	})
	t.Run("a reset line with no key stops with an owner message", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset state.json.backup-20261205T101500.000Z\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 1 || !strings.Contains(errOut, "holds no public key") || strings.Contains(r.calls(), "mgmt:restore-state") || strings.Contains(r.calls(), "mgmt:resume") || !r.exists("build/gate/m11-restore") {
			t.Errorf("exit %d, stderr %s, calls %s; want a stop with no restore-state and the marker kept", code, errOut, r.calls())
		}
	})
	t.Run("a marker with no reset line only resumes", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || strings.Contains(r.calls(), "mgmt:restore-state") || !strings.Contains(r.calls(), "mise run mgmt:resume") {
			t.Errorf("exit %d, stderr %s, calls %s; want the resume and no restore-state", code, errOut, r.calls())
		}
	})
	t.Run("a reset line with a bad name stops the repair", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"../state.json", "state.json", "state.json.backup-$(id)"} {
			r := newRepairM11Rig(t)
			r.write("build/gate/m11-restore", "restore\nreset "+name+" OLDKEY\n")
			_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
			if code != 1 || !strings.Contains(errOut, "is no state backup") || strings.Contains(r.calls(), "mgmt:restore-state") || strings.Contains(r.calls(), "mgmt:resume") || !r.exists("build/gate/m11-restore") {
				t.Errorf("%q: exit %d, stderr %q, calls %s; want a stop before any call, with the marker kept", name, code, errOut, r.calls())
			}
		}
	})
	t.Run("a failed restore-state keeps the marker and does not resume", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/gate/m11-restore", "restore\nreset state.json.backup-20261205T101500.000Z OLDKEY\n")
		r.state("restore-state-fail", "")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || !strings.Contains(errOut, "--undo-reset failed") || strings.Contains(r.calls(), "mgmt:resume") || !r.exists("build/gate/m11-restore") {
			t.Errorf("exit %d, stderr %q, calls %s; want a stop with the marker kept", code, errOut, r.calls())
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
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver}); code != 0 || !strings.Contains(r.calls(), "approve -- keys --cell dev-cell-2 --expect-sha "+m11Sha+" --yes approver=approver-a") || r.exists("build/gate/m11-held") {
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
		if code != 1 || strings.Contains(r.calls(), "approve -- keys") || !strings.Contains(errOut, "mise run approve -- keys --cell dev-cell-2") || !strings.Contains(errOut, "the repair left held cluster keys") {
			t.Errorf("exit %d, stderr %q, calls %s; want a failure with the owner command and no approval", code, errOut, r.calls())
		}
	})
	t.Run("a recorded line with another digest is not approved and is pruned", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		other := "dev-cell-2 " + strings.Repeat("cd", 32)
		r.write("build/gate/m11-held", other+"\n")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || strings.Contains(r.calls(), "approve -- keys") || !strings.Contains(errOut, "mise run approve -- keys --cell dev-cell-2") ||
			!strings.Contains(errOut, "mgmtd holds no such keys") || r.exists("build/gate/m11-held") {
			t.Errorf("exit %d, stderr %q; want a failure, no approval, a log line and no line of the marker", code, errOut)
		}
		if _, errOut, code := r.run("gate-m11-repair.sh", nil, "--check"); code != 1 || !strings.Contains(errOut, "that no M11 test recorded") {
			t.Errorf("--check: exit %d, stderr %q", code, errOut)
		}
	})
	t.Run("GATE_M11_OVERLAY=1 lets --check pass an overlay", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.write("build/images.env", "# commit a\n# overlay "+strings.Repeat("a", 64)+"\n")
		if _, errOut, code := r.run("gate-m11-repair.sh", nil, "--check"); code != 1 || !strings.Contains(errOut, "# overlay") {
			t.Fatalf("--check without the flag: exit %d, stderr %q; want the overlay trace", code, errOut)
		}
		if _, errOut, code := r.run("gate-m11-repair.sh", []string{"GATE_M11_OVERLAY=1"}, "--check"); code != 0 {
			t.Errorf("--check with GATE_M11_OVERLAY=1: exit %d, stderr %q; want 0", code, errOut)
		}
	})
	t.Run("a line with no hold is pruned and the others stay", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		r.write("build/gate/m11-held", "dev-cell-3 "+m11Sha+"\ndev-cell-2 "+m11Sha+"\n")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 0 || !strings.Contains(errOut, "names 'dev-cell-3 "+m11Sha+"'") || r.exists("build/gate/m11-held") || !strings.Contains(r.calls(), "approve -- keys --cell dev-cell-2") {
			t.Errorf("exit %d, stderr %q, calls %s; want the stale line pruned with a log line and the hold approved", code, errOut, r.calls())
		}
	})
	t.Run("a hold that changes after the repair read is not approved", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("held", "dev-cell-2 "+m11Sha+"\n")
		r.state("held-swap", "dev-cell-2 "+strings.Repeat("cd", 32)+"\n")
		r.write("build/gate/m11-held", "dev-cell-2 "+m11Sha+"\n")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{m10Approver})
		if code != 1 || !strings.Contains(errOut, "approve -- keys for dev-cell-2 failed") || !strings.Contains(r.read("stub/held"), strings.Repeat("cd", 32)) {
			t.Errorf("exit %d, stderr %q, held %q; want a failure, and the changed hold still held", code, errOut, r.read("stub/held"))
		}
	})
	t.Run("the host service syncs after mgmtd-0 is Ready", func(t *testing.T) {
		t.Parallel()
		r := newRepairM11Rig(t)
		r.state("mgmtd-not-ready", "2")
		_, errOut, code := r.run("gate-m11-repair.sh", []string{"GATE_M11_WAIT=20", "GATE_M11_POLL=1"})
		calls := r.calls()
		if code != 0 || r.read("stub/mgmtd-not-ready") != "0\n" || callAt(calls, "get pod mgmtd-0") < 0 || callAt(calls, "hostsvc:serve -- sync") < callAt(calls, "get pod mgmtd-0") {
			t.Errorf("exit %d, stderr %q, calls %s; want the sync after the reads of mgmtd-0 until it is Ready", code, errOut, calls)
		}
		r = newRepairM11Rig(t)
		r.state("mgmtd-not-ready", "100")
		_, errOut, code = r.run("gate-m11-repair.sh", []string{"GATE_M11_WAIT=2", "GATE_M11_POLL=1"})
		if code != 1 || !strings.Contains(errOut, "mgmtd-0 is not Ready after 2s") || strings.Contains(r.calls(), "hostsvc:serve -- sync") {
			t.Errorf("exit %d, stderr %q; want a failure before the sync", code, errOut)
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
		{"a forced envelope of mgmtd", "forced envelope for the class env-roots, and build/gate/m11-served does not name it. The owner restores it with: mise run mgmt -- keysets restore", func(r *m9Rig) { r.m11Keysets("env-roots") }},
		{"a roll", "build/gate/m11-roll exists", func(r *m9Rig) { r.write("build/gate/m11-roll", "roll\n") }},
		{"a root rotation", "m11-root exists", func(r *m9Rig) { r.write("build/gate/m11-root", "mode=planned") }},
		{"a rotation of the mgmtd key", "m11-mgmtkey exists", func(r *m9Rig) { r.write("build/gate/m11-mgmtkey", "mode=emergency") }},
		{"held keys", "mgmtd holds cluster keys for dev-cell-2 (key set x) that no M11 test recorded. The owner releases them with: mise run approve -- keys --cell dev-cell-2",
			func(r *m9Rig) { r.state("held", "dev-cell-2\n") }},
		{"an unrecorded hold of dev-cell-1", "dev-cell-1 (key set x) that the key rotation test makes. The repair drops them with the key check: mise run gate:m11:repair",
			func(r *m9Rig) { r.state("held", "dev-cell-1 x\n") }},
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
		for _, want := range []string{"# overlay", "gate-m9-cut-", "m11-restore", "forced envelope for the class recovery", "m11-served names the class recovery", "m11-served names the class env-roots", "m11-root", "m11-mgmtkey",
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

// TestGateM11RepairDescription: the description of gate:m11:repair names what the script does now, and the one of gate:m11 names GATE_M11_ROOT.
func TestGateM11RepairDescription(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("../../mise.toml")
	if err != nil {
		t.Fatal(err)
	}
	desc := func(task string) string {
		for _, l := range strings.Split(string(b), "\n") {
			if i := strings.Index(l, "[tasks.\""+task+"\"]"); i == 0 {
				rest := strings.SplitAfter(string(b), l+"\n")[1]
				return strings.SplitN(rest, "\n", 2)[0]
			}
		}
		t.Fatalf("mise.toml has no task %s", task)
		return ""
	}
	repair := desc("gate:m11:repair")
	for _, want := range []string{"management workloads", "put the sets that mgmtd holds back", "in flight", "a test recorded", "mgmt -- rotate-signing-key"} {
		if !strings.Contains(repair, want) {
			t.Errorf("the description of gate:m11:repair lacks %q", want)
		}
	}
	if strings.Contains(repair, "cached") {
		t.Errorf("the description of gate:m11:repair still names the cache: %s", repair)
	}
	for _, want := range []string{"GATE_M11_ROOT=1", "GATE_M11_MGMTKEY=1", "GATE_M11_RESTORE=1"} {
		if !strings.Contains(desc("gate:m11"), want) {
			t.Errorf("the description of gate:m11 does not name %s", want)
		}
	}
}

// fullCellUpAt returns the index of the call log line of mise run cell:up for dev-cp with no HARNESS_ONLY, or -1.
func fullCellUpAt(calls string) int {
	for i, l := range strings.Split(calls, "\n") {
		if strings.Contains(l, "mise run cell:up") && strings.Contains(l, "cell=dev-cp") && strings.HasSuffix(l, "only=") {
			return i
		}
	}
	return -1
}
