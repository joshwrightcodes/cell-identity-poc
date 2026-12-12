package scripts

import (
	"os"
	"strings"
	"testing"
)

// newGateM12Rig is an m9Rig with stubs for the scripts that gate.sh m12 calls: the repair checks of M6 to M12 and the token scan.
// stub/<m>-check-fail makes the check of milestone <m> fail, and stub/kmsd-down makes mise run kms:serve -- status report a stopped kmsd.
func newGateM12Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newGateM11Rig(t)
	r.write("scripts/gate-m12-repair.sh", "#!/usr/bin/env bash\necho \"m12 repair $* approver=${POC_APPROVER:-}\" >>\"$STUB_DIR/calls\"\n"+
		"[[ ! -e \"$STUB_DIR/m12-check-fail\" ]] || { echo 'a trace of m12. Run: mise run gate:m12:repair'; exit 1; }\n")
	return r
}

func readRepoFile(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile("../../" + rel)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestGateM12Wired: mise.toml defines gate:m12 and gate:m12:repair, and harness/versions.env holds the provisional limits with a comment that names them.
func TestGateM12Wired(t *testing.T) {
	t.Parallel()
	toml := readRepoFile(t, "mise.toml")
	for _, want := range []string{"[tasks.\"gate:m12\"]", "run = \"scripts/gate.sh m12\"", "[tasks.\"gate:m12:repair\"]", "run = \"scripts/gate-m12-repair.sh\""} {
		if !strings.Contains(toml, want) {
			t.Errorf("mise.toml lacks %q", want)
		}
	}
	i := strings.Index(toml, "[tasks.\"poc:gate\"]")
	if i < 0 || !strings.Contains(toml[i:], "gate:m10, gate:m12, gate:m15 and gate:m13") {
		t.Errorf("the description of poc:gate does not list gate:m12 after gate:m10 and before gate:m15")
	}
	env := readRepoFile(t, "harness/versions.env")
	for _, want := range []string{"\nGATE_M12_BUDGET_MINUTES=25\n", "\nGATE_M12_TEST_TIMEOUT_MINUTES=50\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("harness/versions.env lacks the line %q", strings.TrimSpace(want))
		}
	}
	j := strings.Index(env, "# gate:m12 budget")
	if j < 0 || !strings.Contains(env[j:j+400], "2026-12-09") || strings.Contains(strings.SplitN(env, "# gate:m13 budget", 2)[0], "provisional") {
		t.Errorf("harness/versions.env has no dated, measured comment above the limits of M12, or it still names a limit provisional")
	}
	if info, err := os.Stat("../../scripts/gate-m12-repair.sh"); err != nil || info.Mode()&0o111 == 0 {
		t.Errorf("scripts/gate-m12-repair.sh is missing or not executable: %v", err)
	}
}

// TestGateM12Chains: gate.sh m12 names itself in its usage, runs the repair checks of M6 to M12 and the image check, then the tests with the pattern ^TestM12 and
// the limits of harness/versions.env, then the token scan. It needs POC_APPROVER, and an empty limit stops it before the tests.
func TestGateM12Chains(t *testing.T) {
	t.Parallel()
	t.Run("usage", func(t *testing.T) {
		t.Parallel()
		text := readRepoFile(t, "scripts/gate.sh")
		if strings.Count(text, "m11|m12|m13|m15 [go test arguments]") != 2 {
			t.Errorf("the header and the usage message of gate.sh do not both list m12 after m11")
		}
	})
	t.Run("order", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m12")
		calls := r.calls()
		if code != 0 {
			t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
		}
		order := []int{callAt(calls, "m6 repair --check"), callAt(calls, "m7 repair --check"), callAt(calls, "m8 repair --check"), callAt(calls, "m9 repair --check"),
			callAt(calls, "m10 repair --check"), callAt(calls, "m11 repair --check approver=approver-a"), callAt(calls, "m12 repair --check approver=approver-a"),
			callAt(calls, "kind-dev-cp -n cell-system get statefulset/bundle-store"), callAt(calls, "mise run kms:serve -- status"),
			callAt(calls, "go test", "-run ^TestM12", " -json "), callAt(calls, "scan ")}
		for i := range order {
			if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
				t.Fatalf("want the checks of M6 to M12, the image check, the status of kmsd, the tests and the token scan in this order (%v):\n%s", order, calls)
			}
		}
		runs := goRuns(calls)
		if len(runs) != 1 || !strings.Contains(runs[0], " -timeout 50m ") || !strings.Contains(runs[0], "-tags e2e") {
			t.Errorf("runs %q, want one run with -timeout 50m", runs)
		}
		if strings.Contains(calls, "m15 repair") {
			t.Errorf("gate m12 ran the check of M15:\n%s", calls)
		}
	})
	t.Run("a failed check", func(t *testing.T) {
		t.Parallel()
		for _, m := range []string{"m6", "m7", "m8", "m9", "m10", "m11", "m12"} {
			r := newGateM12Rig(t)
			r.state(m+"-check-fail", "")
			out, errOut, code := r.run("gate.sh", []string{m10Approver}, "m12")
			if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(out+errOut, "mise run gate:"+m+":repair") {
				t.Errorf("%s: exit %d, stderr %q; want a stop before the tests that names the repair", m, code, errOut)
			}
		}
	})
	t.Run("no approver", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		_, errOut, code := r.run("gate.sh", nil, "m12")
		if code != 3 || !strings.Contains(errOut, "POC_APPROVER") || strings.Contains(r.calls(), "repair --check") || len(goRuns(r.calls())) != 0 {
			t.Fatalf("exit %d, stderr %q; want exit 3 that names POC_APPROVER, before every check", code, errOut)
		}
	})
	t.Run("an empty limit", func(t *testing.T) {
		t.Parallel()
		for _, name := range []string{"GATE_M12_BUDGET_MINUTES", "GATE_M12_TEST_TIMEOUT_MINUTES"} {
			r := newGateM12Rig(t)
			r.setVersion(name, "")
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m12")
			if code == 0 || !strings.Contains(errOut, name+" is empty in harness/versions.env") || len(goRuns(r.calls())) != 0 {
				t.Errorf("%s: exit %d, stderr %q; want a stop before the tests", name, code, errOut)
			}
		}
	})
	t.Run("a token in a log", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		r.state("scan-hit", "")
		_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m12")
		if code == 0 || len(goRuns(r.calls())) != 1 || !strings.Contains(errOut, "found a token") {
			t.Fatalf("exit %d, stderr %q; want a failure after the tests", code, errOut)
		}
	})
}

// TestGateM12RotateFlag: with GATE_M12_ROTATE unset the gate skips TestM12KekRotation, and a -run that selects it stops the gate. With the flag set,
// the gate runs it and adds 30 minutes to the timeout and to the budget.
func TestGateM12RotateFlag(t *testing.T) {
	t.Parallel()
	const skip = "-skip ^(TestM12KekRotation)$"
	t.Run("skip", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			env  []string
			skip bool
		}{{nil, true}, {[]string{"GATE_M12_ROTATE=0"}, true}, {[]string{"GATE_M12_ROTATE="}, true}, {[]string{"GATE_M12_ROTATE=1"}, false}} {
			r := newGateM12Rig(t)
			_, errOut, code := r.run("gate.sh", append([]string{m10Approver}, tc.env...), "m12")
			runs := goRuns(r.calls())
			if code != 0 || len(runs) != 1 || strings.Contains(runs[0], skip) != tc.skip || (!tc.skip && strings.Contains(runs[0], "-skip")) {
				t.Errorf("env %v: exit %d, runs %q, stderr %s; want skip %v", tc.env, code, runs, errOut, tc.skip)
			}
		}
	})
	t.Run("a run that names the rotation test", func(t *testing.T) {
		t.Parallel()
		for _, run := range []string{"TestM12KekRotation", "TestM12Kek", "TestM12.*Rotation", "^TestM12KekRotation$", "TestM12KekRotation/new_key_active"} {
			for _, form := range [][]string{{"-run", run}, {"-run=" + run}, {"-test.run", run}} {
				r := newGateM12Rig(t)
				_, errOut, code := r.run("gate.sh", []string{m10Approver}, append([]string{"m12"}, form...)...)
				if code == 0 || !strings.Contains(errOut, "GATE_M12_ROTATE=1") || len(goRuns(r.calls())) != 0 {
					t.Errorf("%v: exit %d, stderr %q, runs %q; want a failure that names GATE_M12_ROTATE=1 and no go test", form, code, errOut, goRuns(r.calls()))
				}
				r = newGateM12Rig(t)
				_, errOut, code = r.run("gate.sh", []string{m10Approver, "GATE_M12_ROTATE=1"}, append([]string{"m12"}, form...)...)
				if code != 0 || len(goRuns(r.calls())) != 1 {
					t.Errorf("%v with the flag: exit %d, stderr %s; want one go test", form, code, errOut)
				}
			}
		}
		for _, run := range []string{"TestM12SecretsEncrypted", "^TestM12Kmsd", "TestM12StoreScope"} {
			r := newGateM12Rig(t)
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, "m12", "-run", run)
			if code != 0 || len(goRuns(r.calls())) != 1 {
				t.Errorf("-run %q: exit %d, stderr %s; want one go test", run, code, errOut)
			}
		}
	})
	t.Run("the timeout and the budget", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			env  []string
			want string
		}{{nil, " -timeout 50m "}, {[]string{"GATE_M12_ROTATE=1"}, " -timeout 60m "}} {
			r := newGateM12Rig(t)
			_, errOut, code := r.run("gate.sh", append([]string{m10Approver}, tc.env...), "m12")
			if runs := goRuns(r.calls()); code != 0 || len(runs) != 1 || !strings.Contains(runs[0], tc.want) {
				t.Errorf("env %v: exit %d, runs %q, stderr %s; want %q", tc.env, code, runs, errOut, tc.want)
			}
		}
		for _, tc := range []struct {
			env  []string
			pass bool
		}{{nil, false}, {[]string{"GATE_M12_ROTATE=1"}, true}} {
			r := newGateM12Rig(t)
			r.setVersion("GATE_M12_BUDGET_MINUTES", "0")
			_, errOut, code := r.run("gate.sh", append([]string{m10Approver, "STUB_TEST_SLEEP=2"}, tc.env...), "m12")
			if (code == 0) != tc.pass || (!tc.pass && !strings.Contains(errOut, "over the budget of 0 minutes")) || (tc.pass && strings.Contains(errOut, "over the budget")) {
				t.Errorf("env %v: exit %d, stderr %q; want pass %v", tc.env, code, errOut, tc.pass)
			}
		}
	})
}

// TestGateM6NeedsKmsd: gate.sh m6, m6-provision and m12 run mise run kms:serve -- status before the tests and stop with the start command when kmsd does not run.
// Another milestone does not read it.
func TestGateM6NeedsKmsd(t *testing.T) {
	t.Parallel()
	for _, m := range []string{"m6", "m6-provision", "m12"} {
		t.Run(m+" with kmsd", func(t *testing.T) {
			t.Parallel()
			r := newGateM12Rig(t)
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, m)
			calls := r.calls()
			if code != 0 || len(goRuns(calls)) != 1 {
				t.Fatalf("exit %d, stderr %s\ncalls %s", code, errOut, calls)
			}
			if k, g := callAt(calls, "mise run kms:serve -- status"), callAt(calls, "go test", " -json "); k < 0 || k > g {
				t.Errorf("the status of kmsd (%d) is not before the tests (%d):\n%s", k, g, calls)
			}
		})
		t.Run(m+" without kmsd", func(t *testing.T) {
			t.Parallel()
			r := newGateM12Rig(t)
			r.state("kmsd-down", "")
			_, errOut, code := r.run("gate.sh", []string{m10Approver}, m)
			if code == 0 || len(goRuns(r.calls())) != 0 || !strings.Contains(errOut, "mise run kms:serve -- start") {
				t.Errorf("exit %d, stderr %q, runs %q; want a stop before the tests that names the start command", code, errOut, goRuns(r.calls()))
			}
		})
	}
	t.Run("m8 does not read kmsd", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		r.state("kmsd-down", "")
		if _, errOut, code := r.run("gate.sh", []string{m10Approver}, "m8"); code != 0 || strings.Contains(r.calls(), "kms:serve") {
			t.Errorf("exit %d, stderr %q; want no read of kmsd\n%s", code, errOut, r.calls())
		}
	})
}

// TestGateTokenScanKmsShapes: the scan fails on the lines KMS-KEK: and KMS-TLS:, reads the log of kmsd, and reads the containers of the image kms-plugin. It never
// prints the line.
func TestGateTokenScanKmsShapes(t *testing.T) {
	t.Parallel()
	text := readRepoFile(t, "scripts/gate-token-scan.sh")
	for _, want := range []string{"|KMS-KEK:", "|KMS-TLS:", "kms-plugin)", "kms/serve.log"} {
		if !strings.Contains(text, want) {
			t.Errorf("gate-token-scan.sh lacks %q", want)
		}
	}
	for _, tc := range []struct {
		name, prefix string
	}{{"KEK", "KMS-KEK:"}, {"TLS", "KMS-TLS:"}} {
		t.Run("kmsd log "+tc.name, func(t *testing.T) {
			t.Parallel()
			r := newGateM12Rig(t)
			r.write("scripts/gate-token-scan.sh", readRepoFile(t, "scripts/gate-token-scan.sh"))
			r.write("build/kms/serve.log", "started\nread "+tc.prefix+"fixture-not-a-key\n")
			r.write("bin/kubectl", `#!/usr/bin/env bash
case " $* " in *" get pods -A -o json "*) echo '{"items":[]}' ;; *) echo "unexpected kubectl call: $*" >&2; exit 2 ;; esac
`)
			out, errOut, code := r.run("gate-token-scan.sh", []string{"HOSTSVC_STEPS_DIR=" + r.root + "/steps"}, "2026-11-15T01:02:03Z")
			if code != 1 || !strings.Contains(out, "build/kms/serve.log line 2") || strings.Contains(out+errOut, "fixture-not-a-key") {
				t.Errorf("exit %d, stdout %q, stderr %q; want a failure at line 2 and no line printed", code, out, errOut)
			}
		})
	}
	t.Run("a rotated kmsd log", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		r.write("scripts/gate-token-scan.sh", readRepoFile(t, "scripts/gate-token-scan.sh"))
		r.write("build/kms/serve.log", "started\n")
		r.write("build/kms/serve.log.1", "read KMS-KEK:fixture-not-a-key\n")
		r.write("bin/kubectl", `#!/usr/bin/env bash
case " $* " in *" get pods -A -o json "*) echo '{"items":[]}' ;; *) echo "unexpected kubectl call: $*" >&2; exit 2 ;; esac
`)
		out, errOut, code := r.run("gate-token-scan.sh", []string{"HOSTSVC_STEPS_DIR=" + r.root + "/steps"}, "2026-11-15T01:02:03Z")
		if code != 1 || !strings.Contains(out, "build/kms/serve.log.1 line 1") || strings.Contains(out+errOut, "fixture-not-a-key") {
			t.Errorf("exit %d, stdout %q, stderr %q; want a failure at serve.log.1 line 1 and no line printed", code, out, errOut)
		}
	})
	t.Run("a kmsd log that cannot be read", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		r.write("scripts/gate-token-scan.sh", readRepoFile(t, "scripts/gate-token-scan.sh"))
		r.write("build/kms/serve.log.1", "clean\n")
		if err := os.Chmod(r.root+"/build/kms/serve.log.1", 0o000); err != nil {
			t.Fatal(err)
		}
		r.write("bin/kubectl", `#!/usr/bin/env bash
case " $* " in *" get pods -A -o json "*) echo '{"items":[]}' ;; *) echo "unexpected kubectl call: $*" >&2; exit 2 ;; esac
`)
		out, errOut, code := r.run("gate-token-scan.sh", []string{"HOSTSVC_STEPS_DIR=" + r.root + "/steps"}, "2026-11-15T01:02:03Z")
		if code != 1 || !strings.Contains(out, "cannot read build/kms/serve.log.1") {
			t.Errorf("exit %d, stdout %q, stderr %q; want a failure that names the file", code, out, errOut)
		}
	})
	t.Run("a key in a kms-plugin container log", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		r.write("scripts/gate-token-scan.sh", readRepoFile(t, "scripts/gate-token-scan.sh"))
		r.write("bin/kubectl", `#!/usr/bin/env bash
case " $* " in
  *" get pods -A -o json "*) echo '{"items":[{"metadata":{"namespace":"kube-system","name":"kms-plugin-n1"},"spec":{"containers":[{"name":"plugin","image":"localhost:5001/kms-plugin@sha256:aa"}]},"status":{"containerStatuses":[{"name":"plugin","restartCount":0}]}}]}' ;;
  *" logs kms-plugin-n1 "*) printf 'ok\nwrapped KMS-KEK:fixture-not-a-key\n' ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`)
		out, errOut, code := r.run("gate-token-scan.sh", []string{"HOSTSVC_STEPS_DIR=" + r.root + "/steps"}, "2026-11-15T01:02:03Z")
		if code != 1 || !strings.Contains(out, "kube-system/kms-plugin-n1 plugin line 2") || strings.Contains(out+errOut, "fixture-not-a-key") {
			t.Errorf("exit %d, stdout %q, stderr %q; want a failure at line 2 of the plugin log and no line printed", code, out, errOut)
		}
	})
	t.Run("a clean kmsd log", func(t *testing.T) {
		t.Parallel()
		r := newGateM12Rig(t)
		r.write("scripts/gate-token-scan.sh", readRepoFile(t, "scripts/gate-token-scan.sh"))
		r.write("build/kms/serve.log", "started\nbound dev-cell-2\n")
		r.write("bin/kubectl", `#!/usr/bin/env bash
case " $* " in *" get pods -A -o json "*) echo '{"items":[]}' ;; *) echo "unexpected kubectl call: $*" >&2; exit 2 ;; esac
`)
		if out, errOut, code := r.run("gate-token-scan.sh", []string{"HOSTSVC_STEPS_DIR=" + r.root + "/steps"}, "2026-11-15T01:02:03Z"); code != 0 {
			t.Errorf("exit %d, stdout %q, stderr %q; want a pass", code, out, errOut)
		}
	})
}

// TestPocGateFastRunsM12: poc-gate.sh fast runs gate:m12 right after gate:m10 and before gate:m15, and a failed gate:m12 stops it before gate:m15. The slow tier does not run it.
func TestPocGateFastRunsM12(t *testing.T) {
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
	if i10, i12, i15 := indexOf(got, "gate:m10"), indexOf(got, "gate:m12"), indexOf(got, "gate:m15"); i10 < 0 || i12 != i10+1 || i15 != i12+1 {
		t.Errorf("gates %v, want gate:m12 between gate:m10 and gate:m15", got)
	}
	r = newM9Rig(t)
	_, errOut, code := r.run("poc-gate.sh", []string{"STUB_FAIL_GATES=gate:m12"}, "fast")
	if got := gates(r.calls()); code == 0 || indexOf(got, "gate:m15") >= 0 || !strings.Contains(errOut, "gate:m12") {
		t.Errorf("exit %d, gates %v, stderr %q; want a stop at gate:m12", code, got, errOut)
	}
	r = newM9Rig(t)
	if _, _, code := r.run("poc-gate.sh", nil, "slow"); code != 0 || indexOf(gates(r.calls()), "gate:m12") >= 0 {
		t.Errorf("the slow tier ran gate:m12:\n%s", r.calls())
	}
}

// m12Mise stands in for mise in the repair tests of M12. It is m11Mise with two more entries, and it logs ADMISSION_WARN_ONLY too. stub/retiring holds one
// line "<cluster> <key_id>..." for each cluster with retiring KEKs, and mise run kms:serve -- status shows them. stub/kmsd-down makes the status report a
// stopped kmsd, and kms:serve -- start ends it. kms:rotate-kek -- --cluster <c> ends the retiring KEKs of the cluster, and fails when stub/rotate-kek-fail exists.
var m12Mise = strings.Replace(strings.Replace(strings.Replace(m11Mise, `      "keys held")`, `      "op list") cat "$d/ops.json" 2>/dev/null || echo '{"ops":[]}' ;;
      "op close"*) [[ ! -e "$d/op-close-fail" ]] || exit 1; ;;
      "keys held")`, 1), `only=${HARNESS_ONLY:-}"`, `only=${HARNESS_ONLY:-} warn=${ADMISSION_WARN_ONLY-unset}"`, 1),
	`case "$1 $2 $3" in
`, `case "$1 $2 $3" in
  "run kms:serve --")
    case "$4" in
      status)
        if [[ -e "$d/kmsd-down" ]]; then echo '{"running":false,"kmsd":null}'; exit 0; fi
        jq -nc --rawfile r "$d/retiring" --rawfile p "$d/pending" --rawfile a "$d/active" '
          def rows(x): [x | split("\n")[] | select(length > 0) | split(" ")];
          rows($r) as $R | rows($p) as $P | rows($a) as $A
          | ([$R[] | .[0]] + [$P[] | .[0]] + [$A[] | .[0]] | unique) as $names
          | {running: true, kmsd: {clusters: (reduce $names[] as $c ({}; ([$R[] | select(.[0] == $c) | .[1:][]]) as $ret | .[$c] = {state: "active",
              key_id: (([$A[] | select(.[0] == $c) | .[1]] | first) // "20260101T000000Z"), retiring: $ret,
              held: (1 + ($ret | length) + ([$P[] | select(.[0] == $c)] | length))}))}}' 2>/dev/null \
          || echo '{"running":true,"kmsd":{"clusters":{}}}' ;;
      start) [[ ! -e "$d/kmsd-start-fail" ]] || exit 1; rm -f "$d/kmsd-down" ;;
      *) echo "unexpected kms:serve call: $*" >&2; exit 2 ;;
    esac ;;
  "run bundle --")
    if [[ "$4" == digest ]]; then
      [[ ! -e "$d/digest-fail" ]] || exit 1
      cat "$d/render-digest" 2>/dev/null || echo `+m12Digest+`
      exit 0
    fi
    [[ "$4" == publish ]] || exit 2
    [[ ! -e "$d/publish-fail-$6" ]] || { echo '{"error":"the set did not apply"}'; exit 1; }
    [[ ! -e "$d/publish-nodigest" ]] || exit 0
    echo "{\"target\":\"$6\",\"rootDigest\":\"$(cat "$d/new-digest" 2>/dev/null || echo `+m12Digest+`)\"}" ;;
  "run kmsd --")
    [[ "$4 $5 $6 $8 ${10}" == "ctl promote --socket --cluster --key-id" && "$7" == "build/kms/ctl.sock" && ! -e "$d/promote-fail" ]] || exit 1
    old="$(awk -v c="$9" '$1 == c { print $2 }' "$d/active")"
    grep -v "^$9\( \|\$\)" "$d/pending" >"$d/pending.new"; mv "$d/pending.new" "$d/pending"
    grep -v "^$9\( \|\$\)" "$d/active" >"$d/active.new"; mv "$d/active.new" "$d/active"
    echo "$9 ${11}" >>"$d/active"; echo "$9 ${old:-20260101T000000Z}" >>"$d/retiring" ;;
  "run kms:rotate-kek --")
    [[ "$4" == --cluster && ! -e "$d/rotate-kek-fail" ]] || exit 1
    grep -v "^$5\( \|\$\)" "$d/retiring" >"$d/retiring.new"; mv "$d/retiring.new" "$d/retiring" ;;
`, 1)

// m12Kubectl is m11Kubectl for the namespaces m12-, and it accepts the delete of a Role or a binding.
var m12Kubectl = strings.Replace(strings.Replace(m11Kubectl, `m11-*`, `m12-*`, 1), `  *) echo "unexpected kubectl call`, `  *" delete role "*|*" delete application "*|*" delete externalsecret "*|*" delete secret "*|*" delete rolebinding "*|*" delete clusterrole "*|*" delete clusterrolebinding "*)
    [[ ! -e "$d/role-delete-fail" ]] || exit 1
    kind="" name="" args=("$@")
    for ((i = 0; i < ${#args[@]}; i++)); do [[ "${args[i]}" != delete ]] || { kind="${args[i+1]}"; name="${args[i+2]}"; }; done
    [[ ! -e "$d/fail-$kind" ]] || { echo "error: $kind refused" >&2; exit 1; }
    if [[ -f "$d/present" ]]; then
      if grep -qx "$kind $name" "$d/present"; then
        grep -vx "$kind $name" "$d/present" >"$d/present.new"; mv "$d/present.new" "$d/present"
      elif [[ " $* " != *" --ignore-not-found "* ]]; then
        echo "Error from server (NotFound): $kind $name not found" >&2; exit 1
      fi
    fi ;;
  *" get validatingadmissionpolicybindings "*)
    [[ ! -e "$d/bindings-fail" ]] || { echo "refused" >&2; exit 1; }
    cat "$d/bindings-$ctx.json" 2>/dev/null || echo '{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny"]}},{"metadata":{"name":"beta"},"spec":{"validationActions":["Deny","Audit"]}}]}' ;;
  *) echo "unexpected kubectl call`, 1)

// newRepairM12Rig is an m9Rig with the stubs that gate-m12-repair.sh calls: mise, kubectl and docker. The rig has no trace, and kmsd runs with no retiring KEK.
func newRepairM12Rig(t *testing.T) *m9Rig {
	t.Helper()
	r := newM9Rig(t)
	r.write("bin/mise", m12Mise)
	r.write("bin/kubectl", m12Kubectl)
	r.state("retiring", "")
	r.state("pending", "")
	r.state("active", "")
	for _, c := range []string{"management", "dev-cp", "dev-cell-1", "dev-cell-2"} {
		r.write("build/"+c+"/bundles/admission/manifests.yaml", "apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n  name: alpha\n---\n"+
			"apiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n  name: beta\n")
	}
	return r
}

const m12Digest = "sha256:abababababababababababababababababababababababababababababababab"

// m12Traces writes every trace that a stopped run can leave: a stopped kmsd, a rotation of dev-cell-1 with a retiring KEK and one of dev-cell-2 with none, an
// overlay line, two Roles, a cluster in warn mode, a probe set in dev-cell-2 and a namespace m12- in dev-cell-1 (and m11-keep, which stays).
func (r *m9Rig) m12Traces() {
	r.t.Helper()
	r.write("build/gate/m12-kmsd", "stopped 2026-12-08T01:02:03Z\n")
	r.state("kmsd-down", "")
	r.write("build/gate/m12-rotation", "dev-cell-1 promoted 20261208T010101Z 20261208T020202Z\ndev-cell-1 canary 20261208T010101Z 20261208T020202Z\ndev-cell-2 retired 20261207T010101Z 20261207T020202Z\n")
	r.state("retiring", "dev-cell-1 20261208T010101Z\n")
	r.write("build/images.env", "# commit abc\n# overlay "+strings.Repeat("a", 64)+"\nIMAGE_CELLD=localhost:5001/celld@sha256:"+strings.Repeat("a", 64)+"\n")
	r.write("build/gate/m12-roles", "dev-cell-2 m12-ab12cd role m12-temp-probe\ndev-cell-2 m12-ab12cd rolebinding m12-temp-probe\n")
	r.write("build/gate/m12-warn", "dev-cell-1\n")
	r.write("build/gate/m12-sets", "dev-cell-2 "+m12Digest+"\n")
	r.state("ns-dev-cell-1", "namespace/m12-ab12cd\nnamespace/m11-keep\n")
}

var m12Env = []string{m10Approver, "ADMISSION_WARN_ONLY=1", "POC_IMAGES_OVERLAY=/x/overlay.json"}

// TestGateM12RepairOrder: gate-m12-repair.sh runs, in this order: kmsd start, the rotation of each cluster that kmsd shows with a retiring KEK, a full images run
// with no overlay and the roll, the delete of the Roles, admission with Deny in each cluster of m12-warn, the publish of each probe set, the delete of the m12- namespaces
// and harness:status. It removes each file.
func TestGateM12RepairOrder(t *testing.T) {
	t.Parallel()
	r := newRepairM12Rig(t)
	r.m12Traces()
	_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
	calls := r.calls()
	if code != 0 {
		t.Fatalf("exit %d\nstderr %s\ncalls %s", code, errOut, calls)
	}
	order := []int{
		callAt(calls, "mise run kms:serve -- start"),
		callAt(calls, "mise run kms:serve -- status"),
		callAt(calls, "mise run kms:rotate-kek -- --cluster dev-cell-1"),
		callAt(calls, "mise run images", "overlay=unset"),
		callAt(calls, "mise run cell:up", "cell=dev-cell-1", "only= "),
		callAt(calls, "mise run cell:link", "cell=management", "link=mgmt-api"),
		callAt(calls, "kind-dev-cell-2 -n m12-ab12cd delete role m12-temp-probe"),
		callAt(calls, "kind-dev-cell-2 -n m12-ab12cd delete rolebinding m12-temp-probe"),
		callAt(calls, "kind-dev-cell-1", "delete namespace m12-ab12cd"),
		callAt(calls, "mise run cell:up", "cell=dev-cell-1", "only=admission", "warn=unset"),
		callAt(calls, "mise run bundle -- publish --target dev-cell-2 --wait", "approver=approver-a"),
		callAt(calls, "mise run harness:status"),
	}
	for i := range order {
		if order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
			t.Fatalf("want kmsd, rotation, images, roll, Roles, delete of the namespaces, admission, publish, harness:status in this order (%v):\n%s", order, calls)
		}
	}
	if strings.Contains(calls, "rotate-kek -- --cluster dev-cell-2") || strings.Contains(calls, "m11-keep") || strings.Contains(calls, "publish --target dev-cell-1") {
		t.Errorf("the repair rotated a cluster with no retiring KEK, touched another prefix or published an untouched cluster:\n%s", calls)
	}
	if strings.Contains(calls, "mise run kms:create-kek") || strings.Contains(calls, "new-kek") {
		t.Errorf("the repair made a new KEK:\n%s", calls)
	}
	for _, rel := range []string{"m12-kmsd", "m12-rotation", "m12-roles", "m12-warn", "m12-sets", "m12-roll"} {
		if r.exists("build/gate/" + rel) {
			t.Errorf("build/gate/%s is still there", rel)
		}
	}
	if _, errOut, code := r.run("gate-m12-repair.sh", nil, "--check"); code != 0 {
		t.Errorf("--check after the repair: exit %d, stderr %s", code, errOut)
	}
}

// TestGateM12RepairSteps: each step runs only for its own trace. The rotation follows the state of kmsd and not the phase of the line, a failed step keeps its file
// and names the repair again, and the publish needs POC_APPROVER.
func TestGateM12RepairSteps(t *testing.T) {
	t.Parallel()
	t.Run("no trace", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		if code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		for _, bad := range []string{"kms:serve -- start", "rotate-kek", "mise run images", "cell:up", "delete role", "delete rolebinding", "publish", "delete namespace"} {
			if strings.Contains(r.calls(), bad) {
				t.Errorf("the repair ran %q with no trace:\n%s", bad, r.calls())
			}
		}
		if !strings.Contains(r.calls(), "mise run harness:status") {
			t.Errorf("no harness:status:\n%s", r.calls())
		}
	})
	t.Run("the state of kmsd decides the rotation", func(t *testing.T) {
		t.Parallel()
		for _, phase := range []string{"created", "promoted", "canary", "rewritten", "retired"} {
			for _, retiring := range []bool{true, false} {
				r := newRepairM12Rig(t)
				r.write("build/gate/m12-rotation", "dev-cell-2 "+phase+" 20261207T010101Z 20261207T020202Z\n")
				r.state("active", "dev-cell-2 20261207T020202Z\n")
				if retiring {
					r.state("retiring", "dev-cell-2 20261207T010101Z\n")
				}
				_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
				rotated := strings.Contains(r.calls(), "mise run kms:rotate-kek -- --cluster dev-cell-2")
				if code != 0 || rotated != retiring || r.exists("build/gate/m12-rotation") || strings.Contains(r.calls(), "ctl promote") {
					t.Errorf("phase %s retiring %v: exit %d, rotated %v, file %v, stderr %s", phase, retiring, code, rotated, r.exists("build/gate/m12-rotation"), errOut)
				}
			}
		}
	})
	t.Run("a failed rotation", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-rotation", "dev-cell-2 promoted 20261207T010101Z 20261207T020202Z\n")
		r.state("retiring", "dev-cell-2 20261207T010101Z\n")
		r.state("rotate-kek-fail", "")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		if code == 0 || !strings.Contains(errOut, "mise run gate:m12:repair again") || !r.exists("build/gate/m12-rotation") || strings.Contains(r.calls(), "harness:status") {
			t.Errorf("exit %d, stderr %q; want a stop that keeps the file and names the repair", code, errOut)
		}
	})
	t.Run("kmsd that does not start", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-kmsd", "stopped 2026-12-08T01:02:03Z\n")
		r.state("kmsd-down", "")
		r.state("kmsd-start-fail", "")
		r.write("build/gate/m12-rotation", "dev-cell-2 promoted a b\n")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		if code == 0 || !r.exists("build/gate/m12-kmsd") || strings.Contains(r.calls(), "rotate-kek") || !strings.Contains(errOut, "mise run gate:m12:repair again") {
			t.Errorf("exit %d, stderr %q; want a stop before the rotation that keeps the file", code, errOut)
		}
	})
	t.Run("a rotation while kmsd is down", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-rotation", "dev-cell-2 promoted a b\n")
		r.state("kmsd-down", "")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		if code == 0 || !strings.Contains(errOut, "mise run kms:serve -- start") || !r.exists("build/gate/m12-rotation") || strings.Contains(r.calls(), "rotate-kek") {
			t.Errorf("exit %d, stderr %q; want a stop that names the start command and a kept file", code, errOut)
		}
	})
	t.Run("warn mode", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-warn", "dev-cell-1\ndev-cp\ndev-cell-1\n")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		calls := r.calls()
		a, b := callAt(calls, "mise run cell:up", "cell=dev-cell-1", "only=admission", "warn=unset"), callAt(calls, "mise run cell:up", "cell=dev-cp", "only=admission", "warn=unset")
		if code != 0 || a < 0 || b < 0 || strings.Count(calls, "only=admission") != 2 || r.exists("build/gate/m12-warn") {
			t.Errorf("exit %d, stderr %s; want one admission apply for each of dev-cell-1 and dev-cp, with ADMISSION_WARN_ONLY unset:\n%s", code, errOut, calls)
		}
		r = newRepairM12Rig(t)
		r.write("build/gate/m12-warn", "dev-cell-1\n")
		r.state("cellup-fail", "")
		if _, _, code := r.run("gate-m12-repair.sh", m12Env); code == 0 || !r.exists("build/gate/m12-warn") {
			t.Errorf("a failed apply: exit %d, file kept %v; want a failure and a kept file", code, r.exists("build/gate/m12-warn"))
		}
	})
	t.Run("probe sets", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\ndev-cell-2 "+m12Digest+"\n")
		_, errOut, code := r.run("gate-m12-repair.sh", []string{m10Approver})
		calls := r.calls()
		if code != 0 || callAt(calls, "publish --target dev-cell-1 --wait", "approver=approver-a") < 0 || callAt(calls, "publish --target dev-cell-2 --wait", "approver=approver-a") < 0 || r.exists("build/gate/m12-sets") {
			t.Errorf("exit %d, stderr %s; want a publish for each cluster as the approver and no file:\n%s", code, errOut, calls)
		}
		r = newRepairM12Rig(t)
		r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
		_, errOut, code = r.run("gate-m12-repair.sh", []string{"HOME=" + r.root})
		if code != 3 || !strings.Contains(errOut, "POC_APPROVER") || strings.Contains(r.calls(), "publish") || !r.exists("build/gate/m12-sets") {
			t.Errorf("no approver: exit %d, stderr %q; want exit 3 and no publish", code, errOut)
		}
		r = newRepairM12Rig(t)
		r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
		r.state("publish-fail-dev-cell-1", "")
		_, errOut, code = r.run("gate-m12-repair.sh", []string{m10Approver})
		if code == 0 || !strings.Contains(errOut, "mise run gate:m12:repair again") || !r.exists("build/gate/m12-sets") {
			t.Errorf("a failed publish: exit %d, stderr %q; want a failure that keeps the file", code, errOut)
		}
	})
	t.Run("the root digest of the new set", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct {
			state, body string
			pass        bool
		}{{"", "", true}, {"new-digest", "sha256:" + strings.Repeat("cd", 32), false}, {"publish-nodigest", "", false}} {
			r := newRepairM12Rig(t)
			r.write("build/gate/m12-sets", "dev-cell-1 "+strings.TrimPrefix(m12Digest, "sha256:")+"\n")
			if tc.state != "" {
				r.state(tc.state, tc.body)
			}
			_, errOut, code := r.run("gate-m12-repair.sh", []string{m10Approver})
			if tc.state == "new-digest" && (!strings.Contains(errOut, "published and live") || !strings.Contains(errOut, "check it by hand")) {
				t.Errorf("the mismatch message is %q; want it to say that the set is published and must be checked by hand", errOut)
			}
			if (code == 0) != tc.pass || r.exists("build/gate/m12-sets") != !tc.pass {
				t.Errorf("%s: exit %d, stderr %q, file kept %v; want pass %v", tc.state, code, errOut, r.exists("build/gate/m12-sets"), tc.pass)
			}
		}
	})
	t.Run("a rotation that stopped before the promote", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-rotation", "dev-cell-2 created 20261207T010101Z 20261207T020202Z\n")
		r.state("active", "dev-cell-2 20261207T010101Z\n")
		r.state("pending", "dev-cell-2 20261207T020202Z\n")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		calls := r.calls()
		p, k := callAt(calls, "mise run kmsd -- ctl promote --socket build/kms/ctl.sock --cluster dev-cell-2 --key-id 20261207T020202Z"), callAt(calls, "mise run kms:rotate-kek -- --cluster dev-cell-2")
		if code != 0 || p < 0 || k < p || r.exists("build/gate/m12-rotation") || strings.Contains(calls, "create-kek") || strings.Contains(calls, "new-kek") {
			t.Fatalf("exit %d, stderr %s; want the promote of the pending key, then rotate-kek, and no new KEK:\n%s", code, errOut, calls)
		}
		if got := r.read("stub/retiring"); strings.TrimSpace(got) != "" {
			t.Errorf("a retiring KEK is left: %q", got)
		}
		r = newRepairM12Rig(t)
		r.write("build/gate/m12-rotation", "dev-cell-2 created 20261207T010101Z 20261207T020202Z\n")
		r.state("pending", "dev-cell-2 20261207T020202Z\n")
		r.state("promote-fail", "")
		_, errOut, code = r.run("gate-m12-repair.sh", m12Env)
		if code == 0 || strings.Contains(r.calls(), "rotate-kek") || !r.exists("build/gate/m12-rotation") || !strings.Contains(errOut, "mise run gate:m12:repair again") {
			t.Errorf("a failed promote: exit %d, stderr %q; want a stop that keeps the file", code, errOut)
		}
		if !strings.Contains(errOut, "Promote the newest KEK by hand: mise run kmsd -- ctl promote --socket build/kms/ctl.sock") {
			t.Errorf("a failed promote: stderr %q; want the manual command", errOut)
		}
		r = newRepairM12Rig(t)
		r.write("build/gate/m12-rotation", "dev-cell-2 created 20261207T010101Z notakey\n")
		r.state("pending", "dev-cell-2 20261207T020202Z\n")
		_, errOut, code = r.run("gate-m12-repair.sh", m12Env)
		if code == 0 || strings.Contains(r.calls(), "ctl promote") || !strings.Contains(errOut, "no valid new key_id") {
			t.Errorf("no key_id in the line: exit %d, stderr %q; want a stop with no promote", code, errOut)
		}
	})
	t.Run("the kind of a Roles line in any case", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-roles", "dev-cell-2 m12-ab12cd role m12-temp-sa\ndev-cell-2 m12-ab12cd rolebinding m12-temp-sa\ndev-cp m12-x RoleBinding m12-temp-b\ndev-cp - clusterrole m12-c\ndev-cell-2 argocd Application m12-moved-tag\ndev-cp spire-system ExternalSecret m12-scope-ab-0\ndev-cp spire-system secret m12-scope-ab-0\ndev-cell-2 - clusterrolebinding m12-moved-binding\n")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		calls := r.calls()
		for _, want := range []string{"kind-dev-cell-2 -n m12-ab12cd delete role m12-temp-sa", "kind-dev-cell-2 -n m12-ab12cd delete rolebinding m12-temp-sa",
			"kind-dev-cp -n m12-x delete rolebinding m12-temp-b", "kind-dev-cp delete clusterrole m12-c",
			"kind-dev-cell-2 -n argocd delete application m12-moved-tag --cascade=orphan", "kind-dev-cp -n spire-system delete externalsecret m12-scope-ab-0",
			"kind-dev-cp -n spire-system delete secret m12-scope-ab-0", "kind-dev-cell-2 delete clusterrolebinding m12-moved-binding"} {
			if !strings.Contains(calls, want) {
				t.Errorf("calls lack %q", want)
			}
		}
		if code != 0 || r.exists("build/gate/m12-roles") {
			t.Errorf("exit %d, stderr %s, file kept %v", code, errOut, r.exists("build/gate/m12-roles"))
		}
	})
	t.Run("a rerun after a partial repair", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-roles", "dev-cell-2 m12-ab12cd role m12-temp-sa\ndev-cell-2 m12-ab12cd rolebinding m12-temp-sa\n")
		r.state("present", "role m12-temp-sa\nrolebinding m12-temp-sa\n")
		r.state("fail-rolebinding", "")
		if _, errOut, code := r.run("gate-m12-repair.sh", m12Env); code == 0 || !r.exists("build/gate/m12-roles") || !strings.Contains(errOut, "mise run gate:m12:repair again") {
			t.Fatalf("the first run: exit %d, stderr %q; want a failure that keeps the file", code, errOut)
		}
		if got := r.read("stub/present"); strings.Contains(got, "role m12-temp-sa\n") && !strings.Contains(got, "rolebinding") {
			t.Fatalf("the first run did not delete the Role: %q", got)
		}
		if err := os.Remove(r.root + "/stub/fail-rolebinding"); err != nil {
			t.Fatal(err)
		}
		if _, errOut, code := r.run("gate-m12-repair.sh", m12Env); code != 0 || r.exists("build/gate/m12-roles") {
			t.Errorf("the second run: exit %d, stderr %q, file kept %v; want a pass over the Role that is gone already", code, errOut, r.exists("build/gate/m12-roles"))
		}
	})
	t.Run("the namespaces go before admission", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-warn", "dev-cell-1\n")
		r.state("ns-dev-cell-1", "namespace/m12-ab12cd\n")
		if _, errOut, code := r.run("gate-m12-repair.sh", m12Env); code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
		if d, a := callAt(r.calls(), "delete namespace m12-ab12cd"), callAt(r.calls(), "only=admission"); d < 0 || a < d {
			t.Errorf("the delete (%d) is not before the admission apply (%d):\n%s", d, a, r.calls())
		}
	})
	t.Run("open and expired operations", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
		r.state("ops.json", `{"ops":[{"id":"op-1","kind":"bundle.apply","state":"expired"},{"id":"op-2","kind":"other","state":"expired"}]}`)
		_, errOut, code := r.run("gate-m12-repair.sh", []string{m10Approver})
		c, p := callAt(r.calls(), "mgmt -- op close op-1"), callAt(r.calls(), "bundle -- publish")
		if code != 0 || c < 0 || p < c || strings.Contains(r.calls(), "op close op-2") {
			t.Errorf("exit %d, stderr %s; want the close of op-1 before the publish and no close of op-2:\n%s", code, errOut, r.calls())
		}
		r = newRepairM12Rig(t)
		r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
		r.state("ops.json", `{"ops":[{"id":"op-3","kind":"bundle.apply","state":"open"}]}`)
		_, errOut, code = r.run("gate-m12-repair.sh", []string{m10Approver, "GATE_M12_OPEN_WAIT=0"})
		if code == 0 || strings.Contains(r.calls(), "bundle -- publish") || !strings.Contains(errOut, "still open") || !r.exists("build/gate/m12-sets") {
			t.Errorf("an open operation: exit %d, stderr %q; want a stop before the publish", code, errOut)
		}
		r = newRepairM12Rig(t)
		r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
		r.write("bin/mise", strings.Replace(m12Mise, `echo '{"error":"the set did not apply"}'; exit 1; }`, `echo "bundle_open: a set is open" >&2; exit 1; }`, 1))
		r.state("publish-fail-dev-cell-1", "")
		_, errOut, code = r.run("gate-m12-repair.sh", []string{m10Approver})
		if code == 0 || !strings.Contains(errOut, "bundle_open") || strings.Contains(errOut, "cell:hydrate") {
			t.Errorf("a refused publish: exit %d, stderr %q; want bundle_open and no hydrate hint", code, errOut)
		}
	})
	t.Run("a failed operation list", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
		r.write("bin/mise", strings.Replace(m12Mise, `"op list") cat`, `"op list") [[ ! -e "$d/oplist-fail" ]] || exit 1; cat`, 1))
		r.state("oplist-fail", "")
		_, errOut, code := r.run("gate-m12-repair.sh", []string{m10Approver})
		if code == 0 || strings.Contains(r.calls(), "bundle -- publish") || !strings.Contains(errOut, "could not list the operations") || strings.Contains(errOut, "still open") {
			t.Errorf("exit %d, stderr %q; want a stop before the publish", code, errOut)
		}
	})
	t.Run("bad lines", func(t *testing.T) {
		t.Parallel()
		for _, tc := range []struct{ file, body string }{
			{"m12-roles", "dev-cell-2 m12-ab role\n"},
			{"m12-roles", "dev-cell-2 m12-ab pod probe\n"},
			{"m12-roles", "dev-cell-2 m12-ab role -n\n"},
			{"m12-warn", "dev cell\n"},
			{"m12-warn", "Dev-Cell\n"},
			{"m12-sets", "dev-cell-2\n"},
			{"m12-sets", "dev-cell-2 notadigest\n"},
			{"m12-rotation", "dev-cell-2 promoted old\n"},
		} {
			r := newRepairM12Rig(t)
			r.write("build/gate/"+tc.file, tc.body)
			_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
			if code == 0 || !r.exists("build/gate/"+tc.file) || strings.Contains(r.calls(), "delete") || strings.Contains(r.calls(), "publish") {
				t.Errorf("%s %q: exit %d, stderr %q; want a stop that keeps the file and changes nothing", tc.file, tc.body, code, errOut)
			}
		}
	})
	t.Run("a namespace that stays", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.state("ns-dev-cell-1", "namespace/m12-ab12cd\n")
		r.write("bin/kubectl", strings.Replace(m12Kubectl, `*" delete namespace "*)`, `*" delete namespace "*) exit 0 ;;
  *" nothing "*)`, 1))
		_, errOut, code := r.run("gate-m12-repair.sh", []string{m10Approver, "GATE_M12_WAIT=0", "GATE_M12_POLL=1"})
		if code == 0 || !strings.Contains(errOut, "a test namespace m12-* is still there") {
			t.Errorf("exit %d, stderr %q; want a failure that names the namespaces", code, errOut)
		}
	})
}

// TestGateM12RepairOverlay: a line # overlay in build/images.env makes the repair build every image with no POC_IMAGES_OVERLAY, and roll each live cell, dev-cp and
// the management link, as gate-m11-repair.sh does. A stopped roll goes on from build/gate/m12-roll. An overlay that stays stops the repair before the roll.
func TestGateM12RepairOverlay(t *testing.T) {
	t.Parallel()
	overlay := "# commit abc\n# overlay " + strings.Repeat("a", 64) + "\nIMAGE_CELLD=localhost:5001/celld@sha256:" + strings.Repeat("a", 64) + "\n"
	t.Run("build and roll", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/images.env", overlay)
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		calls := r.calls()
		order := []int{callAt(calls, "mise run images", "overlay=unset"), callAt(calls, "mise run cell:up", "cell=dev-cell-1"), callAt(calls, "mise run cell:up", "cell=dev-cell-2"),
			callAt(calls, "mise run cell:up", "cell=dev-cp"), callAt(calls, "mise run cell:link", "cell=management", "link=mgmt-api"), callAt(calls, "mise run harness:status")}
		for i := range order {
			if code != 0 || order[i] < 0 || (i > 0 && order[i] < order[i-1]) {
				t.Fatalf("exit %d, stderr %s; want images, the cells, dev-cp, the link and harness:status in order (%v):\n%s", code, errOut, order, calls)
			}
		}
		for _, l := range strings.Split(calls, "\n") {
			if strings.Contains(l, "mise run cell:up") && !strings.Contains(l, "warn=unset") {
				t.Errorf("the roll ran with ADMISSION_WARN_ONLY set: %s", l)
			}
		}
		if r.exists("build/gate/m12-roll") || strings.Contains(r.read("build/images.env"), "# overlay") {
			t.Errorf("the roll marker or the overlay line is still there")
		}
	})
	t.Run("a stopped roll goes on", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-roll", "roll\n")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		calls := r.calls()
		if code != 0 || strings.Contains(calls, "mise run images") || callAt(calls, "mise run cell:up", "cell=dev-cp") < 0 || r.exists("build/gate/m12-roll") {
			t.Errorf("exit %d, stderr %s; want the roll with no build, and no marker:\n%s", code, errOut, calls)
		}
	})
	t.Run("an overlay that stays", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/images.env", overlay)
		r.state("images-keep-overlay", "")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		if code == 0 || !strings.Contains(errOut, "still holds a line # overlay") || strings.Contains(r.calls(), "cell:up") || !r.exists("build/gate/m12-roll") {
			t.Fatalf("exit %d, stderr %q; want a stop before the roll that keeps the marker", code, errOut)
		}
	})
	t.Run("a failed build", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/images.env", overlay)
		r.state("images-fail", "")
		_, errOut, code := r.run("gate-m12-repair.sh", m12Env)
		if code == 0 || !strings.Contains(errOut, "mise run gate:m12:repair again") || strings.Contains(r.calls(), "cell:up") {
			t.Fatalf("exit %d, stderr %q; want a stop before the roll", code, errOut)
		}
	})
	t.Run("the check", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/images.env", overlay)
		_, errOut, code := r.run("gate-m12-repair.sh", nil, "--check")
		if code != 1 || !strings.Contains(errOut, "# overlay") || !strings.Contains(errOut, "mise run gate:m12:repair") {
			t.Errorf("exit %d, stderr %q; want a failure that names the overlay line and the repair", code, errOut)
		}
		if _, errOut, code := r.run("gate-m12-repair.sh", []string{"GATE_M12_OVERLAY=1"}, "--check"); code != 0 {
			t.Errorf("GATE_M12_OVERLAY=1: exit %d, stderr %q; want --check to ignore the overlay line", code, errOut)
		}
	})
}

// TestGateM12RepairCheck: --check exits 0 when no trace is left, and 1 with the repair command for each trace. It changes nothing. A cluster with retiring KEKs is a
// failure, and a rotation line for a cluster with none is not.
func TestGateM12RepairCheck(t *testing.T) {
	t.Parallel()
	mutations := []string{"kms:serve -- start", "rotate-kek", "mise run images", "cell:up", "cell:link", "delete ", "publish", "harness:status"}
	t.Run("no trace", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		if _, errOut, code := r.run("gate-m12-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("exit %d, stderr %s", code, errOut)
		}
	})
	t.Run("a finished rotation", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		r.write("build/gate/m12-rotation", "dev-cell-2 promoted a b\ndev-cell-2 retired a b\n")
		r.state("active", "dev-cell-2 20261207T020202Z\n")
		if _, errOut, code := r.run("gate-m12-repair.sh", nil, "--check"); code != 0 {
			t.Fatalf("exit %d, stderr %s; want a pass, because kmsd shows no retiring KEK", code, errOut)
		}
	})
	for _, tc := range []struct {
		name  string
		setup func(r *m9Rig)
		want  string
	}{
		{"retiring KEK", func(r *m9Rig) {
			r.write("build/gate/m12-rotation", "dev-cell-2 promoted a b\n")
			r.state("retiring", "dev-cell-2 20261207T010101Z\n")
		}, "dev-cell-2 holds the retiring KEK 20261207T010101Z"},
		{"pending KEK", func(r *m9Rig) {
			r.write("build/gate/m12-rotation", "dev-cell-2 created 20261207T010101Z 20261207T020202Z\n")
			r.state("pending", "dev-cell-2 20261207T020202Z\n")
		}, "dev-cell-2 holds a KEK that no promote made active"},
		{"retiring KEK with no line", func(r *m9Rig) { r.state("retiring", "dev-cell-2 20261207T010101Z\n") }, ""},
		{"rotation with kmsd down", func(r *m9Rig) {
			r.write("build/gate/m12-rotation", "dev-cell-2 promoted a b\n")
			r.state("kmsd-down", "")
		}, "kmsd does not run"},
		{"kmsd file", func(r *m9Rig) { r.write("build/gate/m12-kmsd", "stopped 2026-12-08T01:02:03Z\n") }, "build/gate/m12-kmsd exists"},
		{"roles", func(r *m9Rig) { r.write("build/gate/m12-roles", "dev-cell-2 m12-ab role m12-temp-probe\n") }, "build/gate/m12-roles names the role dev-cell-2/m12-ab"},
		{"application", func(r *m9Rig) { r.write("build/gate/m12-roles", "dev-cell-2 argocd application m12-moved-tag\n") }, "build/gate/m12-roles names the application dev-cell-2/argocd"},
		{"warn", func(r *m9Rig) { r.write("build/gate/m12-warn", "dev-cell-1\n") }, "build/gate/m12-warn names dev-cell-1"},
		{"sets", func(r *m9Rig) { r.write("build/gate/m12-sets", "dev-cell-2 "+m12Digest+"\n") }, "build/gate/m12-sets names dev-cell-2"},
		{"roll marker", func(r *m9Rig) { r.write("build/gate/m12-roll", "roll\n") }, "build/gate/m12-roll exists"},
		{"namespace", func(r *m9Rig) { r.state("ns-dev-cell-1", "namespace/m12-ab12cd\n") }, "dev-cell-1 holds the test namespace m12-ab12cd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM12Rig(t)
			tc.setup(r)
			_, errOut, code := r.run("gate-m12-repair.sh", nil, "--check")
			if tc.want == "" {
				if code != 0 {
					t.Errorf("exit %d, stderr %q; want a pass", code, errOut)
				}
				return
			}
			if code != 1 || !strings.Contains(errOut, tc.want) || !strings.Contains(errOut, "Run: mise run gate:m12:repair") {
				t.Errorf("exit %d, stderr %q; want a failure that says %q and names the repair", code, errOut, tc.want)
			}
			for _, bad := range mutations {
				if strings.Contains(r.calls(), bad) {
					t.Errorf("--check ran %q:\n%s", bad, r.calls())
				}
			}
		})
	}
	t.Run("usage", func(t *testing.T) {
		t.Parallel()
		r := newRepairM12Rig(t)
		if _, errOut, code := r.run("gate-m12-repair.sh", nil, "--fix"); code == 0 || !strings.Contains(errOut, "usage") {
			t.Errorf("exit %d, stderr %q; want a usage message", code, errOut)
		}
	})
}

// TestGateM12RepairCheckReadsLiveBindings: --check reads the live admission bindings of each existing cluster with an admission component, and reports a missing
// binding, a binding with no Deny, a binding that warns and a read that fails.
func TestGateM12RepairCheckReadsLiveBindings(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ name, file, body, want string }{
		{"a missing binding", "bindings-dev-cell-1.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny"]}}]}`, "binding beta is missing"},
		{"a binding with no Deny", "bindings-dev-cell-1.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Audit"]}},{"metadata":{"name":"beta"},"spec":{"validationActions":["Deny"]}}]}`, "binding alpha has the actions Audit"},
		{"a binding that warns", "bindings-dev-cell-1.json", `{"items":[{"metadata":{"name":"alpha"},"spec":{"validationActions":["Deny","Warn"]}},{"metadata":{"name":"beta"},"spec":{"validationActions":["Deny"]}}]}`, "alpha warn"},
		{"a read that fails", "bindings-fail", ``, "could not list the admission bindings of dev-cell-1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newRepairM12Rig(t)
			r.state(tc.file, tc.body)
			_, errOut, code := r.run("gate-m12-repair.sh", nil, "--check")
			if code == 0 || !strings.Contains(errOut, "dev-cell-1 holds an admission binding") || !strings.Contains(errOut, tc.want) {
				t.Errorf("exit %d, stderr %q; want a trace for dev-cell-1 that holds %q", code, errOut, tc.want)
			}
			if r.calls() != "" && strings.Contains(r.calls(), "delete") {
				t.Errorf("--check changed something:\n%s", r.calls())
			}
		})
	}
}

// TestGateM12RepairRolesNeedThePrefix: a line of m12-roles whose name does not start with m12- stops the repair and --check before a delete.
func TestGateM12RepairRolesNeedThePrefix(t *testing.T) {
	t.Parallel()
	for _, line := range []string{"dev-cp spire-system secret spire-upstream", "dev-cell-1 x clusterrole cluster-admin", "dev-cell-1 x role m12temp"} {
		for _, args := range [][]string{nil, {"--check"}} {
			r := newRepairM12Rig(t)
			r.write("build/gate/m12-roles", line+"\ndev-cell-2 m12-ab12cd role m12-temp-probe\n")
			_, errOut, code := r.run("gate-m12-repair.sh", []string{m10Approver}, args...)
			if code == 0 || !strings.Contains(errOut, "does not start with m12-") || strings.Contains(r.calls(), "delete") || !r.exists("build/gate/m12-roles") {
				t.Errorf("%q %v: exit %d, stderr %q, calls:\n%s\nwant a stop that deletes nothing and keeps the file", line, args, code, errOut, r.calls())
			}
		}
	}
}

// TestGateM12RepairComparesTheRootBeforeThePublish: the root digest of the hydrated render must equal the last good root before the first publish.
func TestGateM12RepairComparesTheRootBeforeThePublish(t *testing.T) {
	t.Parallel()
	r := newRepairM12Rig(t)
	r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
	r.state("render-digest", "sha256:"+strings.Repeat("cd", 32)+"\n")
	_, errOut, code := r.run("gate-m12-repair.sh", []string{m10Approver})
	if code == 0 || strings.Contains(r.calls(), "bundle -- publish") || callAt(r.calls(), "bundle -- digest --target dev-cell-1") < 0 ||
		!strings.Contains(errOut, "Nothing is published") || !r.exists("build/gate/m12-sets") {
		t.Errorf("a changed render: exit %d, stderr %q, calls:\n%s\nwant a stop before the publish that keeps the file", code, errOut, r.calls())
	}
	r = newRepairM12Rig(t)
	r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
	r.state("digest-fail", "")
	_, errOut, code = r.run("gate-m12-repair.sh", []string{m10Approver})
	if code == 0 || strings.Contains(r.calls(), "bundle -- publish") || !strings.Contains(errOut, "nothing is published") || !r.exists("build/gate/m12-sets") {
		t.Errorf("a failed digest: exit %d, stderr %q; want a stop before the publish", code, errOut)
	}
	r = newRepairM12Rig(t)
	r.write("build/gate/m12-sets", "dev-cell-1 "+m12Digest+"\n")
	if _, errOut, code = r.run("gate-m12-repair.sh", []string{m10Approver}); code != 0 || callAt(r.calls(), "bundle -- digest --target dev-cell-1") > callAt(r.calls(), "bundle -- publish --target dev-cell-1") {
		t.Errorf("a matching render: exit %d, stderr %q, calls:\n%s\nwant the digest before the publish", code, errOut, r.calls())
	}
}
