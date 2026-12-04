package scripts

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// stubApprove stands in for scripts/approve.sh in a root of bundle.sh. It logs its arguments and answers as approve.sh does after a post:
// the set is served, or waits for STUB_APPROVE_WAITING. STUB_APPROVE_FAIL makes it refuse.
const stubApprove = `#!/usr/bin/env bash
echo "approve $* | POC_APPROVER=${POC_APPROVER:-}" >>"$STUB_LOG"
if [[ -n "${STUB_APPROVE_FAIL:-}" ]]; then echo '{"level":"ERROR","msg":"approve failed","error":"approval_missing self"}'; exit 1; fi
if [[ -n "${STUB_APPROVE_WAITING:-}" ]]; then printf '{"target":"x","approvals":["approver-a"],"waiting":"%s"}\n' "$STUB_APPROVE_WAITING"; exit 0; fi
echo '{"target":"x","approvals":["approver-a"],"served":true,"opId":"cccccccccccccccccccccccccccccccc"}'
`

func approveRoot(t *testing.T, clusters ...string) *bundleRoot {
	t.Helper()
	r := newBundleRoot(t, clusters...)
	if err := os.WriteFile(filepath.Join(r.dir, "scripts", "approve.sh"), []byte(stubApprove), 0o755); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestPublishCellApprovesAsConfigured: while mgmtd holds a directory, it answers the signature of a cell with pending:true and no operation. The
// publish then pushes the root, attaches the Sigstore bundle, approves the set as POC_APPROVER with --yes, and prints the operation of the
// approval. The author goes with the signature. With --wait the publish follows that operation.
func TestPublishCellApprovesAsConfigured(t *testing.T) {
	t.Parallel()
	r := approveRoot(t, "dev-cell-1")
	out, errOut, log, err := r.run("bundle.sh", []string{"STUB_SIGN_PENDING=1", "POC_APPROVER=approver-a", "POC_AUTHOR=gate-x"}, "publish", "--target", "dev-cell-1", "--wait")
	if err != nil {
		t.Fatalf("publish failed: %v\n%s\n%s\n%s", err, out, errOut, log)
	}
	order := []int{
		callIndex(log, "run mgmt -- bundle sign --target dev-cell-1 --author gate-x --raise-floor | CELL=management"),
		callIndex(log, "run bundlectl -- push-root --role cell --target dev-cell-1"),
		callIndex(log, "run bundlectl -- attach --target dev-cell-1 --digest "+stubRootSHA),
		callIndex(log, "approve sign --target dev-cell-1 --as approver-a --yes --expect-root "+stubRootSHA+" --expect-version 1.3"),
		callIndex(log, "run mgmt -- bundle get --target dev-cell-1"),
	}
	for i, v := range order {
		if v < 0 || (i > 0 && v <= order[i-1]) {
			t.Fatalf("calls in the wrong order or missing (indexes %v):\n%s", order, log)
		}
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var first map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &first); err != nil || first["opId"] != stubOpID || first["target"] != "dev-cell-1" {
		t.Errorf("publish printed %q, want the operation of the approval", out)
	}
	if !strings.Contains(r.file("build", "dev-cell-1", "published.env"), "root="+stubRootSHA) {
		t.Errorf("--wait wrote no published.env: %q", r.file("build", "dev-cell-1", "published.env"))
	}

	t.Run("the author defaults to harness", func(t *testing.T) {
		r := approveRoot(t, "dev-cell-1")
		_, errOut, log, err := r.run("bundle.sh", []string{"STUB_SIGN_PENDING=1", "POC_APPROVER=approver-a"}, "publish", "--target", "dev-cell-1")
		if err != nil || callIndex(log, "bundle sign --target dev-cell-1 --author harness --raise-floor") < 0 {
			t.Fatalf("err %v\n%s\n%s", err, errOut, log)
		}
	})
	t.Run("no pending set means no approval", func(t *testing.T) {
		r := approveRoot(t, "dev-cell-1")
		out, errOut, log, err := r.run("bundle.sh", []string{"POC_APPROVER=approver-a"}, "publish", "--target", "dev-cell-1")
		if err != nil || strings.Contains(log, "approve sign") {
			t.Fatalf("err %v\n%s\n%s\n%s", err, out, errOut, log)
		}
		if !strings.Contains(out, stubOpID) {
			t.Errorf("publish printed %q, want the operation of the signature", out)
		}
	})
	t.Run("an empty operation ID without pending is an incomplete answer, not a pending set", func(t *testing.T) {
		r := approveRoot(t, "dev-cell-1")
		out, errOut, log, err := r.run("bundle.sh", []string{"STUB_SIGN_NO_OPID=1", "POC_APPROVER=approver-a"}, "publish", "--target", "dev-cell-1")
		if err == nil || out != "" || !strings.Contains(errOut, "incomplete") || strings.Contains(log, "approve sign") || strings.Contains(log, "push-root") {
			t.Fatalf("err %v, stdout %q, stderr %q\n%s", err, out, errOut, log)
		}
	})
	t.Run("an open operation delays the serve, and the publish serves it later", func(t *testing.T) {
		r := approveRoot(t, "dev-cell-1")
		out, errOut, log, err := r.run("bundle.sh", []string{"STUB_SIGN_PENDING=1", "POC_APPROVER=approver-a", "STUB_APPROVE_WAITING=bundle_open", "STUB_SERVE_BUSY=2"}, "publish", "--target", "dev-cell-1")
		if err != nil {
			t.Fatalf("err %v\n%s\n%s\n%s", err, out, errOut, log)
		}
		if n := len(calls(log, "mise run mgmt -- bundle serve --target dev-cell-1")); n != 3 {
			t.Errorf("%d serve calls, want 3 (two busy, one served):\n%s", n, log)
		}
		if !strings.Contains(out, stubOpID) {
			t.Errorf("publish printed %q, want the operation of the serve", out)
		}
	})
	t.Run("an approval that cannot serve the set stops the publish", func(t *testing.T) {
		r := approveRoot(t, "dev-cell-1")
		out, errOut, log, err := r.run("bundle.sh", []string{"STUB_SIGN_PENDING=1", "POC_APPROVER=approver-a", "STUB_APPROVE_WAITING=role"}, "publish", "--target", "dev-cell-1")
		if err == nil || out != "" || !strings.Contains(errOut, "waiting role") || strings.Contains(log, "bundle serve") {
			t.Fatalf("err %v, stdout %q, stderr %q\n%s", err, out, errOut, log)
		}
	})
	t.Run("a refused approval stops the publish and names the refusal", func(t *testing.T) {
		r := approveRoot(t, "dev-cell-1")
		out, errOut, _, err := r.run("bundle.sh", []string{"STUB_SIGN_PENDING=1", "POC_APPROVER=approver-a", "STUB_APPROVE_FAIL=1"}, "publish", "--target", "dev-cell-1")
		if err == nil || out != "" || !strings.Contains(errOut, "approval_missing self") || !strings.Contains(errOut, "pending") {
			t.Fatalf("err %v, stdout %q, stderr %q", err, out, errOut)
		}
	})
}

// TestPublishCellWithoutApproverStops: a pending set with no POC_APPROVER ends with status 3 and the approve command. The root and the Sigstore bundle
// are on the mirror, so the approval by hand can serve the set. Nothing approves, and the later targets wait.
func TestPublishCellWithoutApproverStops(t *testing.T) {
	t.Parallel()
	r := approveRoot(t, "dev-cell-1", "dev-cell-2")
	out, errOut, log, err := r.run("bundle.sh", []string{"STUB_SIGN_PENDING=1"}, "publish", "--target", "dev-cell-1", "--target", "dev-cell-2", "--wait")
	ee, ok := err.(interface{ ExitCode() int })
	if err == nil || !ok || ee.ExitCode() != 3 {
		t.Fatalf("err %v, want status 3\n%s\n%s", err, errOut, log)
	}
	if !strings.Contains(errOut, "mise run approve -- sign --target dev-cell-1") {
		t.Errorf("stderr lacks the approve command:\n%s", errOut)
	}
	if strings.Contains(log, "approve sign") || strings.Contains(log, "bundle get") || strings.Contains(log, "dev-cell-2") && strings.Contains(log, "bundle sign --target dev-cell-2") {
		t.Errorf("the publish approved, waited, or went on to the next target:\n%s", log)
	}
	if callIndex(log, "push-root --role cell --target dev-cell-1") < 0 || callIndex(log, "attach --target dev-cell-1") < 0 {
		t.Errorf("the root or the Sigstore bundle did not reach the mirror before the stop:\n%s", log)
	}
	var line map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &line); err != nil || line["pending"] != true || line["target"] != "dev-cell-1" {
		t.Errorf("publish printed %q, want one JSON line with pending:true", out)
	}
}

// TestPublishDevCpNoApproval: dev-cp keeps the M8 signature. The publish sends no author and approves nothing, even with POC_APPROVER set.
func TestPublishDevCpNoApproval(t *testing.T) {
	t.Parallel()
	r := approveRoot(t, "dev-cp")
	out, errOut, log, err := r.run("bundle.sh", []string{"POC_APPROVER=approver-a", "POC_AUTHOR=gate-x"}, "publish", "--target", "dev-cp")
	if err != nil {
		t.Fatalf("publish failed: %v\n%s\n%s\n%s", err, out, errOut, log)
	}
	if callIndex(log, "bundle sign --target dev-cp | CELL=management") < 0 {
		t.Errorf("the signature of dev-cp has more arguments than --target:\n%s", log)
	}
	if strings.Contains(log, "approve sign") || strings.Contains(log, "--author") {
		t.Errorf("dev-cp got an author or an approval:\n%s", log)
	}
}

// TestRepairRefusesBelowFloor: repair refuses a verified root whose signed version is below the floor that the cell holds in approval-state, and
// --allow-older does not lower the floor. A floor at or below the signed version, and no floor, go on.
func TestRepairRefusesBelowFloor(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		floor string
		args  []string
		ok    bool
	}{
		"below the floor":                 {`{"floor":{"epoch":1,"counter":3}}`, nil, false},
		"below the floor, allow older":    {`{"floor":{"epoch":1,"counter":3}}`, []string{"--allow-older"}, false},
		"an older epoch":                  {`{"floor":{"epoch":2,"counter":1}}`, []string{"--allow-older"}, false},
		"at the floor":                    {`{"floor":{"epoch":1,"counter":2}}`, nil, true},
		"above the floor":                 {`{"floor":{"epoch":1,"counter":1}}`, nil, true},
		"no floor in the state":           {``, nil, true},
		"a zero floor":                    {`{"floor":{"epoch":0,"counter":0}}`, nil, true},
		"an approval state with no floor": {`{}`, nil, true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newBundleRoot(t, "dev-cell-1")
			f := newRepairFixture(t, r)
			out, errOut, log, err := r.run("bundle.sh", append(f.env(), "STUB_FLOOR_JSON="+tc.floor), append([]string{"repair", "--target", "dev-cell-1"}, tc.args...)...)
			if tc.ok {
				if err != nil {
					t.Fatalf("repair failed: %v\n%s\n%s\n%s", err, out, errOut, log)
				}
				return
			}
			if err == nil || !strings.Contains(errOut, "floor") {
				t.Fatalf("err %v, stderr %q, want a refusal that names the floor", err, errOut)
			}
			for _, bad := range []string{" apply ", "oras manifest push", " patch application", " delete pod"} {
				if strings.Contains(log, bad) {
					t.Errorf("the repair changed the cluster (%q):\n%s", bad, log)
				}
			}
			if callIndex(log, "get configmap approval-state") < 0 {
				t.Errorf("the repair did not read approval-state:\n%s", log)
			}
		})
	}
}

// TestBreakGlassPausesGuard: the break glass of cell:publish pauses the root guard with an annotation on the bundle state, before it pushes the
// unsigned root. A failed annotation stops the publish. A publish with no signed state pauses nothing.
func TestBreakGlassPausesGuard(t *testing.T) {
	t.Parallel()
	signed := `STUB_STATE_JSON={"source":"signed","state":"healthy"}`
	for cell, ns := range map[string]string{"dev-cell-1": "cell-ops-system", "dev-cp": "envd-system"} {
		t.Run(cell, func(t *testing.T) {
			t.Parallel()
			out, log, err := publishVariant(t, cell, signed, "BUNDLE_PUBLISH_UNSIGNED=1")
			if err != nil {
				t.Fatalf("publish failed: %v\n%s\n%s", err, out, log)
			}
			pause := callIndex(log, "kubectl --context kind-"+cell+" -n "+ns+" annotate configmap bundle-state cell.poc.internal/root-guard=paused --overwrite")
			push := callIndex(log, "bundlectl -- bootstrap")
			if pause < 0 || push < 0 || pause > push {
				t.Errorf("the pause (line %d) must come before the push (line %d):\n%s", pause, push, log)
			}
		})
	}
	t.Run("a failed pause stops the publish", func(t *testing.T) {
		t.Parallel()
		out, log, err := publishVariant(t, "dev-cell-1", signed, "BUNDLE_PUBLISH_UNSIGNED=1", "STUB_PAUSE_FAIL=1")
		if err == nil || !strings.Contains(out, "root guard") || strings.Contains(log, "bundlectl") || strings.Contains(log, "port-forward") {
			t.Fatalf("err %v\n%s\n%s", err, out, log)
		}
	})
	t.Run("no break glass pauses nothing", func(t *testing.T) {
		t.Parallel()
		for _, env := range [][]string{{`STUB_STATE_JSON={"source":"bootstrap","state":"healthy"}`}, {}, {signed}} {
			_, log, _ := publishVariant(t, "dev-cell-1", env...)
			if strings.Contains(log, "annotate configmap") {
				t.Errorf("a publish with env %v paused the guard:\n%s", env, log)
			}
		}
	})
}

// TestMgmtPassesStdinForApprovalWords: the words that read standard input run kubectl exec with -i, and the others run without it.
func TestMgmtPassesStdinForApprovalWords(t *testing.T) {
	t.Parallel()
	kubectl := `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_LOG"
if [[ " $* " == *" get pod mgmtd-0 "* ]]; then printf True; exit 0; fi
echo '{}'
`
	for _, tc := range []struct {
		args []string
		want bool
	}{
		{[]string{"bundle", "approve", "--target", "dev-cell-1", "--id", "approver-a"}, true},
		{[]string{"bundle", "serve", "--target", "dev-cell-1", "--envelope", "-"}, true},
		{[]string{"bundle", "serve", "--target", "dev-cell-1"}, false},
		{[]string{"bundle", "serve", "--target", "dev-cell-1", "--force"}, false},
		{[]string{"bundle", "pending", "--target", "dev-cell-1"}, false},
		{[]string{"approvers", "init"}, true},
		{[]string{"approvers", "propose"}, true},
		{[]string{"approvers", "approve", "--id", "approver-a"}, true},
		{[]string{"approvers", "restore"}, true},
		{[]string{"approvers", "get"}, false},
	} {
		logFile := filepath.Join(t.TempDir(), "log")
		_, errOut, code := runScript(t, "mgmt.sh", map[string]string{"kubectl": kubectl}, []string{"STUB_LOG=" + logFile}, tc.args...)
		if code != 0 {
			t.Fatalf("mgmt.sh %v: exit %d\n%s", tc.args, code, errOut)
		}
		b, _ := os.ReadFile(logFile)
		var got bool
		var found bool
		for _, l := range strings.Split(string(b), "\n") {
			if strings.Contains(l, " exec ") && strings.Contains(l, " mgmtd-0 ") {
				found, got = true, strings.Contains(l, " exec -i mgmtd-0")
			}
		}
		if !found || got != tc.want {
			t.Errorf("mgmt.sh %v: -i=%v, want %v\n%s", tc.args, got, tc.want, b)
		}
	}
}
