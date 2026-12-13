package scripts

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"
	"time"
)

// restoreKubectlTemplate stands for kubectl for one workload. It keeps the replicas in $STUB_DIR/replicas, logs each call after the
// context, and answers the exec of ctl backups with $STUB_BACKUPS. STUB_JOB_FAIL makes the Job fail, STUB_JOB_HANG keeps it running,
// and STUB_CREATE_FAIL makes the create fail. A pod is listed only while the replicas are 1.
const restoreKubectlTemplate = `#!/usr/bin/env bash
shift 2
echo "$*" >>"$STUB_DIR/calls"
replicas() { cat "$STUB_DIR/replicas" 2>/dev/null || echo 1; }
case "$*" in
  *"get statefulset @STS@"*) echo "registry.test/@CTR@@sha256:abc" ;;
  *"patch statefulset/@STS@"*) echo "$*" | sed -n 's/.*"replicas":\([0-9]*\).*/\1/p' >"$STUB_DIR/replicas" ;;
  *"get pod @POD@ -o jsonpath"*)
    [[ -n "${STUB_NOT_READY:-}" && ! -e "$STUB_DIR/replicas" ]] && exit 0
    [[ "$(replicas)" == 1 ]] && echo True ;;
  *"get pod @POD@"*)
    if [[ "$(replicas)" == 1 ]]; then echo pod/@POD@
    else
      n=$(cat "$STUB_DIR/lingered" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$STUB_DIR/lingered"
      if ((n <= ${STUB_POD_LINGER:-0})); then echo pod/@POD@; fi
    fi ;;
  *"get pod -l job-name="*)
    [[ -e "$STUB_DIR/jobdeleted" ]] || exit 0
    n=$(cat "$STUB_DIR/jobpolls" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" >"$STUB_DIR/jobpolls"
    if ((n <= ${STUB_JOBPOD_LINGER:-0})); then echo pod/job-pod; fi ;;
  *" exec "*"ctl backups"*) printf '%s\n' "$STUB_BACKUPS" ;;
  *"create -f -"*) cat >"$STUB_DIR/job.yaml"; [[ -z "${STUB_CREATE_FAIL:-}" ]] || { echo "denied" >&2; exit 1; } ;;
  *"get job "*)
    if [[ -n "${STUB_JOB_HANG:-}" ]]; then echo "/"; elif [[ -n "${STUB_JOB_FAIL:-}" ]]; then echo "/1"; else echo "1/"; fi ;;
  *"logs job/"*)
    if [[ -n "${STUB_JOB_FAIL:-}" ]]; then echo '{"level":"ERROR","msg":"@CTR@ failed","error":"backup is not a usable copy"}'
    else echo '{"replaced":"@DIR@/@LIVE@.replaced-20261201T000000Z","restored":"@DIR@/@LIVE@","from":"@DIR@/'"$STUB_FROM"'"}'; fi ;;
  *"delete job"*) touch "$STUB_DIR/jobdeleted" ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

type backupRig struct {
	script, kubectl, live, from string
	list                        string
}

var (
	mgmtRestoreRig = backupRig{
		script: "mgmt-restore-state.sh",
		kubectl: strings.NewReplacer("@STS@", "mgmtd", "@POD@", "mgmtd-0", "@CTR@", "mgmtd", "@DIR@", "/var/lib/mgmtd", "@LIVE@", "state.json").
			Replace(restoreKubectlTemplate),
		live: "state.json",
		from: "state.json.backup-20261201T000000.000Z",
		list: `[{"name":"state.json.backup-20261130T000000.000Z","bytes":10},{"name":"state.json.backup-20261201T000000.000Z","bytes":12}]`,
	}
	gwRestoreRig = backupRig{
		script: "gw-restore.sh",
		kubectl: strings.NewReplacer("@STS@", "cell-gateway", "@POD@", "cell-gateway-0", "@CTR@", "cellgw", "@DIR@", "/var/lib/cellgw", "@LIVE@", "queue.db").
			Replace(restoreKubectlTemplate),
		live: "queue.db",
		from: "queue.db.backup-20261201T000000.000Z",
		list: `[{"name":"queue.db.backup-20261130T000000.000Z","bytes":4096},{"name":"queue.db.backup-20261201T000000.000Z","bytes":8192}]`,
	}
)

func (r backupRig) run(t *testing.T, from string, env ...string) (out string, code int, calls []string, job string) {
	t.Helper()
	dir := t.TempDir()
	env = append([]string{"STUB_DIR=" + dir, "STUB_BACKUPS=" + r.list, "STUB_FROM=" + r.from, "MGMT_RESTORE_WAIT=4", "GW_RESTORE_WAIT=4"}, env...)
	args := []string{}
	if from != "" {
		args = []string{"--from", from}
	}
	out, _, code = runScript(t, r.script, map[string]string{"kubectl": r.kubectl}, env, args...)
	if b, err := os.ReadFile(filepath.Join(dir, "calls")); err == nil {
		calls = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	if y, err := os.ReadFile(filepath.Join(dir, "job.yaml")); err == nil {
		job = string(y)
	}
	return
}

func checkRestoreJob(t *testing.T, r backupRig, job, image, claim, container string) {
	t.Helper()
	flat := strings.Join(strings.Fields(job), " ")
	for _, want := range []string{
		`image: "` + image + `"`, "claimName: " + claim, "automountServiceAccountToken: false",
		"runAsNonRoot: true", "allowPrivilegeEscalation: false", "readOnlyRootFilesystem: true", "drop: [ALL]", "type: RuntimeDefault",
		"requests: cpu: 10m memory: 32Mi", "limits: memory: ", "restartPolicy: Never", "backoffLimit: 0", "- name: restore",
		`"--from=` + r.from + `"`,
	} {
		if !strings.Contains(flat, want) {
			t.Errorf("the Job of %s lacks %q:\n%s", container, want, job)
		}
	}
	for _, none := range []string{"ports:", "hostNetwork", "hostPort", "privileged: true", "serviceAccountName"} {
		if strings.Contains(flat, none) {
			t.Errorf("the Job of %s holds %q, which needs a network flow or a privilege:\n%s", container, none, job)
		}
	}
}

func lastIndexOf(calls []string, sub string) int {
	for i := len(calls) - 1; i >= 0; i-- {
		if strings.Contains(calls[i], sub) {
			return i
		}
	}
	return -1
}

func checkRestoreOrder(t *testing.T, calls []string) {
	t.Helper()
	list, down, create, del, up := indexOf(calls, "ctl backups"), indexOf(calls, `"replicas":0`), indexOf(calls, "create -f -"), indexOf(calls, "delete job"), indexOf(calls, `"replicas":1`)
	podChecks, lastPodCheck := 0, -1
	for i, c := range calls {
		if strings.Contains(c, "get pod ") && strings.Contains(c, "--ignore-not-found") && !strings.Contains(c, "-l job-name=") {
			podChecks, lastPodCheck = podChecks+1, i
		}
	}
	if podChecks == 0 || lastPodCheck > create {
		t.Fatalf("the Job was created at %d before the last check that the pod is gone at %d\n%s", create, lastPodCheck, strings.Join(calls, "\n"))
	}
	if lastJobPods := lastIndexOf(calls, "get pod -l job-name="); lastJobPods < del || lastJobPods > up {
		t.Fatalf("scale 1 at %d is not after the last check that the Job pods are gone at %d (delete at %d)\n%s", up, lastJobPods, del, strings.Join(calls, "\n"))
	}
	if !strings.Contains(strings.Join(calls, "\n"), "delete job") || !strings.Contains(strings.Join(calls, "\n"), "--wait=true --cascade=foreground") {
		t.Fatalf("the Job delete does not wait:\n%s", strings.Join(calls, "\n"))
	}
	if list < 0 || !(list < down && down < create && create < del && del < up) {
		t.Fatalf("order: list at %d, scale 0 at %d, create at %d, delete at %d, scale 1 at %d\n%s", list, down, create, del, up, strings.Join(calls, "\n"))
	}
}

func TestMgmtRestoreStateJob(t *testing.T) {
	t.Parallel()
	r := mgmtRestoreRig
	out, code, calls, job := r.run(t, r.from)
	if code != 0 {
		t.Fatalf("exit %d, stdout %s", code, out)
	}
	checkRestoreOrder(t, calls)
	checkRestoreJob(t, r, job, "registry.test/mgmtd@sha256:abc", "state-mgmtd-0", "mgmtd")
	if !strings.Contains(job, "args: [restore-state,") || !strings.Contains(job, "--dir=/var/lib/mgmtd") {
		t.Errorf("the Job runs the wrong command:\n%s", job)
	}
	lines := jsonLines(t, out)
	if len(lines) != 1 || lines[0]["restored"] != true {
		t.Fatalf("stdout %q, want one JSON line with restored true", out)
	}
	moved, _ := lines[0]["moved"].(map[string]any)
	if moved["replaced"] != "/var/lib/mgmtd/state.json.replaced-20261201T000000Z" || moved["restored"] != "/var/lib/mgmtd/state.json" {
		t.Errorf("moved %v, want the replaced and the restored file", moved)
	}
	if next, _ := lines[0]["next"].([]any); !reflect.DeepEqual(next, []any{"mise run mgmt:resume"}) {
		t.Errorf("next %v, want [mise run mgmt:resume]", next)
	}
}

func TestGwRestoreJob(t *testing.T) {
	t.Parallel()
	r := gwRestoreRig
	out, code, calls, job := r.run(t, r.from)
	if code != 0 {
		t.Fatalf("exit %d, stdout %s", code, out)
	}
	checkRestoreOrder(t, calls)
	checkRestoreJob(t, r, job, "registry.test/cellgw@sha256:abc", "store-cell-gateway-0", "cellgw")
	if !strings.Contains(job, "args: [restore-store,") || !strings.Contains(job, "--dir=/var/lib/cellgw") || !strings.Contains(job, "mountPath: /tmp") {
		t.Errorf("the Job runs the wrong command or lacks a writable /tmp:\n%s", job)
	}
	lines := jsonLines(t, out)
	if len(lines) != 1 || lines[0]["restored"] != true {
		t.Fatalf("stdout %q, want one JSON line with restored true", out)
	}
	if next, ok := lines[0]["next"].([]any); !ok || len(next) != 0 {
		t.Errorf("next %v, want an empty list: the gateway needs no command", lines[0]["next"])
	}
	if moved, _ := lines[0]["moved"].(map[string]any); moved["replaced"] != "/var/lib/cellgw/queue.db.replaced-20261201T000000Z" {
		t.Errorf("moved %v, want the replaced file", moved)
	}
}

// An unknown name, a name that no backup has, and a name that could carry YAML stop the script before kubectl scales anything.
func restoreUnknownName(t *testing.T, r backupRig, absent string) {
	t.Helper()
	prefix := strings.SplitN(r.from, "backup-", 2)[0] + "backup-"
	for _, tc := range []struct{ name, from, step string }{
		{"not listed", absent, "check-name"},
		{"other file", r.live, "read-args"},
		{"yaml in the name", prefix + `1"] injected: [`, "read-args"},
		{"no name", "", "read-args"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			out, code, calls, job := r.run(t, tc.from)
			lines := jsonLines(t, out)
			if code != 1 || len(lines) != 1 || lines[0]["level"] != "ERROR" || lines[0]["step"] != tc.step {
				t.Fatalf("exit %d, stdout %q; want one error line at step %s", code, out, tc.step)
			}
			if indexOf(calls, "patch") >= 0 || indexOf(calls, "create -f -") >= 0 || job != "" {
				t.Fatalf("the script scaled or created before it refused:\n%s", strings.Join(calls, "\n"))
			}
		})
	}
}

func TestMgmtRestoreUnknownName(t *testing.T) {
	t.Parallel()
	restoreUnknownName(t, mgmtRestoreRig, "state.json.backup-20200101T000000.000Z")
}

func TestGwRestoreUnknownName(t *testing.T) {
	t.Parallel()
	restoreUnknownName(t, gwRestoreRig, "queue.db.backup-20200101T000000.000Z")
}

// A failed Job and a Job that does not finish scale the workload back to 1.
func TestRestoreFailuresScaleBack(t *testing.T) {
	t.Parallel()
	for _, r := range []backupRig{mgmtRestoreRig, gwRestoreRig} {
		for _, tc := range []struct{ name, env, step string }{
			{"create fails", "STUB_CREATE_FAIL=1", "create-job"},
			{"job fails", "STUB_JOB_FAIL=1", "run-job"},
			{"job hangs", "STUB_JOB_HANG=1", "run-job"},
		} {
			t.Run(r.script+" "+tc.name, func(t *testing.T) {
				t.Parallel()
				out, code, calls, _ := r.run(t, r.from, tc.env)
				lines := jsonLines(t, out)
				if code != 1 || len(lines) != 1 || lines[0]["step"] != tc.step {
					t.Fatalf("exit %d, stdout %q; want one error line at step %s", code, out, tc.step)
				}
				if up := indexOf(calls, `"replicas":1`); up < indexOf(calls, `"replicas":0`) || up < 0 {
					t.Fatalf("the workload was not scaled back to 1:\n%s", strings.Join(calls, "\n"))
				}
			})
		}
	}
}

// An interrupt while the Job runs scales the workload back to 1 and deletes the Job.
func TestMgmtRestoreInterruptScalesBack(t *testing.T) {
	t.Parallel()
	for _, r := range []backupRig{mgmtRestoreRig, gwRestoreRig} {
		for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM} {
			t.Run(r.script+" "+sig.String(), func(t *testing.T) {
				t.Parallel()
				dir := t.TempDir()
				bin := t.TempDir()
				if err := os.WriteFile(filepath.Join(bin, "kubectl"), []byte(r.kubectl), 0o755); err != nil {
					t.Fatal(err)
				}
				path, err := filepath.Abs("../../scripts/" + r.script)
				if err != nil {
					t.Fatal(err)
				}
				cmd := exec.Command("bash", path, "--from", r.from)
				cmd.Env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
					"POC_BUILD_ROOT=" + filepath.Join(bin, "build"), "STUB_DIR=" + dir, "STUB_BACKUPS=" + r.list, "STUB_FROM=" + r.from,
					"STUB_JOB_HANG=1", "MGMT_RESTORE_WAIT=60", "GW_RESTORE_WAIT=60"}
				var out bytes.Buffer
				cmd.Stdout = &out
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				deadline := time.Now().Add(20 * time.Second)
				for {
					b, _ := os.ReadFile(filepath.Join(dir, "calls"))
					if strings.Contains(string(b), "get job") {
						break
					}
					if time.Now().After(deadline) {
						_ = cmd.Process.Kill()
						t.Fatalf("the script never reached the Job wait:\n%s", b)
					}
					time.Sleep(100 * time.Millisecond)
				}
				_ = cmd.Process.Signal(sig)
				select {
				case <-done:
				case <-time.After(20 * time.Second):
					_ = cmd.Process.Kill()
					t.Fatal("the script did not stop after the signal")
				}
				b, _ := os.ReadFile(filepath.Join(dir, "calls"))
				calls := strings.Split(strings.TrimSpace(string(b)), "\n")
				if up := indexOf(calls, `"replicas":1`); up < indexOf(calls, `"replicas":0`) || up < 0 {
					t.Fatalf("the workload was not scaled back to 1 after %s:\n%s", sig, b)
				}
				if indexOf(calls, "delete job") < 0 {
					t.Fatalf("the Job was not deleted after %s:\n%s", sig, b)
				}
			})
		}
	}
}

// mgmt -- backups and gw -- backups run ctl backups in the pod, with a request timeout, and print the list of names unchanged.
func TestBackupListsNames(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		script string
		r      backupRig
	}{{"mgmt.sh", mgmtRestoreRig}, {"gw.sh", gwRestoreRig}} {
		t.Run(tc.script, func(t *testing.T) {
			dir := t.TempDir()
			out, _, code := runScript(t, tc.script, map[string]string{"kubectl": tc.r.kubectl},
				[]string{"STUB_DIR=" + dir, "STUB_BACKUPS=" + tc.r.list}, "backups")
			if code != 0 || strings.TrimSpace(out) != tc.r.list {
				t.Fatalf("exit %d, stdout %q; want the list %s", code, out, tc.r.list)
			}
			b, _ := os.ReadFile(filepath.Join(dir, "calls"))
			if !strings.Contains(string(b), "--request-timeout=60s") || !strings.Contains(string(b), "ctl backups") {
				t.Errorf("calls %q lack the request timeout or ctl backups", b)
			}
		})
	}
}

// The workload pod stays for 2 polls after the scale to 0, and the Job pod stays for 2 polls after the Job delete. The Job is created
// after the first and the scale to 1 comes after the second.
func TestRestoreWaitsForPods(t *testing.T) {
	t.Parallel()
	for _, r := range []backupRig{mgmtRestoreRig, gwRestoreRig} {
		t.Run(r.script, func(t *testing.T) {
			t.Parallel()
			out, code, calls, _ := r.run(t, r.from, "STUB_POD_LINGER=2", "STUB_JOBPOD_LINGER=2", "MGMT_RESTORE_WAIT=30", "GW_RESTORE_WAIT=30")
			if code != 0 {
				t.Fatalf("exit %d, stdout %s", code, out)
			}
			checkRestoreOrder(t, calls)
			n := 0
			for _, c := range calls {
				if strings.Contains(c, "get pod -l job-name=") {
					n++
				}
			}
			if n != 3 {
				t.Fatalf("%d checks of the Job pods, want 3 (2 that find a pod and 1 that finds none)\n%s", n, strings.Join(calls, "\n"))
			}
		})
	}
}

// A Job pod that does not stop leaves the workload at 0, and the script prints the commands for the hand work.
func TestRestoreJobPodStuckKeepsWorkloadDown(t *testing.T) {
	t.Parallel()
	for _, r := range []backupRig{mgmtRestoreRig, gwRestoreRig} {
		t.Run(r.script, func(t *testing.T) {
			t.Parallel()
			out, code, calls, _ := r.run(t, r.from, "STUB_JOBPOD_LINGER=1000", "STUB_JOB_HANG=1", "MGMT_RESTORE_WAIT=3", "GW_RESTORE_WAIT=3")
			lines := jsonLines(t, out)
			if code != 1 || len(lines) != 1 || lines[0]["step"] != "stop-job" || !strings.Contains(lines[0]["error"].(string), "--replicas=1") {
				t.Fatalf("exit %d, stdout %q; want one error line at step stop-job with the scale command", code, out)
			}
			if indexOf(calls, `"replicas":1`) >= 0 {
				t.Fatalf("the workload was scaled up while a Job pod runs:\n%s", strings.Join(calls, "\n"))
			}
		})
	}
}

// With the pod not Ready, the script skips the exec check, and the Job refuses an unknown name. A valid name completes.
func TestRestoreNotReadySkipsListing(t *testing.T) {
	t.Parallel()
	for _, r := range []backupRig{mgmtRestoreRig, gwRestoreRig} {
		t.Run(r.script+" valid", func(t *testing.T) {
			t.Parallel()
			out, code, calls, _ := r.run(t, r.from, "STUB_NOT_READY=1")
			if code != 0 || len(jsonLines(t, out)) != 1 || indexOf(calls, "ctl backups") >= 0 {
				t.Fatalf("exit %d, stdout %q; want a completed restore with no exec\n%s", code, out, strings.Join(calls, "\n"))
			}
		})
		t.Run(r.script+" unknown", func(t *testing.T) {
			t.Parallel()
			unknown := strings.Replace(r.from, "20261201", "20200101", 1)
			out, code, calls, job := r.run(t, unknown, "STUB_NOT_READY=1", "STUB_JOB_FAIL=1")
			lines := jsonLines(t, out)
			if code != 1 || len(lines) != 1 || lines[0]["step"] != "run-job" || job == "" {
				t.Fatalf("exit %d, stdout %q; want one error line at step run-job after the Job ran", code, out)
			}
			if up := indexOf(calls, `"replicas":1`); up < indexOf(calls, `"replicas":0`) || up < 0 {
				t.Fatalf("the workload was not scaled back to 1:\n%s", strings.Join(calls, "\n"))
			}
		})
	}
}

const undoTestKey = "lA8WrwSqNY4oep8OJ7UEjuFfM1eYrWjOrtA3QRpopu0="

// --undo-reset passes the key to the Job as --key, skips the listing of the backups, and prints no next command.
func TestMgmtRestoreUndoReset(t *testing.T) {
	t.Parallel()
	r := mgmtRestoreRig
	dir := t.TempDir()
	env := []string{"STUB_DIR=" + dir, "STUB_BACKUPS=" + r.list, "STUB_FROM=" + r.from, "MGMT_RESTORE_WAIT=4"}
	out, _, code := runScript(t, r.script, map[string]string{"kubectl": r.kubectl}, env, "--undo-reset", undoTestKey)
	if code != 0 {
		t.Fatalf("exit %d, stdout %s", code, out)
	}
	b, err := os.ReadFile(filepath.Join(dir, "job.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(string(b)), " ")
	if !strings.Contains(flat, `args: [restore-state, --undo-reset, "--key=`+undoTestKey+`", --dir=/var/lib/mgmtd]`) || strings.Contains(flat, "--from") {
		t.Errorf("the Job runs the wrong command:\n%s", b)
	}
	calls := strings.Split(strings.TrimSpace(string(readFileT(t, filepath.Join(dir, "calls")))), "\n")
	if indexOf(calls, "ctl backups") >= 0 {
		t.Errorf("the script listed the backups:\n%s", strings.Join(calls, "\n"))
	}
	for _, want := range []string{`image: "registry.test/mgmtd@sha256:abc"`, "claimName: state-mgmtd-0", "runAsNonRoot: true", "readOnlyRootFilesystem: true"} {
		if !strings.Contains(flat, want) {
			t.Errorf("the Job lacks %q:\n%s", want, b)
		}
	}
	lines := jsonLines(t, out)
	if len(lines) != 1 || lines[0]["restored"] != true {
		t.Fatalf("stdout %q, want one JSON line with restored true", out)
	}
	if next, _ := lines[0]["next"].([]any); len(next) != 0 {
		t.Errorf("next %v, want none", next)
	}
	for name, args := range map[string][]string{
		"bad key": {"--undo-reset", "short"}, "no key": {"--undo-reset"},
		"with from": {"--undo-reset", undoTestKey, "--from", r.from},
	} {
		out, _, code := runScript(t, r.script, map[string]string{"kubectl": r.kubectl}, env, args...)
		if lines := jsonLines(t, out); code != 1 || len(lines) != 1 || lines[0]["step"] != "read-args" {
			t.Errorf("%s: exit %d, stdout %q, want one read-args error line", name, code, out)
		}
	}
}

func readFileT(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
