package scripts

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// spireServerPodsCase is a case arm for a kubectl stub. It lists one Ready SPIRE server pod, spire-server-0, for spire_server_ready_pod.
const spireServerPodsCase = `  *" get pods -l app.kubernetes.io/name=spire-server -o json "*) echo '{"items":[{"metadata":{"name":"spire-server-0","uid":"u-s0"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}]}' ;;
`

// TestPkiRotatePerServer: --server <n> signs, writes and restarts the intermediate of ordinal n only, and an ordinal past
// SPIRE_SERVER_REPLICAS changes nothing.
func TestPkiRotatePerServer(t *testing.T) {
	t.Parallel()
	t.Run("ordinal 1", func(t *testing.T) {
		t.Parallel()
		r := runRotateArgs(t, nil, []string{"--server", "1"})
		if r.err != nil {
			t.Fatalf("rotation failed: %v\n%s", r.err, r.out)
		}
		writes, _ := os.ReadFile(filepath.Join(r.dir, "writes.log"))
		if want := "dev-cp/spire-server-1/intermediate-key marker=yes\ndev-cp/spire-server-1/intermediate-cert marker=yes\n"; string(writes) != want {
			t.Fatalf("writes %q, want %q", writes, want)
		}
		reads, _ := os.ReadFile(filepath.Join(r.dir, "reads.log"))
		if n := strings.Count(string(reads), "vault/root-ca/key\n"); n != 1 {
			t.Fatalf("the root key was read %d times, want once:\n%s", n, reads)
		}
		order, _ := os.ReadFile(filepath.Join(r.dir, "order.log"))
		lines := strings.Split(strings.TrimSpace(string(order)), "\n")
		if len(lines) < 2 || lines[0] != "server-restart spire-server-1" || lines[1] != "ski-check spire-server-1" {
			t.Fatalf("order %q, want the restart and the check of spire-server-1 first", lines)
		}
		if strings.Contains(string(order), "spire-server-0") {
			t.Fatalf("--server 1 touched spire-server-0:\n%s", order)
		}
		if _, err := os.Stat(filepath.Join(r.dir, "written-dev-cp_spire-server-0_intermediate-cert")); err == nil {
			t.Fatal("--server 1 wrote the intermediate of ordinal 0")
		}
	})
	for _, args := range [][]string{{"--server", "2"}, {"--server", "x"}, {"--server"}, {"--other"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			t.Parallel()
			r := runRotateArgs(t, nil, args)
			if r.err == nil {
				t.Fatalf("%v passed:\n%s", args, r.out)
			}
			for _, f := range []string{"writes.log", "order.log", "reads.log"} {
				if _, err := os.Stat(filepath.Join(r.dir, f)); err == nil {
					t.Errorf("%v left %s, want no read, write or restart", args, f)
				}
			}
		})
	}
}

// TestPkiRotateAll: --all gives each server pod a new intermediate of its own and checks each pod after its own restart. A pod whose
// authority stays old stops the rotation before the next pod restarts.
func TestPkiRotateAll(t *testing.T) {
	t.Parallel()
	t.Run("both servers", func(t *testing.T) {
		t.Parallel()
		r := runRotateArgs(t, nil, []string{"--all"})
		if r.err != nil {
			t.Fatalf("rotation failed: %v\n%s", r.err, r.out)
		}
		skis := map[string]string{}
		for _, pod := range []string{"spire-server-0", "spire-server-1"} {
			b, err := os.ReadFile(filepath.Join(r.dir, "active-"+pod))
			if err != nil {
				t.Fatalf("%s did not restart: %v", pod, err)
			}
			skis[pod] = strings.TrimSpace(string(b))
			if !strings.Contains(r.out, "the active X.509 authority of the SPIRE server "+pod+" chains to the new intermediate") {
				t.Errorf("the output does not report the check of %s:\n%s", pod, r.out)
			}
		}
		if skis["spire-server-0"] == skis["spire-server-1"] {
			t.Fatalf("both servers chain to the same intermediate %s", skis["spire-server-0"])
		}
		if _, err := os.Stat(filepath.Join(r.dir, "build", "pki", "intermediate-rotating")); err == nil {
			t.Fatal("the marker stayed after a rotation that ended")
		}
	})
	t.Run("an old authority stops the roll", func(t *testing.T) {
		t.Parallel()
		r := runRotateArgs(t, nil, []string{"--all"}, "STUB_OLD_AUTHORITY=1")
		if r.err == nil {
			t.Fatalf("rotation passed though the authority stayed old:\n%s", r.out)
		}
		order, _ := os.ReadFile(filepath.Join(r.dir, "order.log"))
		if strings.Contains(string(order), "server-restart spire-server-1") {
			t.Fatalf("spire-server-1 restarted after spire-server-0 failed its check:\n%s", order)
		}
		if _, err := os.Stat(filepath.Join(r.dir, "build", "pki", "intermediate-rotating")); err != nil {
			t.Fatal("the marker went though the rotation did not end")
		}
	})
}

// TestPkiRotateRootSwitchChecksEachServer: switch copies the staged pair of each ordinal, then restarts the server pods one at a time, and
// checks after each restart that the active authority of that pod chains to its own staged intermediate. A pod that keeps the old
// authority stops the switch before the harness restarts. A rerun skips the pod that chains already and restarts only the other one.
func TestPkiRotateRootSwitchChecksEachServer(t *testing.T) {
	t.Parallel()
	podEvents := func(ev []string) []string {
		var out []string
		for _, e := range ev {
			if strings.HasPrefix(e, "spire-restart ") || strings.HasPrefix(e, "spire-ski-check ") || e == "harness-restart" {
				out = append(out, e)
			}
		}
		return out
	}
	since := func(ev []string, n int) []string { return podEvents(ev[n:]) }
	t.Run("each pod chains to its own intermediate", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		next := r.pkiFile("root-next.env")
		before := len(r.events())
		r.runOK(nil, "--step", "switch")
		got := since(r.events(), before)
		want := []string{"spire-restart spire-server-0", "spire-ski-check spire-server-0", "spire-restart spire-server-1", "spire-ski-check spire-server-1", "harness-restart"}
		if len(got) < len(want) {
			t.Fatalf("events %v, want %v", got, want)
		}
		// Before the copies, switch reads the authority of each pod to skip a pod that chains already. The check after a restart polls, so
		// one pod can have more than one check. Start at the first restart, and drop repeated checks.
		if i := slices.Index(got, "spire-restart spire-server-0"); i > 0 {
			got = got[i:]
		}
		var compact []string
		for _, e := range got {
			if len(compact) > 0 && compact[len(compact)-1] == e {
				continue
			}
			compact = append(compact, e)
		}
		if !slices.Equal(compact, want) {
			t.Fatalf("events %v, want each restart followed by the check of the same pod, then the harness restart", compact)
		}
		skis := map[string]bool{}
		for _, n := range []string{"0", "1"} {
			ski := strings.TrimSpace(string(mustRead(t, filepath.Join(r.stub, "spire", "active-ski-spire-server-"+n))))
			if want := envValue(next, "NEXT_INTERMEDIATE_SKI_"+n); ski != want || want == "" {
				t.Errorf("spire-server-%s has the active upstream authority %q, want its staged %q", n, ski, want)
			}
			skis[ski] = true
		}
		if len(skis) != 2 {
			t.Errorf("the server pods share one intermediate: %v", skis)
		}
	})
	t.Run("a stale second pod stops the switch, and a rerun restarts only that pod", func(t *testing.T) {
		t.Parallel()
		r := newRRRig(t)
		r.runOK(nil, "--step", "add")
		before := len(r.events())
		out, _, code := r.runRoot([]string{"STUB_DISK_STALE_POD=spire-server-1"}, "--step", "switch")
		if code != 1 || !strings.Contains(out, "SPIRE server spire-server-1 has the upstream authority") {
			t.Fatalf("exit %d, stdout %q; want a failure that names spire-server-1", code, out)
		}
		ev := since(r.events(), before)
		if slices.Contains(ev, "harness-restart") {
			t.Errorf("the harness restarted after a failed check: %v", ev)
		}
		if i, j := slices.Index(ev, "spire-ski-check spire-server-0"), slices.Index(ev, "spire-restart spire-server-1"); i < 0 || j < i {
			t.Errorf("events %v, want spire-server-0 checked before spire-server-1 restarts", ev)
		}
		if r.pkiFile("root-next.env") == "" || r.pkiFile("root.env") != "" {
			t.Error("root-next.env must stay and root.env must not exist")
		}
		before = len(r.events())
		r.runOK(nil, "--step", "switch")
		ev = since(r.events(), before)
		if slices.Contains(ev, "spire-restart spire-server-0") || !slices.Contains(ev, "spire-restart spire-server-1") {
			t.Errorf("rerun events %v, want a restart of spire-server-1 only", ev)
		}
		if r.pkiFile("root.env") == "" {
			t.Error("the rerun did not finish the switch")
		}
	})
}

// spireKubectl plays the SPIRE server pods of one cluster for the helpers of lib.sh and the checks of verify-lib.sh. It logs each call in
// kubectl.log and serves files of STUB_DIR:
//   - pods.json: the pod list of the label app.kubernetes.io/name=spire-server.
//   - bundle-<pod>.pem or bundle.pem: the trust bundle of a pod. ski-<pod>: the upstream subject key ID of its active X.509 authority.
//   - upstream.json, ds-sts.json, ds-pvc.json, ds-secret.json, server.conf and service.json: the objects of the checks.
//
// A restart: get pod <pod> -o jsonpath={.metadata.uid} prints uid-<pod> (default old-<pod>). delete pod <pod> logs "delete <pod>
// others-ready=<yes|no>", where yes means that each other server pod was Ready at that moment, and gives the pod a new UID that is not
// Ready for the next 2 reads (never with the file never-ready-<pod>). get pod <pod> -o json logs "poll <pod> <ready|not-ready>".
const spireKubectl = `#!/usr/bin/env bash
d="$STUB_DIR"
echo "kubectl $*" >>"$d/kubectl.log"
serve() { [[ -f "$d/$1" ]] || exit 1; cat "$d/$1"; }
pod_of() { printf '%s\n' "$*" | grep -o 'spire-server-[0-9]' | head -n 1; }
case " $* " in
  *" get pods -l app.kubernetes.io/name=spire-server -o json "*) serve pods.json ;;
  *" bundle show "*) p="$(pod_of "$@")"; if [[ -f "$d/bundle-$p.pem" ]]; then cat "$d/bundle-$p.pem"; else serve bundle.pem; fi ;;
  *" localauthority x509 show "*) p="$(pod_of "$@")"; [[ -f "$d/ski-$p" ]] || exit 1
    printf '{"active":{"authority_id":"x","upstream_authority_subject_key_id":"%s"}}\n' "$(cat "$d/ski-$p")" ;;
  *" get secret spire-upstream -o json "*) serve upstream.json ;;
  *" get statefulset spire-datastore -o json "*) serve ds-sts.json ;;
  *" get pvc data-spire-datastore-0 -o json "*) serve ds-pvc.json ;;
  *" get secret spire-datastore -o json "*) serve ds-secret.json ;;
  *" get configmap spire-server "*) serve server.conf ;;
  *" get service spire-server -o json "*) serve service.json ;;
  *" get pod spire-server-"[0-9]" -o jsonpath={.metadata.uid} "*) p="$(pod_of "$@")"; cat "$d/uid-$p" 2>/dev/null || echo "old-$p" ;;
  *" delete pod spire-server-"[0-9]" "*)
    p="$(pod_of "$@")" others=yes
    for f in "$d"/pending-spire-server-*; do
      [[ -e "$f" && "$f" != "$d/pending-$p" ]] || continue
      (( $(cat "$f") == 0 )) || others=no
    done
    echo "delete $p others-ready=$others" >>"$d/events"
    echo "new-$p" >"$d/uid-$p"
    if [[ -f "$d/never-ready-$p" ]]; then echo 1000000 >"$d/pending-$p"; else echo 2 >"$d/pending-$p"; fi ;;
  *" get pod spire-server-"[0-9]" -o json "*)
    p="$(pod_of "$@")" n="$(cat "$d/pending-$p" 2>/dev/null || echo 0)" uid="$(cat "$d/uid-$p" 2>/dev/null || echo "old-$p")"
    if ((n > 0)); then
      echo $((n - 1)) >"$d/pending-$p"; echo "poll $p not-ready" >>"$d/events"
      printf '{"metadata":{"name":"%s","uid":"%s"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}\n' "$p" "$uid"
    else
      echo "poll $p ready" >>"$d/events"
      printf '{"metadata":{"name":"%s","uid":"%s"},"status":{"conditions":[{"type":"Ready","status":"True"}]}}\n' "$p" "$uid"
    fi ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// spireMise runs pkigen for mise run pki, and fails any other task.
const spireMise = `#!/usr/bin/env bash
[[ "$1 $2 $3" == "run pki --" ]] || { echo "unexpected mise call: $*" >&2; exit 2; }
shift 3
exec "$STUB_PKIGEN" "$@"
`

type spireRig struct {
	t     *testing.T
	dir   string
	bin   string
	build string
}

func newSpireRig(t *testing.T) *spireRig {
	t.Helper()
	testtool.Need(t, "yq", "jq", "bash")
	r := &spireRig{t: t, dir: t.TempDir()}
	r.bin = filepath.Join(r.dir, "bin")
	r.build = filepath.Join(r.dir, "build")
	for _, d := range []string{r.bin, r.build} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"kubectl": spireKubectl, "mise": spireMise, "kind": stubKind, "docker": stubDocker} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return r
}

func (r *spireRig) put(name, body string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, name), []byte(body), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *spireRig) read(name string) string {
	b, _ := os.ReadFile(filepath.Join(r.dir, name))
	return string(b)
}

// run runs a bash snippet with lib.sh and verify-lib.sh of the repo sourced, for the cluster cell.
func (r *spireRig) run(cell, snippet string, env ...string) (string, int) {
	r.t.Helper()
	repo, err := filepath.Abs("../..")
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", `source "$1/scripts/lib.sh"; source "$1/scripts/verify-lib.sh"; set +e; `+snippet, "_", repo)
	cmd.Env = append([]string{"PATH=" + r.bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "CELL=" + cell,
		"POC_BUILD_ROOT=" + r.build, "STUB_DIR=" + r.dir, "STUB_PKIGEN=" + pkigen(r.t), "SPIRE_POLL=0.01"}, env...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return out.String(), code
}

// spirePod is one item of a pod list: a pod of the name, Ready or not, terminating or not, with the containers of extra.
func spirePod(name string, ready, terminating bool, containers ...map[string]any) map[string]any {
	status := "False"
	if ready {
		status = "True"
	}
	meta := map[string]any{"name": name, "uid": "u-" + name}
	if terminating {
		meta["deletionTimestamp"] = "2026-12-12T00:00:00Z"
	}
	cs := []any{map[string]any{"name": "spire-server", "ready": ready, "restartCount": 0}}
	for _, c := range containers {
		cs = append(cs, c)
	}
	return map[string]any{"metadata": meta, "status": map[string]any{"conditions": []any{map[string]any{"type": "Ready", "status": status}}, "containerStatuses": cs}}
}

func podList(t *testing.T, pods ...map[string]any) string {
	t.Helper()
	items := []any{}
	for _, p := range pods {
		items = append(items, p)
	}
	b, err := json.Marshal(map[string]any{"items": items})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestSpireServerReadyPodSkipsStopped: spire_server_ready_pod prints the first Ready server pod by name, and skips a pod that terminates or
// is not Ready. With no Ready pod, or when the list fails, it fails with the reason.
func TestSpireServerReadyPodSkipsStopped(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		pods []map[string]any // nil: the list fails
		want string           // empty: the helper fails
		msg  string
	}{
		{name: "both Ready", pods: []map[string]any{spirePod("spire-server-1", true, false), spirePod("spire-server-0", true, false)}, want: "spire-server-0"},
		{name: "the first terminates", pods: []map[string]any{spirePod("spire-server-0", true, true), spirePod("spire-server-1", true, false)}, want: "spire-server-1"},
		{name: "the first is not Ready", pods: []map[string]any{spirePod("spire-server-0", false, false), spirePod("spire-server-1", true, false)}, want: "spire-server-1"},
		{name: "the first is gone", pods: []map[string]any{spirePod("spire-server-1", true, false)}, want: "spire-server-1"},
		{name: "none Ready", pods: []map[string]any{spirePod("spire-server-0", false, false), spirePod("spire-server-1", true, true)}, msg: "no SPIRE server pod of dev-cp is Ready"},
		{name: "no pod", pods: []map[string]any{}, msg: "no SPIRE server pod of dev-cp is Ready"},
		{name: "the list fails", msg: "could not list the SPIRE server pods of dev-cp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newSpireRig(t)
			if tc.pods != nil {
				r.put("pods.json", podList(t, tc.pods...))
			}
			out, code := r.run("dev-cp", `spire_server_ready_pod dev-cp`)
			if tc.want != "" {
				if code != 0 || strings.TrimSpace(out) != tc.want {
					t.Fatalf("exit %d, output %q, want %s", code, out, tc.want)
				}
				return
			}
			if code == 0 || !strings.Contains(out, tc.msg) {
				t.Fatalf("exit %d, output %q, want a failure with %q", code, out, tc.msg)
			}
		})
	}
	t.Run("the server count of each cluster", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		out, code := r.run("dev-cp", `spire_server_pods; echo --; spire_server_pods management`)
		if want := "spire-server-0\nspire-server-1\n--\nspire-server-0\n"; code != 0 || out != want {
			t.Fatalf("exit %d, output %q, want %q", code, out, want)
		}
	})
}

// TestServerCountOfAClusterWithNoSettingsFile: a cluster that has no cells/<cluster>.env runs one server. Under set -e, spire_server_pods and
// peer_root_pem keep going with the default and do not stop on the missing file.
func TestServerCountOfAClusterWithNoSettingsFile(t *testing.T) {
	t.Parallel()
	t.Run("spire_server_pods", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		out, code := r.run("dev-cp", `set -eo pipefail; spire_server_pods no-such-cluster; echo done`)
		if want := "spire-server-0\ndone\n"; code != 0 || out != want {
			t.Fatalf("exit %d, output %q, want %q", code, out, want)
		}
	})
	t.Run("peer_root_pem", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		out, code := r.run("dev-cp", `set -eo pipefail; source "$1/components/lib/peer-root.sh"; peer_root_pem no-such-cluster dev.env.poc.internal; echo done`)
		if code == 0 || !strings.Contains(out, "could not read the trust bundle from spire-server-0 in no-such-cluster") || strings.Contains(out, "spire-server-1") || strings.Contains(out, "done") {
			t.Fatalf("exit %d, output %q, want the read of spire-server-0 only, and its error", code, out)
		}
		if !strings.Contains(r.read("kubectl.log"), "exec spire-server-0") {
			t.Fatalf("no read of spire-server-0:\n%s", r.read("kubectl.log"))
		}
	})
}

// TestRestartRollsOneAtATime: restart.sh deletes one SPIRE server pod, waits until its new pod is Ready, and only then deletes the next. A
// pod that never gets Ready stops the roll with a hint, and the next pod keeps running. Management runs one server.
func TestRestartRollsOneAtATime(t *testing.T) {
	t.Parallel()
	restart := func(r *spireRig, cell string, env ...string) (string, int) {
		return r.run(cell, `"$ROOT/scripts/restart.sh"`, append([]string{"RESTART_SCOPE=server"}, env...)...)
	}
	t.Run("dev-cp", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		out, code := restart(r, "dev-cp")
		if code != 0 {
			t.Fatalf("restart.sh failed: exit %d\n%s", code, out)
		}
		want := []string{"delete spire-server-0 others-ready=yes", "poll spire-server-0 not-ready", "poll spire-server-0 not-ready", "poll spire-server-0 ready",
			"delete spire-server-1 others-ready=yes", "poll spire-server-1 not-ready", "poll spire-server-1 not-ready", "poll spire-server-1 ready"}
		if got := strings.Split(strings.TrimSpace(r.read("events")), "\n"); !slices.Equal(got, want) {
			t.Fatalf("events %q, want %q", got, want)
		}
		for _, pod := range []string{"spire-server-0", "spire-server-1"} {
			if !strings.Contains(out, "restarted the SPIRE server "+pod) {
				t.Errorf("the output does not report %s:\n%s", pod, out)
			}
		}
		if strings.Contains(r.read("kubectl.log"), "delete pods -l") {
			t.Errorf("restart.sh deleted the server pods by label:\n%s", r.read("kubectl.log"))
		}
	})
	t.Run("a pod that never gets Ready stops the roll", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		r.put("never-ready-spire-server-0", "")
		out, code := restart(r, "dev-cp", "SPIRE_RESTART_WAIT=1")
		if code == 0 {
			t.Fatalf("restart.sh passed though spire-server-0 never got Ready:\n%s", out)
		}
		for _, want := range []string{"pod spire-system/spire-server-0 of dev-cp is not Ready again after 1s", "describe pod/spire-server-0"} {
			if !strings.Contains(out, want) {
				t.Errorf("output lacks %q:\n%s", want, out)
			}
		}
		if strings.Contains(r.read("events"), "delete spire-server-1") {
			t.Fatalf("spire-server-1 stopped while spire-server-0 was not Ready:\n%s", r.read("events"))
		}
	})
	t.Run("management", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		out, code := restart(r, "management")
		if code != 0 {
			t.Fatalf("restart.sh failed: exit %d\n%s", code, out)
		}
		ev := r.read("events")
		if !strings.Contains(ev, "delete spire-server-0") || strings.Contains(ev, "spire-server-1") {
			t.Fatalf("events %q, want a restart of spire-server-0 alone", ev)
		}
	})
}

// spireIntermediate signs an intermediate valid for days under a new root, and returns its certificate PEM and subject key ID.
func spireIntermediate(t *testing.T, days string) (string, string) {
	t.Helper()
	root := rrPkigen(t, nil, "root")
	cert := rrPkigen(t, rrPkigen(t, root, "intermediate", "--days", days), "cert")
	var info struct {
		SKI string `json:"subject_key_id"`
	}
	if err := json.Unmarshal(rrPkigen(t, cert, "info"), &info); err != nil {
		t.Fatal(err)
	}
	return string(cert), info.SKI
}

// TestVerifySpireServers: check_spire_servers passes when each server pod of dev-cp is Ready, serves the same bundle, and signs through
// its own intermediate of Secret spire-upstream. Each broken condition names the pod and the next step. A missing key names the owner step
// pki:rotate-intermediate -- --all, and the check never prints a value of the Secret.
func TestVerifySpireServers(t *testing.T) {
	t.Parallel()
	c0, s0 := spireIntermediate(t, "30")
	c1, s1 := spireIntermediate(t, "30")
	short, shortSKI := spireIntermediate(t, "3")
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	upstream := func(certs map[string]string) string {
		data := map[string]any{"intermediate-key-0": b64("SECRET-KEY-0"), "intermediate-key-1": b64("SECRET-KEY-1")}
		for k, v := range certs {
			data[k] = b64(v)
		}
		b, _ := json.Marshal(map[string]any{"data": data})
		return string(b)
	}
	healthy := func(r *spireRig) {
		r.put("pods.json", podList(t, spirePod("spire-server-0", true, false), spirePod("spire-server-1", true, false)))
		r.put("bundle.pem", c0)
		r.put("ski-spire-server-0", s0)
		r.put("ski-spire-server-1", s1)
		r.put("upstream.json", upstream(map[string]string{"intermediate-cert-0": c0, "intermediate-cert-1": c1}))
	}
	for _, tc := range []struct {
		name   string
		change func(r *spireRig)
		want   []string // empty: the check passes
	}{
		{name: "healthy"},
		{name: "a pod not Ready", change: func(r *spireRig) {
			r.put("pods.json", podList(t, spirePod("spire-server-0", true, false), spirePod("spire-server-1", false, false)))
		}, want: []string{"pod spire-server-1 of dev-cp is not-ready", "describe pod spire-server-1"}},
		{name: "a pod terminating", change: func(r *spireRig) {
			r.put("pods.json", podList(t, spirePod("spire-server-0", true, true), spirePod("spire-server-1", true, false)))
		}, want: []string{"pod spire-server-0 of dev-cp is terminating"}},
		{name: "a pod absent", change: func(r *spireRig) { r.put("pods.json", podList(t, spirePod("spire-server-0", true, false))) },
			want: []string{"pod spire-server-1 of dev-cp is absent"}},
		{name: "another bundle", change: func(r *spireRig) { r.put("bundle-spire-server-1.pem", c1) },
			want: []string{"spire-server-1 serves another trust bundle"}},
		{name: "a shared intermediate", change: func(r *spireRig) { r.put("ski-spire-server-1", s0) },
			want: []string{"spire-server-1 signs through the intermediate " + s0 + " of another server", "pki:rotate-intermediate -- --all"}},
		{name: "no key of ordinal 1", change: func(r *spireRig) {
			r.put("upstream.json", upstream(map[string]string{"intermediate-cert-0": c0}))
		}, want: []string{"holds no intermediate-cert-1", "The owner runs: CELL=dev-cp mise run pki:rotate-intermediate -- --all"}},
		{name: "an intermediate that expires soon", change: func(r *spireRig) {
			r.put("upstream.json", upstream(map[string]string{"intermediate-cert-0": c0, "intermediate-cert-1": short}))
			r.put("ski-spire-server-1", shortSKI)
		}, want: []string{"the intermediate CA of spire-server-1 expires", "pki:rotate-intermediate -- --server 1"}},
		{name: "an active authority of an older intermediate", change: func(r *spireRig) { r.put("ski-spire-server-0", "aa:bb") },
			want: []string{"the active X.509 authority of spire-server-0 has the upstream authority 'aa:bb'", "intermediate-cert-0 holds " + s0}},
		{name: "the list fails", change: func(r *spireRig) { _ = os.Remove(filepath.Join(r.dir, "pods.json")) },
			want: []string{"could not list the SPIRE server pods of dev-cp"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newSpireRig(t)
			healthy(r)
			if tc.change != nil {
				tc.change(r)
			}
			out, code := r.run("dev-cp", "check_spire_servers")
			if strings.Contains(out, "SECRET-KEY") || strings.Contains(out, b64("SECRET-KEY-0")) {
				t.Fatalf("the check printed a key of the Secret:\n%s", out)
			}
			if len(tc.want) == 0 {
				if code != 0 {
					t.Fatalf("the check fails: exit %d\n%s", code, out)
				}
				return
			}
			if code == 0 {
				t.Fatalf("the check passes though %s", tc.name)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output %q lacks %q", out, w)
				}
			}
		})
	}
	t.Run("the Secret is read as JSON with only the certificate keys kept", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		healthy(r)
		if out, code := r.run("dev-cp", "check_spire_servers"); code != 0 {
			t.Fatalf("exit %d\n%s", code, out)
		}
		for _, line := range strings.Split(r.read("kubectl.log"), "\n") {
			if strings.Contains(line, "spire-upstream") && (strings.Contains(line, "jsonpath") || strings.Contains(line, "intermediate-key")) {
				t.Errorf("the check read the Secret with %q", line)
			}
		}
	})
}

// TestVerifySpireDatastore: with postgres, check_spire_datastore needs a Ready StatefulSet at its current revision, a Bound claim, the key
// password in Secret spire-datastore and no record of a rotation that stopped halfway. It reads the key names only. With SQLite it passes
// with no read.
func TestVerifySpireDatastore(t *testing.T) {
	t.Parallel()
	healthy := func(r *spireRig) {
		r.put("ds-sts.json", `{"status":{"readyReplicas":1,"currentRevision":"a","updateRevision":"a"}}`)
		r.put("ds-pvc.json", `{"status":{"phase":"Bound"}}`)
		r.put("ds-secret.json", `{"data":{"password":"U0VDUkVULVBX"}}`)
	}
	for _, tc := range []struct {
		name   string
		change func(r *spireRig)
		want   []string
	}{
		{name: "healthy"},
		{name: "not Ready", change: func(r *spireRig) {
			r.put("ds-sts.json", `{"status":{"readyReplicas":0,"currentRevision":"a","updateRevision":"a"}}`)
		},
			want: []string{"statefulset/spire-datastore of dev-cp is not Ready at its current revision"}},
		{name: "an old revision", change: func(r *spireRig) {
			r.put("ds-sts.json", `{"status":{"readyReplicas":1,"currentRevision":"a","updateRevision":"b"}}`)
		},
			want: []string{"not Ready at its current revision"}},
		{name: "a pending claim", change: func(r *spireRig) { r.put("ds-pvc.json", `{"status":{"phase":"Pending"}}`) },
			want: []string{"data-spire-datastore-0 is 'Pending', not Bound"}},
		{name: "no claim", change: func(r *spireRig) { _ = os.Remove(filepath.Join(r.dir, "ds-pvc.json")) },
			want: []string{"data-spire-datastore-0 is 'missing'"}},
		{name: "no password key", change: func(r *spireRig) { r.put("ds-secret.json", `{"data":{"other":"eA=="}}`) },
			want: []string{"holds no key password", "spire:rotate-datastore-password -- --init"}},
		{name: "no StatefulSet", change: func(r *spireRig) { _ = os.Remove(filepath.Join(r.dir, "ds-sts.json")) },
			want: []string{"StatefulSet spire-system/spire-datastore of dev-cp cannot be read"}},
		{name: "a rotation stopped halfway", change: func(r *spireRig) {
			if err := os.MkdirAll(filepath.Join(r.build, "gate"), 0o755); err != nil {
				t.Fatal(err)
			}
			r.put("build/gate/m13-rotation", "STARTED=x\nSTEP=altered\n")
		}, want: []string{"build/gate/m13-rotation exists", "mise run spire:rotate-datastore-password"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newSpireRig(t)
			healthy(r)
			if tc.change != nil {
				tc.change(r)
			}
			out, code := r.run("dev-cp", "check_spire_datastore")
			if strings.Contains(out, "U0VDUkVULVBX") || strings.Contains(out, "SECRET-PW") {
				t.Fatalf("the check printed the password:\n%s", out)
			}
			if len(tc.want) == 0 {
				if code != 0 {
					t.Fatalf("the check fails: exit %d\n%s", code, out)
				}
				return
			}
			if code == 0 {
				t.Fatalf("the check passes though %s", tc.name)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output %q lacks %q", out, w)
				}
			}
		})
	}
	t.Run("SQLite", func(t *testing.T) {
		t.Parallel()
		r := newSpireRig(t)
		if out, code := r.run("management", "check_spire_datastore"); code != 0 || r.read("kubectl.log") != "" {
			t.Fatalf("exit %d, output %q, calls %q; want a pass with no read", code, out, r.read("kubectl.log"))
		}
	})
}

// TestVerifyAttestGate: with a live cell, the server binds the loopback, trusts PROXY headers from 127.0.0.1/32 alone, Service spire-server
// sends 8081 to the port gate, and the container attest-gate of each server pod is Ready. With no live cell, the server binds 0.0.0.0 with
// no trusted CIDR and the Service targets grpc.
func TestVerifyAttestGate(t *testing.T) {
	t.Parallel()
	gate := func(ready bool) map[string]any {
		return map[string]any{"name": "attest-gate", "ready": ready, "restartCount": 0}
	}
	const gatedConf = "server {\n  bind_address = \"127.0.0.1\"\n  proxy_protocol_trusted_cidrs = [\"127.0.0.1/32\"]\n}\n"
	const openConf = "server {\n  bind_address = \"0.0.0.0\"\n}\n"
	gated := func(r *spireRig) {
		r.put("server.conf", gatedConf)
		r.put("service.json", `{"spec":{"ports":[{"name":"grpc","port":8081,"targetPort":"gate"}]}}`)
		r.put("pods.json", podList(t, spirePod("spire-server-0", true, false, gate(true)), spirePod("spire-server-1", true, false, gate(true))))
	}
	open := func(r *spireRig) {
		r.put("server.conf", openConf)
		r.put("service.json", `{"spec":{"ports":[{"name":"grpc","port":8081,"targetPort":"grpc"}]}}`)
	}
	noCell := []string{"STUB_KIND=management dev-cp"}
	for _, tc := range []struct {
		name   string
		setup  func(r *spireRig)
		change func(r *spireRig)
		env    []string
		want   []string
	}{
		{name: "gated", setup: gated},
		{name: "a gate not Ready", setup: gated, change: func(r *spireRig) {
			r.put("pods.json", podList(t, spirePod("spire-server-0", true, false, gate(true)), spirePod("spire-server-1", true, false, gate(false))))
		}, want: []string{"the container attest-gate of spire-server-1 is not Ready", "logs spire-server-1 -c attest-gate"}},
		{name: "a pod with no gate", setup: gated, change: func(r *spireRig) {
			r.put("pods.json", podList(t, spirePod("spire-server-0", true, false), spirePod("spire-server-1", true, false, gate(true))))
		}, want: []string{"pod spire-server-0 of dev-cp has no container attest-gate"}},
		{name: "a missing pod", setup: gated, change: func(r *spireRig) {
			r.put("pods.json", podList(t, spirePod("spire-server-0", true, false, gate(true))))
		}, want: []string{"pod spire-server-1 of dev-cp does not exist"}},
		{name: "an open bind with a live cell", setup: gated, change: func(r *spireRig) {
			r.put("server.conf", "server {\n  bind_address = \"0.0.0.0\"\n  proxy_protocol_trusted_cidrs = [\"127.0.0.1/32\"]\n}\n")
		}, want: []string{"does not bind 127.0.0.1"}},
		{name: "a second bind with a live cell", setup: gated, change: func(r *spireRig) {
			r.put("server.conf", "server {\n  bind_address = \"127.0.0.1\"\n  bind_address = \"0.0.0.0\"\n  proxy_protocol_trusted_cidrs = [\"127.0.0.1/32\"]\n}\n")
		}, want: []string{"does not bind 127.0.0.1"}},
		{name: "a second bind with no live cell", setup: open, env: noCell, change: func(r *spireRig) {
			r.put("server.conf", "server {\n  bind_address = \"0.0.0.0\"\n  bind_address = \"127.0.0.1\"\n}\n")
		}, want: []string{"does not bind 0.0.0.0"}},
		{name: "a wide trusted CIDR", setup: gated, change: func(r *spireRig) {
			r.put("server.conf", "server {\n  bind_address = \"127.0.0.1\"\n  proxy_protocol_trusted_cidrs = [\"0.0.0.0/0\"]\n}\n")
		}, want: []string{"does not trust PROXY headers from 127.0.0.1/32 alone"}},
		{name: "a Service that skips the gate", setup: gated, change: func(r *spireRig) {
			r.put("service.json", `{"spec":{"ports":[{"port":8081,"targetPort":"grpc"}]}}`)
		}, want: []string{"not its one port 8081 to the container port gate"}},
		{name: "a second Service port", setup: gated, change: func(r *spireRig) {
			r.put("service.json", `{"spec":{"ports":[{"port":8081,"targetPort":"gate"},{"port":8082,"targetPort":"grpc"}]}}`)
		}, want: []string{"not its one port 8081"}},
		{name: "open with no live cell", setup: open, env: noCell},
		{name: "trusted CIDRs with no live cell", setup: open, env: noCell, change: func(r *spireRig) {
			r.put("server.conf", "server {\n  bind_address = \"0.0.0.0\"\n  proxy_protocol_trusted_cidrs = [\"127.0.0.1/32\"]\n}\n")
		}, want: []string{"still trusts PROXY headers"}},
		{name: "a gated Service with no live cell", setup: open, env: noCell, change: func(r *spireRig) {
			r.put("service.json", `{"spec":{"ports":[{"port":8081,"targetPort":"gate"}]}}`)
		}, want: []string{"not port 8081 to grpc"}},
		{name: "kind does not answer", setup: gated, env: []string{"STUB_KIND_FAIL=1", "KIND_CLUSTERS_PAUSE=0"}, want: []string{"cluster"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newSpireRig(t)
			tc.setup(r)
			if tc.change != nil {
				tc.change(r)
			}
			out, code := r.run("dev-cp", "check_attest_gate", tc.env...)
			if len(tc.want) == 0 {
				if code != 0 {
					t.Fatalf("the check fails: exit %d\n%s", code, out)
				}
				return
			}
			if code == 0 {
				t.Fatalf("the check passes though %s:\n%s", tc.name, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output %q lacks %q", out, w)
				}
			}
		})
	}
}

// TestStatusSpireField: the dev-cp object of harness:status holds spire with the Ready servers, the datastore, the gate of each pod and
// the limited sources of each pod. A server, a datastore or a gate that is not Ready is a problem, and limitedSources only reports.
func TestStatusSpireField(t *testing.T) {
	t.Parallel()
	gate := func(ready bool) map[string]any {
		return map[string]any{"name": "attest-gate", "ready": ready, "restartCount": 0}
	}
	ban := map[string]any{"name": "agent-ban", "ready": true, "restartCount": 0}
	pods := func(p ...map[string]any) string { return "STUB_SPIRE_PODS=" + podList(t, p...) }
	limited := `STUB_LIMITED={"data":{"result":[{"metric":{"service_instance_id":"spire-server-0"},"value":[1,"0"]},{"metric":{"service_instance_id":"spire-server-1"},"value":[1,"2"]}]}}`
	t.Run("healthy", func(t *testing.T) {
		t.Parallel()
		byName, _, _, code := runStatus(t, pods(spirePod("spire-server-0", true, false, ban, gate(true)), spirePod("spire-server-1", true, false, ban, gate(true))), limited)
		dev := byName["dev-cp"]
		sp, _ := dev["spire"].(map[string]any)
		if sp == nil {
			t.Fatalf("dev-cp has no spire field: %v", dev)
		}
		if got := spireField(dev, "servers"); !jsonEqual(got, map[string]any{"ready": float64(2), "want": float64(2)}) {
			t.Errorf("servers %v, want 2 of 2", got)
		}
		if sp["datastore"] != true {
			t.Errorf("datastore %v, want true", sp["datastore"])
		}
		if !jsonEqual(sp["gate"], map[string]any{"spire-server-0": true, "spire-server-1": true}) {
			t.Errorf("gate %v, want each pod true", sp["gate"])
		}
		if !jsonEqual(sp["limitedSources"], map[string]any{"spire-server-0": float64(0), "spire-server-1": float64(2)}) {
			t.Errorf("limitedSources %v, want 0 and 2", sp["limitedSources"])
		}
		if code != 0 || dev["ok"] != true {
			t.Errorf("exit %d, problems %q; limited sources are no problem", code, problemsOf(dev))
		}
		if _, has := byName["management"]["spire"]; has {
			t.Error("the management object has a spire field")
		}
	})
	for _, tc := range []struct {
		name string
		env  []string
		want []string
		gate any
	}{
		{name: "a server not Ready", env: []string{pods(spirePod("spire-server-0", true, false, ban, gate(true)), spirePod("spire-server-1", false, false, ban, gate(true)))},
			want: []string{"1 of 2 SPIRE servers of dev-cp are Ready"}},
		{name: "the datastore not Ready", env: []string{pods(spirePod("spire-server-0", true, false, ban, gate(true)), spirePod("spire-server-1", true, false, ban, gate(true))),
			`STUB_DATASTORE_POD={"metadata":{"name":"spire-datastore-0"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}`},
			want: []string{"the datastore spire-datastore-0 of dev-cp is not Ready"}},
		{name: "a gate not Ready", env: []string{pods(spirePod("spire-server-0", true, false, ban, gate(false)), spirePod("spire-server-1", true, false, ban))},
			want: []string{"the container attest-gate of spire-server-0 in dev-cp is not Ready"}, gate: map[string]any{"spire-server-0": false, "spire-server-1": nil}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			byName, _, _, code := runStatus(t, tc.env...)
			dev := byName["dev-cp"]
			if code != 1 || dev["ok"] != false {
				t.Errorf("exit %d, ok %v, want exit 1 and a failed dev-cp object", code, dev["ok"])
			}
			for _, w := range tc.want {
				if !strings.Contains(problemsOf(dev), w) {
					t.Errorf("problems %q lack %q", problemsOf(dev), w)
				}
			}
			if tc.gate != nil {
				if got := spireField(dev, "gate"); !jsonEqual(got, tc.gate) {
					t.Errorf("gate %v, want %v", got, tc.gate)
				}
			}
		})
	}
}

// spireField reads the field spire.<name> of a status object.
func spireField(o map[string]any, name string) any {
	sp, _ := o["spire"].(map[string]any)
	return sp[name]
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}
