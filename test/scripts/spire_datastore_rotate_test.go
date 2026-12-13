package scripts

import (
	"bytes"
	"encoding/base64"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// dsOldPassword is the password that the role, the Secret and both server pods hold before a rotation.
const dsOldPassword = "OldPassw0rdOfTheDatastoreRole123"

// dsKubectl plays spire-system of dev-cp for spire-datastore-rotate.sh. It logs the arguments of each call in argv.log and keeps its state
// in STUB_STATE, outside the build root:
//   - db-pw: the password of the role spire. secret-pw: the password of Secret spire-datastore (absent: no Secret).
//   - pw-<pod>: the password that the server pod read from the Secret at its start. uid-<pod>, pending-<pod>: its UID and the reads
//     until a restarted pod is Ready.
//   - altered-at: the time of the ALTER ROLE.
//
// A server pod is Ready when its password signs in. A pod that started with another password than the role holds is Ready only while
// it keeps the pool it opened before the ALTER: SPIRE closes an idle connection after 30 s, and STUB_IDLE_CLOSE (seconds, default 30)
// stands for that time. The sign-in reads the host of -h in the shell script that it runs, where "$1" is the last argument. A sign-in to
// the socket, 127.0.0.1 or ::1 needs no password, as the trust lines of pg_hba.conf of the image
// allow, and a sign-in to the pod address checks it. STUB_UNREADY names a server pod that is not Ready before its restart, and STUB_DS_UNREADY makes spire-datastore-0
// not Ready, and STUB_NEVER_READY names a server pod whose new pod never gets Ready. STUB_ALTER_FAIL and STUB_PATCH_FAIL fail the ALTER
// or the patch, and echo the statement or the body on standard error as psql and kubectl do. attempt-pw holds the password of the last
// ALTER or patch. STUB_ES sets ExternalSecret spire-datastore: absent (default), nocrd, unsynced, synced, warn (synced, with a warning on standard error) or denied (a read error that is no absent CRD). The ALTER and the sign-in read the statement or the password on standard input. The events log holds the ordered steps.
const dsKubectl = `#!/usr/bin/env bash
d="$STUB_STATE"
jq() { "$STUB_JQ" "$@"; }
printf '%s\n' "$*" >>"$d/argv.log"
ev() { echo "$*" >>"$d/events"; }
rec() { if [[ -e "$STUB_RECORD" ]]; then echo yes; else echo no; fi; }
pod_of() { printf '%s\n' "$*" | grep -o 'spire-server-[0-9]' | head -n 1; }
pod_json() {
  printf '{"metadata":{"name":"%s","uid":"%s"},"status":{"conditions":[{"type":"Ready","status":"%s"}]}}\n' "$1" "$2" "$3"
}
server_ready() {
  local p="$1" n
  n="$(cat "$d/pending-$p" 2>/dev/null || echo 0)"
  if ((n > 0)); then echo $((n - 1)) >"$d/pending-$p"; return 1; fi
  [[ ! -e "$d/restarted-$p" && " ${STUB_UNREADY:-} " == *" $p "* ]] && return 1
  [[ "$(cat "$d/pw-$p")" == "$(cat "$d/db-pw")" ]] && return 0
  [[ -e "$d/restarted-$p" ]] && return 1
  [[ -e "$d/altered-at" ]] || return 0
  (( $(date +%s) - $(cat "$d/altered-at") < ${STUB_IDLE_CLOSE:-30} ))
}
case " $* " in
  *" get pod spire-datastore-0 -o json "*)
    if [[ -n "${STUB_DS_UNREADY:-}" ]]; then pod_json spire-datastore-0 ds False; else pod_json spire-datastore-0 ds True; fi ;;
  *" get pod spire-datastore-0 -o jsonpath={.status.podIP} "*) echo 10.244.0.9 ;;
  *" get secret spire-datastore -o json "*)
    [[ -f "$d/secret-pw" ]] || { echo 'Error from server (NotFound): secrets "spire-datastore" not found' >&2; exit 1; }
    jq -Rn --rawfile pw "$d/secret-pw" '{metadata: {name: "spire-datastore"}, data: {password: ($pw | @base64)}}' ;;
  *" exec -i spire-datastore-0 -c postgres -- sh -c "*)
    IFS= read -r pw
    script="" prev=""
    for a in "$@"; do [[ "$prev" != -c ]] || script="$a"; prev="$a"; done
    host="$(printf '%s\n' "$script" | sed -n 's/.* -h \([^ ]*\) .*/\1/p')"
    [[ "$host" != '"$1"' ]] || host="${*: -1}"
    case "$host" in
      /var/run/postgresql | 127.0.0.1 | ::1) ev "signin ok trust"; echo 1; exit 0 ;;
    esac
    if [[ "$pw" == "$(cat "$d/db-pw")" ]]; then ev "signin ok"; echo 1; exit 0; fi
    ev "signin refused"
    echo 'psql: error: connection to server at "10.244.0.9", port 5432 failed: FATAL:  password authentication failed for user "spire"' >&2
    exit 2 ;;
  *" exec -i spire-datastore-0 -c postgres -- psql "*)
    [[ " $* " == *" -h /var/run/postgresql "* ]] || { echo "the ALTER does not use the socket" >&2; exit 1; }
    sql="$(cat)"
    logging=on
    [[ "$sql" == "SET log_statement = 'none';"* && "$sql" == *"SET log_min_error_statement = 'panic';"* ]] && logging=off
    new="$(printf '%s\n' "$sql" | sed -n "s/^ALTER ROLE spire PASSWORD '\(.*\)';$/\1/p")"
    [[ -n "$new" ]] || { echo "ERROR: syntax error" >&2; exit 3; }
    printf '%s' "$new" >"$d/attempt-pw"
    if [[ -n "${STUB_ALTER_FAIL:-}" ]]; then
      printf 'ERROR:  syntax error at or near "PASSWORD"\nLINE 1: %s\n' "$sql" >&2
      exit 3
    fi
    printf '%s' "$new" >"$d/db-pw"
    date +%s >"$d/altered-at"
    ev "alter logging=$logging record=$(rec)" ;;
  *" patch secret spire-datastore "*)
    [[ -f "$d/secret-pw" ]] || exit 1
    if [[ -n "${STUB_PATCH_FAIL:-}" ]]; then
      body="$(cat)"
      printf 'error: unable to parse "%s": yaml: line 1: did not find expected key\n' "$body" >&2
      printf '%s' "$body" | jq -j '.data.password | @base64d' >"$d/attempt-pw"
      exit 1
    fi
    jq -j '.data.password | @base64d' >"$d/secret-pw"
    ev "patch record=$(rec)" ;;
  *" get externalsecret spire-datastore --ignore-not-found -o json "*)
    case "${STUB_ES:-absent}" in
      absent) ;;
      nocrd) echo 'error: the server doesn'"'"'t have a resource type "externalsecret"' >&2; exit 1 ;;
      unsynced) echo '{"metadata":{"name":"spire-datastore"},"status":{"conditions":[{"type":"Ready","status":"False"}]}}' ;;
      synced) echo '{"metadata":{"name":"spire-datastore"},"status":{"syncedResourceVersion":"1-abc"}}' ;;
      warn) echo 'Warning: a deprecated field' >&2; echo '{"metadata":{"name":"spire-datastore"},"status":{"syncedResourceVersion":"1-abc"}}' ;;
      denied) echo 'Error from server (Forbidden): externalsecrets.external-secrets.io "spire-datastore" is forbidden' >&2; exit 1 ;;
    esac ;;
  *" create -f - "*)
    jq -j 'select(.metadata.name == "spire-datastore") | .data.password | @base64d' >"$d/secret-pw"
    ev "create" ;;
  *" get pod spire-server-"[0-9]" -o jsonpath={.metadata.uid} "*) p="$(pod_of "$@")"; cat "$d/uid-$p" ;;
  *" delete pod spire-server-"[0-9]" "*)
    p="$(pod_of "$@")"
    match=no; [[ "$(cat "$d/secret-pw")" == "$(cat "$d/db-pw")" ]] && match=yes
    ev "delete $p secret-matches-role=$match"
    echo "new-$p" >"$d/uid-$p"
    cp "$d/secret-pw" "$d/pw-$p"
    touch "$d/restarted-$p"
    if [[ "${STUB_NEVER_READY:-}" == "$p" ]]; then echo 1000000 >"$d/pending-$p"; else echo 1 >"$d/pending-$p"; fi ;;
  *" get pod spire-server-"[0-9]" -o json "*)
    p="$(pod_of "$@")"
    if server_ready "$p"; then
      [[ ! -e "$d/restarted-$p" || -e "$d/seen-ready-$p" ]] || { touch "$d/seen-ready-$p"; ev "ready $p"; }
      pod_json "$p" "$(cat "$d/uid-$p")" True
    else
      pod_json "$p" "$(cat "$d/uid-$p")" False
    fi ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// dsJq logs the arguments of each jq call in jq-argv.log and runs the real jq.
const dsJq = `#!/usr/bin/env bash
printf '%s\n' "$*" >>"$STUB_STATE/jq-argv.log"
exec "$STUB_JQ" "$@"
`

type dsRig struct {
	t      *testing.T
	dir    string
	bin    string
	state  string
	build  string
	realJq string
}

func newDsRig(t *testing.T) *dsRig {
	t.Helper()
	testtool.Need(t, "jq", "bash")
	realJq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatal(err)
	}
	r := &dsRig{t: t, dir: t.TempDir()}
	r.bin, r.state, r.build = filepath.Join(r.dir, "bin"), filepath.Join(r.dir, "state"), filepath.Join(r.dir, "build")
	for _, d := range []string{r.bin, r.state, r.build} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"kubectl": dsKubectl, "jq": dsJq, "kind": stubKind, "docker": stubDocker} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.realJq = realJq
	for name, body := range map[string]string{"db-pw": dsOldPassword, "secret-pw": dsOldPassword,
		"pw-spire-server-0": dsOldPassword, "pw-spire-server-1": dsOldPassword, "uid-spire-server-0": "old-0", "uid-spire-server-1": "old-1"} {
		r.put(name, body)
	}
	return r
}

func (r *dsRig) put(name, body string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.state, name), []byte(body), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *dsRig) get(name string) string {
	b, _ := os.ReadFile(filepath.Join(r.state, name))
	return string(b)
}

func (r *dsRig) record() string { return filepath.Join(r.build, "gate", "m13-rotation") }

// run runs spire-datastore-rotate.sh for dev-cp with args, and returns standard output, standard error and the exit status.
func (r *dsRig) run(env []string, args ...string) (string, string, int) {
	r.t.Helper()
	script, err := filepath.Abs("../../scripts/spire-datastore-rotate.sh")
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command(script, args...)
	cmd.Env = append([]string{"PATH=" + r.bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "CELL=dev-cp",
		"POC_BUILD_ROOT=" + r.build, "STUB_STATE=" + r.state, "STUB_JQ=" + r.realJq, "STUB_RECORD=" + r.record(),
		"SPIRE_POLL=0.01", "SPIRE_RESTART_WAIT=5"}, env...)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	code := 0
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	return out.String(), errBuf.String(), code
}

func (r *dsRig) events() []string {
	s := strings.TrimSpace(r.get("events"))
	if s == "" {
		return nil
	}
	return strings.Split(s, "\n")
}

// TestRotateDatastorePasswordOrder: the rotation writes the record, alters the role over the socket with statement logging off, patches
// the Secret, restarts spire-server-0 and waits until it is Ready, restarts spire-server-1 at once, checks that the old password fails,
// and removes the record. SPIRE closes idle connections after 30 s, so spire-server-1 loses its pool while spire-server-0 restarts, and
// only its own restart with the new password brings it back.
func TestRotateDatastorePasswordOrder(t *testing.T) {
	t.Parallel()
	want := []string{"signin ok", "alter logging=off record=yes", "patch record=yes", "delete spire-server-0 secret-matches-role=yes", "ready spire-server-0",
		"delete spire-server-1 secret-matches-role=yes", "ready spire-server-1", "signin ok", "signin refused"}
	for _, idle := range []string{"30", "0"} {
		t.Run("idle close after "+idle+"s", func(t *testing.T) {
			t.Parallel()
			r := newDsRig(t)
			out, errOut, code := r.run([]string{"STUB_IDLE_CLOSE=" + idle})
			if code != 0 {
				t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errOut)
			}
			if got := r.events(); !slices.Equal(got, want) {
				t.Fatalf("events %q, want %q", got, want)
			}
			newPw := r.get("db-pw")
			if !regexp.MustCompile(`^[A-Za-z0-9]{32}$`).MatchString(newPw) || newPw == dsOldPassword {
				t.Fatalf("the role holds a password of %d characters that is not new and random", len(newPw))
			}
			for _, name := range []string{"secret-pw", "pw-spire-server-0", "pw-spire-server-1"} {
				if r.get(name) != newPw {
					t.Errorf("%s does not hold the new password of the role", name)
				}
			}
			if _, err := os.Stat(r.record()); err == nil {
				t.Error("build/gate/m13-rotation stays after a rotation that ended")
			}
			res := oneJSON(t, out)
			if res["rotated"] != true || !jsonEqual(res["restarted"], []any{"spire-server-0", "spire-server-1"}) {
				t.Errorf("result %v, want rotated and both servers restarted", res)
			}
			if !strings.Contains(errOut, "==> the old password no longer signs in over the address of spire-datastore-0\n") {
				t.Errorf("stderr %q has no line that the old password was refused", errOut)
			}
		})
	}
	t.Run("a run that stopped after the ALTER is repaired by the same command", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		if _, _, code := r.run([]string{"STUB_ALTER_FAIL=1"}); code == 0 {
			t.Fatal("the rotation passed though the ALTER failed")
		}
		if _, err := os.Stat(r.record()); err != nil {
			t.Fatal("a failed ALTER removed build/gate/m13-rotation")
		}
		if r.get("secret-pw") != dsOldPassword || slices.ContainsFunc(r.events(), func(e string) bool { return strings.HasPrefix(e, "delete ") }) {
			t.Fatal("a failed ALTER went on to the Secret or the servers")
		}
		// The role took a password that the Secret does not hold, and the servers lost their pools.
		r.put("db-pw", "HalfwayPasswordThatNoOneKnows000")
		out, errOut, code := r.run([]string{"STUB_IDLE_CLOSE=0"})
		if code != 0 {
			t.Fatalf("the repair failed: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		if !strings.Contains(errOut, "an earlier rotation stopped halfway, so this run repairs it") {
			t.Errorf("stderr %q does not name the repair", errOut)
		}
		if r.get("secret-pw") != r.get("db-pw") || r.get("pw-spire-server-1") != r.get("db-pw") {
			t.Error("the repair did not bring the Secret and the servers to the password of the role")
		}
		if _, err := os.Stat(r.record()); err == nil {
			t.Error("the record stays after the repair")
		}
	})
	t.Run("--check", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		out, _, code := r.run(nil, "--check")
		if res := oneJSON(t, out); code != 0 || res["ok"] != true || res["secretSignsIn"] != true || res["rotationPending"] != false {
			t.Fatalf("exit %d, result %v, want ok", code, res)
		}
		if slices.ContainsFunc(r.events(), func(e string) bool { return !strings.HasPrefix(e, "signin") }) {
			t.Fatalf("--check changed something: %q", r.events())
		}
		r.put("db-pw", "AnotherPasswordOfTheRole00000000")
		out, _, code = r.run(nil, "--check")
		if res := oneJSON(t, out); code != 1 || res["secretSignsIn"] != false || res["ok"] != false {
			t.Fatalf("exit %d, result %v, want a failed check", code, res)
		}
	})
	t.Run("--init", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		if err := os.Remove(filepath.Join(r.state, "secret-pw")); err != nil {
			t.Fatal(err)
		}
		out, errOut, code := r.run(nil, "--init")
		if res := oneJSON(t, out); code != 0 || res["created"] != true {
			t.Fatalf("exit %d, result %s, stderr %s", code, out, errOut)
		}
		if pw := r.get("secret-pw"); !regexp.MustCompile(`^[A-Za-z0-9]{32}$`).MatchString(pw) {
			t.Fatalf("--init made a password of %d characters", len(pw))
		}
		before := r.get("secret-pw")
		out, _, code = r.run(nil, "--init")
		if res := oneJSON(t, out); code != 0 || res["created"] != false || r.get("secret-pw") != before {
			t.Fatalf("a second --init changed the Secret: exit %d, %s", code, out)
		}
	})
	for _, tc := range []struct {
		es     string
		create bool
	}{{"unsynced", false}, {"synced", true}, {"nocrd", true}, {"warn", true}, {"denied", false}} {
		t.Run("--init with ExternalSecret "+tc.es, func(t *testing.T) {
			t.Parallel()
			r := newDsRig(t)
			if err := os.Remove(filepath.Join(r.state, "secret-pw")); err != nil {
				t.Fatal(err)
			}
			out, _, code := r.run([]string{"STUB_ES=" + tc.es}, "--init")
			_, statErr := os.Stat(filepath.Join(r.state, "secret-pw"))
			if tc.create {
				if code != 0 || statErr != nil {
					t.Fatalf("exit %d, stdout %q, want a new Secret", code, out)
				}
				return
			}
			want := "ExternalSecret spire-system/spire-datastore exists and has not synced"
			if tc.es == "denied" {
				want = "could not read ExternalSecret spire-system/spire-datastore, so nothing changed"
			}
			if code == 0 || statErr == nil || !strings.Contains(out, want) {
				t.Fatalf("exit %d, stdout %q, Secret made %v; want a refusal that says %q", code, out, statErr == nil, want)
			}
		})
	}
}

// TestRotateDatastorePasswordRefusesUnready: a server pod or the datastore that is not Ready stops the rotation before the record and any
// change. A record of a run that stopped halfway lets the run go on with a server down, because that run took the server down.
func TestRotateDatastorePasswordRefusesUnready(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		env  []string
		want string
	}{
		{name: "spire-server-1", env: []string{"STUB_UNREADY=spire-server-1"}, want: "the SPIRE server spire-server-1 of dev-cp is not Ready"},
		{name: "spire-server-0", env: []string{"STUB_UNREADY=spire-server-0"}, want: "the SPIRE server spire-server-0 of dev-cp is not Ready"},
		{name: "the datastore", env: []string{"STUB_DS_UNREADY=1"}, want: "spire-datastore-0 of dev-cp is not Ready, so nothing changed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newDsRig(t)
			out, _, code := r.run(tc.env)
			if code == 0 || !strings.Contains(out, tc.want) {
				t.Fatalf("exit %d, stdout %q, want a refusal with %q", code, out, tc.want)
			}
			if ev := r.events(); slices.ContainsFunc(ev, func(e string) bool { return !strings.HasPrefix(e, "signin ") }) {
				t.Errorf("the refused run changed something: %q", ev)
			}
			if _, err := os.Stat(r.record()); err == nil {
				t.Error("the refused run wrote build/gate/m13-rotation")
			}
			if r.get("db-pw") != dsOldPassword || r.get("secret-pw") != dsOldPassword {
				t.Error("the refused run changed a password")
			}
		})
	}
	noChange := func(t *testing.T, r *dsRig, recordWant bool) {
		t.Helper()
		for _, e := range r.events() {
			if !strings.HasPrefix(e, "signin ") {
				t.Errorf("the refused run changed something: %q", r.events())
				break
			}
		}
		if _, err := os.Stat(r.record()); (err == nil) != recordWant {
			t.Errorf("record present %v, want %v", err == nil, recordWant)
		}
		if r.get("db-pw") != dsOldPassword {
			t.Error("the refused run changed the password of the role")
		}
	}
	writeRecord := func(t *testing.T, r *dsRig, step string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(r.record()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.record(), []byte("STARTED=2026-12-12T00:00:00Z\nSTEP="+step+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, step := range []string{"", "altered"} {
		label := step
		if label == "" {
			label = "none"
		}
		t.Run("no Secret, record "+label, func(t *testing.T) {
			t.Parallel()
			r := newDsRig(t)
			if step != "" {
				writeRecord(t, r, step)
			}
			if err := os.Remove(filepath.Join(r.state, "secret-pw")); err != nil {
				t.Fatal(err)
			}
			out, _, code := r.run(nil)
			if code == 0 || !strings.Contains(out, "Secret spire-system/spire-datastore does not exist, so nothing changed") ||
				!strings.Contains(out, "mise run spire:rotate-datastore-password -- --init") {
				t.Fatalf("exit %d, stdout %q, want a refusal that names --init", code, out)
			}
			noChange(t, r, step != "")
		})
	}
	t.Run("a record at the step start with a password that signs in checks the servers", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		writeRecord(t, r, "start")
		out, errOut, code := r.run([]string{"STUB_UNREADY=spire-server-1"})
		if code == 0 || !strings.Contains(out, "the SPIRE server spire-server-1 of dev-cp is not Ready") {
			t.Fatalf("exit %d, stdout %q, stderr %q, want a refusal for spire-server-1", code, out, errOut)
		}
		if !strings.Contains(errOut, "stopped before the role changed, so this run checks the servers") {
			t.Errorf("stderr %q does not say why the servers are checked", errOut)
		}
		noChange(t, r, true)
	})
	t.Run("a record at the step start with a password that no longer signs in repairs", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		writeRecord(t, r, "start")
		r.put("db-pw", "HalfwayPasswordThatNoOneKnows000")
		out, errOut, code := r.run([]string{"STUB_UNREADY=spire-server-1", "STUB_IDLE_CLOSE=0"})
		if code != 0 || !strings.Contains(errOut, "so this run repairs it") {
			t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
	})
	t.Run("no record and a Secret password that no longer signs in repairs with servers not Ready", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		r.put("db-pw", "RoleHoldsAnotherPassword0000000000")
		out, errOut, code := r.run([]string{"STUB_UNREADY=spire-server-0", "STUB_IDLE_CLOSE=0"})
		if code != 0 || !strings.Contains(errOut, "hold different passwords and no rotation record exists, so this run repairs it") {
			t.Fatalf("exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
		if r.get("db-pw") != r.get("secret-pw") || r.get("db-pw") == dsOldPassword {
			t.Error("the rotation did not leave the role and the Secret with one new password")
		}
	})
	t.Run("a repair runs with a server down", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		if err := os.MkdirAll(filepath.Dir(r.record()), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(r.record(), []byte("STARTED=2026-12-12T00:00:00Z\nSTEP=altered\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		out, errOut, code := r.run([]string{"STUB_UNREADY=spire-server-1"})
		if code != 0 {
			t.Fatalf("the repair failed: exit %d\nstdout %s\nstderr %s", code, out, errOut)
		}
	})
	t.Run("a restart that never gets Ready stops the roll and keeps the record", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		out, _, code := r.run([]string{"SPIRE_RESTART_WAIT=1", "STUB_NEVER_READY=spire-server-0"})
		if code == 0 || !strings.Contains(out, "the restart of spire-server-0 failed") || !strings.Contains(out, "mise run spire:rotate-datastore-password") {
			t.Fatalf("exit %d, stdout %q, want a failure that names spire-server-0 and the repair", code, out)
		}
		if slices.Contains(r.events(), "delete spire-server-1 secret-matches-role=yes") {
			t.Error("spire-server-1 restarted while spire-server-0 was not Ready")
		}
		if _, err := os.Stat(r.record()); err != nil {
			t.Error("the record went though the rotation did not end")
		}
	})
}

// TestRotateDatastorePasswordKeepsSecretInPipes: the script text moves each password through a shell variable, a builtin and a pipe only,
// and a run against a fake kubectl and jq that record their arguments shows no password in any argument list, in the output, in the
// error output or in any file of the build root.
func TestRotateDatastorePasswordKeepsSecretInPipes(t *testing.T) {
	t.Parallel()
	t.Run("the script text", func(t *testing.T) {
		t.Parallel()
		b, err := os.ReadFile("../../scripts/spire-datastore-rotate.sh")
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(string(b), "\n")
		forbidden := regexp.MustCompile(`<<<|<<-?\s*['"]?[A-Za-z_]|\bmktemp\b|\bset\s+-[a-wyz]*x|\bset\s+-o\s+xtrace|\btee\b|\bexport\s+\w*pw`)
		uses := regexp.MustCompile(`\$\{?(old_pw|new_pw)\b`)
		allowed := []*regexp.Regexp{
			// printf is a builtin, so the value reaches no argument list. Its output goes into a pipe.
			regexp.MustCompile(`^\s*(if\s+)?printf\s+('[^']*'|"[^"]*")\s+"\$(old_pw|new_pw)"\s*(\||\\$)`),
			regexp.MustCompile(`^\s*(if\s+)?\[\[\s+"\$(new_pw|old_pw)"\s+=~\s+`),
			regexp.MustCompile(`^\s*(if\s+)?\[\[\s+-n\s+"\$(new_pw|old_pw)"\s+\]\]`),
		}
		for i, line := range lines {
			code := line
			if j := strings.Index(code, "#"); j >= 0 && !strings.Contains(code[:j], "'") && !strings.Contains(code[:j], `"`) {
				code = code[:j]
			}
			if forbidden.MatchString(code) {
				t.Errorf("line %d holds a here-string, a heredoc, mktemp, tee, an export or set -x: %s", i+1, line)
			}
			if !uses.MatchString(code) {
				continue
			}
			ok := slices.ContainsFunc(allowed, func(re *regexp.Regexp) bool { return re.MatchString(code) })
			if !ok {
				t.Errorf("line %d uses a password outside a printf into a pipe or a test: %s", i+1, line)
				continue
			}
			if strings.HasSuffix(strings.TrimSpace(code), `\`) && (i+1 >= len(lines) || !strings.HasPrefix(strings.TrimSpace(lines[i+1]), "|")) {
				t.Errorf("line %d continues into a line that is no pipe: %s", i+1, lines[i+1])
			}
		}
		for _, name := range []string{"old_pw", "new_pw"} {
			if !regexp.MustCompile(`(?m)^\s*unset\b.*\b` + name + `\b`).Match(b) {
				t.Errorf("the script does not unset %s", name)
			}
		}
		if !strings.Contains(string(b), `jq -er '.data.password // empty | @base64d'`) {
			t.Error("the script does not read the password through jq from the JSON of the Secret")
		}
	})
	t.Run("a run", func(t *testing.T) {
		t.Parallel()
		r := newDsRig(t)
		var outputs []string
		for _, args := range [][]string{{"--check"}, nil, {"--check"}} {
			out, errOut, code := r.run(nil, args...)
			if code != 0 {
				t.Fatalf("%v: exit %d\nstdout %s\nstderr %s", args, code, out, errOut)
			}
			outputs = append(outputs, out, errOut)
		}
		newPw := r.get("db-pw")
		if newPw == dsOldPassword || newPw == "" {
			t.Fatal("the rotation did not change the password")
		}
		if err := os.Remove(filepath.Join(r.state, "secret-pw")); err != nil {
			t.Fatal(err)
		}
		out, errOut, code := r.run(nil, "--init")
		if code != 0 {
			t.Fatalf("--init: exit %d\n%s\n%s", code, out, errOut)
		}
		outputs = append(outputs, out, errOut)
		initPw := r.get("secret-pw")
		secrets := map[string]string{"the old password": dsOldPassword, "the new password": newPw, "the password of --init": initPw}
		for name, pw := range map[string]string{"the old password": dsOldPassword, "the new password": newPw, "the password of --init": initPw} {
			secrets[name+" in base64"] = base64.StdEncoding.EncodeToString([]byte(pw))
		}
		sources := map[string]string{"kubectl arguments": r.get("argv.log"), "jq arguments": r.get("jq-argv.log")}
		for i, o := range outputs {
			sources["output "+string(rune('a'+i))] = o
		}
		if sources["kubectl arguments"] == "" || sources["jq arguments"] == "" {
			t.Fatal("the fakes recorded no arguments")
		}
		for what, text := range sources {
			for name, pw := range secrets {
				if strings.Contains(text, pw) {
					t.Errorf("%s hold %s", what, name)
				}
			}
		}
		// The failure paths of the ALTER and the patch, whose fakes echo the statement and the body on standard error.
		for _, env := range []string{"STUB_ALTER_FAIL=1", "STUB_PATCH_FAIL=1"} {
			f := newDsRig(t)
			out, errOut, code := f.run([]string{env})
			if code == 0 {
				t.Fatalf("%s: the rotation passed", env)
			}
			attempt := f.get("attempt-pw")
			if attempt == "" {
				t.Fatalf("%s: the fake saw no password", env)
			}
			for what, text := range map[string]string{"stdout": out, "stderr": errOut, "kubectl arguments": f.get("argv.log"), "jq arguments": f.get("jq-argv.log")} {
				for _, pw := range []string{attempt, base64.StdEncoding.EncodeToString([]byte(attempt)), dsOldPassword} {
					if strings.Contains(text, pw) {
						t.Errorf("%s: %s hold a password", env, what)
					}
				}
			}
			if b, err := os.ReadFile(f.record()); err != nil || strings.Contains(string(b), attempt) {
				t.Errorf("%s: the record is missing or holds the password", env)
			}
		}
		err := filepath.WalkDir(r.build, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for name, pw := range secrets {
				if bytes.Contains(b, []byte(pw)) {
					t.Errorf("%s holds %s", p, name)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	})
}
