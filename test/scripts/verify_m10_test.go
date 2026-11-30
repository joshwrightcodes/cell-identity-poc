package scripts

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

// approvalKubectl answers the reads of check_approvers_pin and check_root_guard with the files of stub/: pin and held (the key directory.json
// of ConfigMap approvers-pin and of ConfigMap approval-state) and guard (the annotation cell.poc.internal/root-guard of ConfigMap bundle-state).
// A file that is absent gives an absent ConfigMap, and stub/read-fail makes each read fail.
const approvalKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
d="$STUB_DIR"
[[ ! -e "$d/read-fail" ]] || { echo "error: the connection to the server was refused" >&2; exit 1; }
case " $* " in
  *" -n cell-identity-system get configmap approvers-pin "*) cat "$d/pin" 2>/dev/null; exit 0 ;;
  *" -n cell-ops-system get configmap approval-state "*) cat "$d/held" 2>/dev/null; exit 0 ;;
  *" get configmap bundle-state "*) cat "$d/guard" 2>/dev/null; exit 0 ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// directoryEnvelope is an approver directory envelope for the env at the version, as the render pins it.
func directoryEnvelope(env string, epoch, counter int) string {
	payload, _ := json.Marshal(map[string]any{"env": env, "version": map[string]any{"epoch": epoch, "counter": counter}, "previousSHA256": "",
		"approvers": []any{map[string]any{"id": "approver-a", "roles": []string{"platform"}, "publicKey": "x"}}})
	b, _ := json.Marshal(map[string]any{"payloadType": "application/vnd.poc.approver-directory+json", "payload": base64.StdEncoding.EncodeToString(payload), "signatures": []any{}})
	return string(b)
}

// verifyM10 runs one function of scripts/verify-lib.sh for the cell dev-cell-1 with the stubs of the rig, and returns its output and status.
func verifyM10(r *m9Rig, fn string) (string, int) {
	r.t.Helper()
	r.write("bin/kubectl", approvalKubectl)
	out, errOut, code := r.lib("dev-cell-1", nil, `source "$ROOT/scripts/verify-lib.sh"; set +e; `+fn)
	return out + errOut, code
}

// TestVerifyApproversPin: check_approvers_pin passes when the pin of a cell parses, names the env of the harness and has a version at or below
// the version that celld holds. It fails with the repair command for a pin that does not parse, another env, a version above the held one, and a
// pin that is absent while celld holds a directory. No pin and no held directory pass, because the owner has not made the directory yet.
func TestVerifyApproversPin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name      string
		pin, held string // the files of the stub; empty: absent
		files     []string
		want      []string // empty: the check passes
	}{
		{name: "the pin equals the held directory", pin: directoryEnvelope("dev", 1, 1), held: directoryEnvelope("dev", 1, 1)},
		{name: "the held directory is newer", pin: directoryEnvelope("dev", 1, 1), held: directoryEnvelope("dev", 1, 4)},
		{name: "the held directory is in the next epoch", pin: directoryEnvelope("dev", 1, 9), held: directoryEnvelope("dev", 2, 1)},
		{name: "a pin and no held directory yet", pin: directoryEnvelope("dev", 1, 1)},
		{name: "no pin and no held directory"},
		{name: "no pin while celld holds a directory", held: directoryEnvelope("dev", 1, 1),
			want: []string{"approvers-pin of dev-cell-1 is absent", "CELL=dev-cell-1 mise run cell:up"}},
		{name: "a pin that is no JSON", pin: "not json", held: directoryEnvelope("dev", 1, 1),
			want: []string{"holds no approver directory envelope that parses", "mise run approvers -- show"}},
		{name: "a pin with another payload type", pin: `{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[]}`,
			want: []string{"holds no approver directory envelope that parses"}},
		{name: "a pin with no version", pin: `{"payloadType":"application/vnd.poc.approver-directory+json","payload":"` + base64.StdEncoding.EncodeToString([]byte(`{"env":"dev"}`)) + `","signatures":[]}`,
			want: []string{"holds no approver directory envelope that parses"}},
		{name: "a pin that names another env", pin: directoryEnvelope("prod", 1, 1), held: directoryEnvelope("dev", 1, 1),
			want: []string{"names the env prod", "runs the env dev", "CELL=dev-cell-1 mise run cell:up"}},
		{name: "a pin above the held version", pin: directoryEnvelope("dev", 1, 3), held: directoryEnvelope("dev", 1, 2),
			want: []string{"version 1.3", "above version 1.2", "approvers_refused", "mise run harness:status"}},
		{name: "a pin in a later epoch", pin: directoryEnvelope("dev", 2, 1), held: directoryEnvelope("dev", 1, 9),
			want: []string{"version 2.1", "above version 1.9"}},
		{name: "a held directory that does not parse", pin: directoryEnvelope("dev", 1, 1), held: "{",
			want: []string{"approval-state of dev-cell-1 holds no approver directory envelope that parses", "delete configmap approval-state",
				"scripts/harness-replicas.sh dev-cell-1 cell-identity-system deployment/celld 0", "wait --for=delete pod", "scripts/harness-replicas.sh dev-cell-1 cell-identity-system deployment/celld 1"}},
		{name: "a read that fails", pin: directoryEnvelope("dev", 1, 1), files: []string{"read-fail"},
			want: []string{"could not read ConfigMap approvers-pin", "mise run harness:status"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newM9Rig(t)
			if tc.pin != "" {
				r.state("pin", tc.pin)
			}
			if tc.held != "" {
				r.state("held", tc.held)
			}
			for _, f := range tc.files {
				r.state(f, "")
			}
			out, code := verifyM10(r, "check_approvers_pin")
			if len(tc.want) == 0 {
				if code != 0 || strings.TrimSpace(out) != "" {
					t.Fatalf("exit %d, output %q; want a pass with no output", code, out)
				}
				return
			}
			if code == 0 {
				t.Fatalf("the check passes though %s; output %q", tc.name, out)
			}
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("output %q lacks %q", out, w)
				}
			}
		})
	}
}

// TestVerifyRootGuardPause: check_root_guard fails while ConfigMap bundle-state carries the annotation cell.poc.internal/root-guard, whatever its
// value, and passes without it. It names the publish that drops the pause, and it reads the namespace of the role: cell-ops-system for a cell.
func TestVerifyRootGuardPause(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name, guard string
		fail        bool
	}{
		{name: "no annotation"},
		{name: "paused", guard: "paused", fail: true},
		{name: "another value", guard: "x", fail: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newM9Rig(t)
			if tc.guard != "" {
				r.state("guard", tc.guard)
			}
			out, code := verifyM10(r, "check_root_guard")
			if !tc.fail {
				if code != 0 || strings.TrimSpace(out) != "" {
					t.Fatalf("exit %d, output %q; want a pass", code, out)
				}
				return
			}
			for _, w := range []string{fmt.Sprintf("root-guard=%s", tc.guard), "mise run bundle -- publish --target dev-cell-1 --wait", "-n cell-ops-system annotate configmap bundle-state cell.poc.internal/root-guard-"} {
				if !strings.Contains(out, w) {
					t.Errorf("output %q lacks %q", out, w)
				}
			}
			if code == 0 {
				t.Errorf("the check passes with the annotation %q", tc.guard)
			}
			if !strings.Contains(r.calls(), "-n cell-ops-system get configmap bundle-state") {
				t.Errorf("the check did not read cell-ops-system:\n%s", r.calls())
			}
		})
	}
	t.Run("a read that fails", func(t *testing.T) {
		t.Parallel()
		r := newM9Rig(t)
		r.state("read-fail", "")
		out, code := verifyM10(r, "check_root_guard")
		if code == 0 || !strings.Contains(out, "could not read ConfigMap bundle-state") {
			t.Fatalf("exit %d, output %q; want a failure that names the read", code, out)
		}
	})
}
