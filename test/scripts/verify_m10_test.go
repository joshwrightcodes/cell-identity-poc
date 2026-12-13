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

// driftKubectl plays a cluster whose live objects are the documents of stub/live.yaml. A get returns the live object as JSON, and kubectl diff
// compares the file of -f with stub/live.yaml after yq sorts the keys of both, and prints the difference with exit status 1.
const driftKubectl = `#!/usr/bin/env bash
echo "kubectl $*" >>"$STUB_DIR/calls"
d="$STUB_DIR"
sorted() { yq -P 'sort_keys(..)' "$1"; }
case " $* " in
  *" get configmap keyset-state "*) [[ -s "$d/keyset-state.json" ]] && cat "$d/keyset-state.json"; exit 0 ;;
  *" get configmap "*)
    name=""; for a in "$@"; do [[ "$prev" == configmap ]] && name="$a"; prev="$a"; done
    NAME="$name" yq -o=json 'select(.kind == "ConfigMap" and .metadata.name == strenv(NAME))' "$d/live.yaml" | jq -c . ;;
  *" get deployment celld "*) yq -o=json 'select(.kind == "Deployment" and .metadata.name == "celld")' "$d/live.yaml" | jq -c . ;;
  *" diff --server-side "*)
    file="${*: -1}"
    diff <(sorted "$file") <(sorted "$d/live.yaml") && exit 0
    exit 1 ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

// identityBundle is a render of cell-identity with the pin of the directory at the counter and the digest in both annotations.
func identityBundle(counter int, sum string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: approvers-pin
  namespace: cell-identity-system
  annotations:
    poc.internal/approvers-pin-sha256: %[2]s
data:
  directory.json: 'directory counter %[1]d'
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: celld
  namespace: cell-identity-system
spec:
  template:
    metadata:
      annotations:
        poc.internal/approvers-pin-sha256: %[2]s
    spec:
      containers:
        - name: celld
          image: celld:1
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: celld-config
  namespace: cell-identity-system
data:
  key: value
`, counter, sum)
}

// TestVerifyObjectsFollowTheLivePin: the objects check of cell-identity leaves out the data of ConfigMap approvers-pin and the digest annotation of
// the pin, which may lag behind the directory of mgmtd, and keeps every other field of those two objects and every other object strict.
// check_approvers_pin still fails a pin above the held directory.
func TestVerifyObjectsFollowTheLivePin(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		live string // the live objects
		want []string
	}{
		{name: "the live objects equal the render", live: identityBundle(13, "sum13")},
		{name: "a lagging pin and a lagging annotation", live: identityBundle(5, "sum5")},
		{name: "another key in approvers-pin", live: strings.Replace(identityBundle(5, "sum5"), "data:\n  directory.json: 'directory counter 5'", "data:\n  directory.json: 'directory counter 5'\n  extra: x", 1),
			want: []string{"extra"}},
		{name: "a label on approvers-pin", live: strings.Replace(identityBundle(5, "sum5"), "  name: approvers-pin\n", "  name: approvers-pin\n  labels:\n    stray: yes\n", 1),
			want: []string{"stray"}},
		{name: "another image in celld", live: strings.Replace(identityBundle(5, "sum5"), "celld:1", "celld:2", 1), want: []string{"celld:2"}},
		{name: "another annotation in the pod template", live: strings.Replace(identityBundle(5, "sum5"), "      annotations:\n        poc.internal/approvers-pin-sha256: sum5\n", "      annotations:\n        poc.internal/approvers-pin-sha256: sum5\n        stray: yes\n", 1),
			want: []string{"stray"}},
		{name: "another ConfigMap", live: strings.Replace(identityBundle(5, "sum5"), "key: value", "key: other", 1), want: []string{"other"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newM9Rig(t)
			r.write("bin/kubectl", driftKubectl)
			r.write("build/dev-cell-1/bundles/cell-identity/manifests.yaml", identityBundle(13, "sum13"))
			r.state("live.yaml", tc.live)
			out, errOut, code := r.lib("dev-cell-1", nil, `source "$ROOT/scripts/verify-lib.sh"; set +e; check_harness_drift cell-identity`)
			text := out + errOut
			if len(tc.want) == 0 {
				if code != 0 {
					t.Fatalf("exit %d, output %q; want a pass", code, text)
				}
				return
			}
			if code == 0 {
				t.Fatalf("the check passed, want a failure that shows %v", tc.want)
			}
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("output lacks %q:\n%s", w, text)
				}
			}
		})
	}
}

// anchorsBundle is a render of cell-identity with the three pins, the trust bundle and the celld Deployment. Each argument is a
// variable part: the env-roots pin, the key of mgmtd, the PEM of the trust bundle, and the digest of the three pin annotations.
func anchorsBundle(pin, opKey, bundle, sum string) string {
	return fmt.Sprintf(`apiVersion: v1
kind: ConfigMap
metadata:
  name: keysets-pin
  namespace: cell-identity-system
  annotations:
    poc.internal/keysets-pin-sha256: %[4]s
data:
  env-roots.json: '%[1]s'
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: mgmt-op-key
  namespace: cell-identity-system
  annotations:
    poc.internal/op-key-sha256: %[4]s
data:
  op.pub: '%[2]s'
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: spire-trust-bundle
  namespace: cell-identity-system
data:
  bundle.crt: '%[3]s'
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: celld
  namespace: cell-identity-system
spec:
  template:
    metadata:
      annotations:
        poc.internal/keysets-pin-sha256: %[4]s
        poc.internal/op-key-sha256: %[4]s
    spec:
      containers:
        - name: celld
          image: celld:1
`, pin, opKey, bundle, sum)
}

// TestVerifyObjectsFollowTheLiveAnchors: the objects check of cell-identity also leaves out the data and the digest annotations of keysets-pin and
// mgmt-op-key, and the bundle.crt of ConfigMap spire-trust-bundle while the cell holds an env-roots set. A cell with no such set keeps the
// bundle strict, and every other field stays strict.
func TestVerifyObjectsFollowTheLiveAnchors(t *testing.T) {
	t.Parallel()
	const held = `{"data":{"keysets.json":"{\"env-roots\":{\"payload\":\"eyJrZXlzIjpbeyJkYXRhIjoiQUFBQSJ9XX0=\"}}"}}`
	render := anchorsBundle("pin3", "key2", "roots-old", "sum3")
	for _, tc := range []struct {
		name  string
		live  string
		state string // keyset-state of the cell
		want  []string
	}{
		{name: "the live objects equal the render", live: render},
		{name: "a lagging keysets-pin and its annotations", live: anchorsBundle("pin1", "key2", "roots-old", "sum1")},
		{name: "a lagging mgmt-op-key", live: anchorsBundle("pin3", "key1", "roots-old", "sum3")},
		{name: "a trust bundle that celld wrote, with a held set", live: anchorsBundle("pin3", "key2", "roots-new", "sum3"), state: held},
		{name: "a trust bundle that celld wrote, with no held set", live: anchorsBundle("pin3", "key2", "roots-new", "sum3"), want: []string{"roots-new"}},
		{name: "another key in keysets-pin", live: strings.Replace(render, "  env-roots.json: 'pin3'", "  env-roots.json: 'pin3'\n  extra: x", 1), want: []string{"extra"}},
		{name: "another key in mgmt-op-key", live: strings.Replace(render, "  op.pub: 'key2'", "  op.pub: 'key2'\n  extra: x", 1), want: []string{"extra"}},
		{name: "another image in celld", live: strings.Replace(render, "celld:1", "celld:2", 1), want: []string{"celld:2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			r := newM9Rig(t)
			r.write("bin/kubectl", driftKubectl)
			r.write("build/dev-cell-1/bundles/cell-identity/manifests.yaml", render)
			r.state("live.yaml", tc.live)
			if tc.state != "" {
				r.state("keyset-state.json", tc.state)
			}
			out, errOut, code := r.lib("dev-cell-1", nil, `source "$ROOT/scripts/verify-lib.sh"; set +e; check_harness_drift cell-identity`)
			text := out + errOut
			if len(tc.want) == 0 {
				if code != 0 {
					t.Fatalf("exit %d, output %q; want a pass", code, text)
				}
				return
			}
			if code == 0 {
				t.Fatalf("the check passed, want a failure that shows %v", tc.want)
			}
			for _, w := range tc.want {
				if !strings.Contains(text, w) {
					t.Errorf("output lacks %q:\n%s", w, text)
				}
			}
		})
	}
}

// TestVerifyTrustBundlesFollowTheLiveSet: the objects check of otel-uplink, mesh-view and argocd-agent follows the bundle.crt that celld wrote while
// the cell holds an env-roots set, and keeps it strict otherwise.
func TestVerifyTrustBundlesFollowTheLiveSet(t *testing.T) {
	t.Parallel()
	const held = `{"data":{"keysets.json":"{\"env-roots\":{\"payload\":\"eyJrZXlzIjpbeyJkYXRhIjoiQUFBQSJ9XX0=\"}}"}}`
	doc := func(comp, pem string) string {
		return fmt.Sprintf("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: spire-trust-bundle-%s\n  namespace: %s-system\ndata:\n  bundle.crt: '%s'\n", comp, comp, pem)
	}
	for _, comp := range []string{"otel-uplink", "mesh-view", "argocd-agent"} {
		for _, withSet := range []bool{true, false} {
			t.Run(fmt.Sprintf("%s with a held set %v", comp, withSet), func(t *testing.T) {
				t.Parallel()
				r := newM9Rig(t)
				r.write("bin/kubectl", driftKubectl)
				r.write("build/dev-cell-1/bundles/"+comp+"/manifests.yaml", doc(comp, "roots-old"))
				r.state("live.yaml", doc(comp, "roots-new"))
				if withSet {
					r.state("keyset-state.json", held)
				}
				_, _, code := r.lib("dev-cell-1", nil, `source "$ROOT/scripts/verify-lib.sh"; set +e; check_harness_drift `+comp)
				if withSet != (code == 0) {
					t.Errorf("exit %d with a held set %v; want a pass only with a held set", code, withSet)
				}
			})
		}
	}
}
