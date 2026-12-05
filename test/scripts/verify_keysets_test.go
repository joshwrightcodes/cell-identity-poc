package scripts

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/testtool"
)

// keysetsVerifyKubectl answers the reads of the key set checks of cell:verify from files in $STUB_DIR. A file that is absent or empty is a
// ConfigMap that is not there, which --ignore-not-found prints as nothing.
const keysetsVerifyKubectl = `#!/usr/bin/env bash
d="$STUB_DIR"
show() { [[ -s "$d/$1" ]] && cat "$d/$1"; return 0; }
case " $* " in
  *" --context kind-management -n mgmt-system get configmap keysets "*) show mgmt-keysets.json ;;
  *" -n cell-ops-system get configmap keyset-state "*) show keyset-state.json ;;
  *" -n cell-identity-system get configmap keysets-pin "*) show keysets-pin.json ;;
  *" -n cell-identity-system get configmap mgmt-op-key "*) [[ -s "$d/op-key.json" ]] || { echo "not found" >&2; exit 1; }; cat "$d/op-key.json" ;;
  *" -n cell-identity-system get pods -l app.kubernetes.io/name=celld "*) cat "$d/celld-pods.json" ;;
  *" get configmap spire-trust-bundle"*)
    name=""; for a in "$@"; do [[ "$prev" == configmap ]] && name="$a"; prev="$a"; done
    [[ -f "$d/bundle-$name.crt" ]] || { echo "not found" >&2; exit 1; }
    cat "$d/bundle-$name.crt" ;;
  *) echo "unexpected kubectl call: $*" >&2; exit 2 ;;
esac
`

const keysetsVerifyMise = `#!/usr/bin/env bash
d="$STUB_DIR"
case "$1 $2 $3 $4" in
  "run mgmt -- pubkey") printf '{"spec.pub":"%s"}\n' "$(cat "$d/signing-pub")" ;;
  "run mgmt -- status") echo '{"signed":{"epoch":1,"counter":7}}' ;;
  *) echo "unexpected mise call: $*" >&2; exit 2 ;;
esac
`

// keysetEnvelope is the envelope of a key set of one class, with the keys of one kind and the given data.
func keysetEnvelope(t *testing.T, class, kind string, data ...string) string {
	t.Helper()
	var keys []map[string]string
	for i, d := range data {
		keys = append(keys, map[string]string{"id": string(rune('a' + i)), "kind": kind, "data": d})
	}
	payload, err := json.Marshal(map[string]any{"class": class, "env": "dev", "version": map[string]int{"epoch": 1, "counter": 1}, "keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	env, err := json.Marshal(map[string]any{"payloadType": "x", "payload": base64.StdEncoding.EncodeToString(payload), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return string(env)
}

// keysetState is ConfigMap cell-ops-system/keyset-state with the held envelopes by class.
func keysetState(t *testing.T, held map[string]string) string {
	t.Helper()
	raw := map[string]json.RawMessage{}
	for c, e := range held {
		raw[c] = json.RawMessage(e)
	}
	body, _ := json.Marshal(raw)
	out, _ := json.Marshal(map[string]any{"data": map[string]string{"keysets.json": string(body)}})
	return string(out)
}

// keysetsConfigMap is a ConfigMap with the keys <class>.json, and the checksum annotation when sum is not empty.
func keysetsConfigMap(data map[string]string, sum string) string {
	m := map[string]any{"data": data}
	if sum != "" {
		m["metadata"] = map[string]any{"annotations": map[string]string{"poc.internal/keysets-pin-sha256": sum}}
	}
	out, _ := json.Marshal(m)
	return string(out)
}

func derOf(t *testing.T, pemText string) string {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		t.Fatalf("no PEM block in %q", pemText)
	}
	return base64.StdEncoding.EncodeToString(block.Bytes)
}

type keysetsRig struct {
	root, stub, bin string
}

func newKeysetsRig(t *testing.T) *keysetsRig {
	t.Helper()
	testtool.Need(t, "yq", "jq", "bash", "base64", "shasum")
	r := &keysetsRig{root: t.TempDir()}
	for _, d := range []string{"scripts", "cells", "harness", "components/lib"} {
		copyFiles(t, r.root, d)
	}
	r.stub, r.bin = filepath.Join(r.root, "stub"), filepath.Join(r.root, "bin")
	for _, d := range []string{r.stub, r.bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{"kubectl": keysetsVerifyKubectl, "mise": keysetsVerifyMise} {
		if err := os.WriteFile(filepath.Join(r.bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	writeLiveStubs(t, r.bin)
	return r
}

func (r *keysetsRig) set(t *testing.T, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(r.stub, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// run runs one check function of verify-lib.sh and returns its output and error.
func (r *keysetsRig) run(t *testing.T, check string) (string, error) {
	t.Helper()
	cmd := exec.Command("bash", "-c", `source "$1/scripts/lib.sh"; source "$1/components/lib/peer-root.sh"; source "$1/components/lib/hostsvc-pin.sh"
source "$1/components/lib/mgmt-key.sh"; source "$1/scripts/verify-lib.sh"
set +e; `+check, "_", r.root)
	cmd.Env = []string{"PATH=" + r.bin + string(os.PathListSeparator) + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "CELL=dev-cell-1",
		"POC_BUILD_ROOT=" + filepath.Join(r.root, "build"), "STUB_DIR=" + r.stub}
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.String(), err
}

type keysetsRow struct {
	name  string
	files map[string]string
	want  []string // empty: the check passes
}

func (r *keysetsRig) rows(t *testing.T, check string, rows []keysetsRow) {
	t.Helper()
	for _, tc := range rows {
		r.set(t, tc.files)
		out, err := r.run(t, check)
		if len(tc.want) == 0 {
			if err != nil {
				t.Errorf("%s: the check fails: %v\n%s", tc.name, err, out)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: the check passes", tc.name)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: output %q lacks %q", tc.name, out, w)
			}
		}
	}
}

// TestVerifyOpKeyFromHeldSet: check_op_key_pinned accepts a mgmt-op-key that holds an old key while the held mgmt-keys set of the cell holds the
// live key, which is what a rotation of the key of mgmtd with no cell pass leaves. A mount key outside the held set is still refused.
func TestVerifyOpKeyFromHeldSet(t *testing.T) {
	t.Parallel()
	r := newKeysetsRig(t)
	live := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("l", 32)))
	old := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("o", 32)))
	stray := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("s", 32)))
	opKey := func(keys ...string) string {
		data := map[string]string{}
		for i, k := range keys {
			data[[]string{"op.pub", "op.next.pub", "op.third.pub"}[i]] = k
		}
		out, _ := json.Marshal(map[string]any{"metadata": map[string]any{"annotations": map[string]string{"poc.internal/op-key-sha256": "sum"}}, "data": data})
		return string(out)
	}
	held := func(keys ...string) string {
		return keysetState(t, map[string]string{"mgmt-keys": keysetEnvelope(t, "mgmt-keys", "ed25519", keys...)})
	}
	base := map[string]string{"signing-pub": live, "celld-pods.json": `{"items":[{"metadata":{"name":"celld-0","annotations":{"poc.internal/op-key-sha256":"sum"}}}]}`}
	with := func(over map[string]string) map[string]string {
		m := map[string]string{"keyset-state.json": ""}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	r.rows(t, "check_op_key_pinned", []keysetsRow{
		{name: "the mount holds the live key", files: with(map[string]string{"op-key.json": opKey(live)})},
		{name: "no cell pass: the mount holds the old key, and the held set holds the live key", files: with(map[string]string{"op-key.json": opKey(old), "keyset-state.json": held(live)})},
		{name: "no cell pass: the held set holds both keys", files: with(map[string]string{"op-key.json": opKey(old), "keyset-state.json": held(old, live)})},
		{name: "the mount holds a key that nobody staged, and the held set lacks the live key", files: with(map[string]string{"op-key.json": opKey(live, stray), "keyset-state.json": held(old)}),
			want: []string{"op.next.pub = " + stray, "neither the live key of mgmtd nor its staged key", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "the held set lacks the live key", files: with(map[string]string{"op-key.json": opKey(old), "keyset-state.json": held(old)}),
			want: []string{"holds no key that equals the live key " + live, "the held mgmt-keys set of the cell does not hold it"}},
		{name: "no held set: the old mount is refused as before", files: with(map[string]string{"op-key.json": opKey(old)}),
			want: []string{"mgmt-op-key holds op.pub = " + old, "holds no key that equals the live key " + live}},
	})
}

// TestVerifyKeysetsPin: ConfigMap keysets-pin of the cell holds the bytes of each key of ConfigMap mgmt-system/keysets, and each celld pod carries its checksum.
func TestVerifyKeysetsPin(t *testing.T) {
	t.Parallel()
	r := newKeysetsRig(t)
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	sets := map[string]string{
		"recovery.json":  keysetEnvelope(t, "recovery", "ed25519", pub),
		"mgmt-keys.json": keysetEnvelope(t, "mgmt-keys", "ed25519", pub),
		"env-roots.json": keysetEnvelope(t, "env-roots", "x509", "AAAA"),
	}
	pods := func(sum string) string {
		return `{"items":[{"metadata":{"name":"celld-0","annotations":{"poc.internal/keysets-pin-sha256":"` + sum + `"}}}]}`
	}
	noPodAnnotation := `{"items":[{"metadata":{"name":"celld-0"}}]}`
	mgmt := keysetsConfigMap(sets, "")
	changed := map[string]string{}
	for k, v := range sets {
		changed[k] = v
	}
	changed["env-roots.json"] = keysetEnvelope(t, "env-roots", "x509", "AAAA", "BBBB")
	missing := map[string]string{"recovery.json": sets["recovery.json"], "mgmt-keys.json": sets["mgmt-keys.json"]}
	r.rows(t, "check_keysets_pin", []keysetsRow{
		{name: "the pin equals the sets", files: map[string]string{"mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(sets, "s1"), "celld-pods.json": pods("s1")}},
		{name: "management holds no sets and the cell holds no pin", files: map[string]string{"mgmt-keysets.json": "", "keysets-pin.json": "", "celld-pods.json": noPodAnnotation}},
		{name: "management holds no sets and the cell holds no pin: the pod carries the absent marker", files: map[string]string{"mgmt-keysets.json": "", "keysets-pin.json": "", "celld-pods.json": pods("absent")}},
		{name: "a class is missing in the pin", files: map[string]string{"mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(missing, "s1"), "celld-pods.json": pods("s1")},
			want: []string{"keysets-pin of dev-cell-1 holds the env-roots set", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "a class differs in the pin", files: map[string]string{"mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(changed, "s1"), "celld-pods.json": pods("s1")},
			want: []string{"holds the env-roots set"}},
		{name: "no pin while management holds sets", files: map[string]string{"mgmt-keysets.json": mgmt, "keysets-pin.json": "", "celld-pods.json": noPodAnnotation},
			want: []string{"holds the recovery set", "holds the mgmt-keys set", "holds the env-roots set"}},
		{name: "a pod started with another pin", files: map[string]string{"mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(sets, "s2"), "celld-pods.json": pods("s1")},
			want: []string{"celld-0 carries the key set checksum s1", "keysets-pin has s2", "reads only at start"}},
	})
	for _, name := range []string{"recovery", "mgmt-keys"} {
		if _, ok := sets[name+".json"]; !ok {
			t.Fatalf("no set %s", name)
		}
	}
}

// TestVerifyCellTrustBundles: each of the four spire-trust-bundle ConfigMaps holds exactly the roots of the held env-roots set, and a cell with
// no held set is not checked.
func TestVerifyCellTrustBundles(t *testing.T) {
	t.Parallel()
	r := newKeysetsRig(t)
	a, b, c := caPEM(t, 11), caPEM(t, 12), caPEM(t, 13)
	held := keysetState(t, map[string]string{"env-roots": keysetEnvelope(t, "env-roots", "x509", derOf(t, a), derOf(t, b))})
	names := []string{"spire-trust-bundle-argocd-agent", "spire-trust-bundle-mesh-view", "spire-trust-bundle-otel-uplink", "spire-trust-bundle"}
	bundles := func(over map[string]string) map[string]string {
		m := map[string]string{"keyset-state.json": held}
		for _, n := range names {
			m["bundle-"+n+".crt"] = b + a
		}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	r.rows(t, "check_cell_trust_bundles", []keysetsRow{
		{name: "every bundle equals the held set, in any order", files: bundles(nil)},
		{name: "no held set", files: bundles(map[string]string{"keyset-state.json": "", "bundle-spire-trust-bundle.crt": c})},
		{name: "one bundle holds only one root", files: bundles(map[string]string{"bundle-spire-trust-bundle-mesh-view.crt": a}),
			want: []string{"ConfigMap mesh-view-system/spire-trust-bundle-mesh-view holds the roots", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "one bundle holds a root that the set dropped", files: bundles(map[string]string{"bundle-spire-trust-bundle-argocd-agent.crt": a + b + c}),
			want: []string{"ConfigMap argocd/spire-trust-bundle-argocd-agent holds the roots"}},
		{name: "one ConfigMap is absent", files: bundles(map[string]string{"bundle-spire-trust-bundle-otel-uplink.crt": ""}),
			want: []string{"ConfigMap observability-system/spire-trust-bundle-otel-uplink holds the roots"}},
	})
}
