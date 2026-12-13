package scripts

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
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
  *" --context kind-management -n mgmt-system get configmap keysets "*) [[ -s "$d/mgmt-keysets.fail" ]] && { echo "connection refused" >&2; exit 1; }; show mgmt-keysets.json ;;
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
	return keysetEnvelopeAt(t, class, "dev", 1, 1, kind, data...)
}

// keysetEnvelopeAt is keysetEnvelope for an env and a version.
func keysetEnvelopeAt(t *testing.T, class, env string, epoch, counter int, kind string, data ...string) string {
	t.Helper()
	var keys []map[string]string
	for i, d := range data {
		keys = append(keys, map[string]string{"id": string(rune('a' + i)), "kind": kind, "data": d})
	}
	payload, err := json.Marshal(map[string]any{"class": class, "env": env, "version": map[string]int{"epoch": epoch, "counter": counter}, "keys": keys})
	if err != nil {
		t.Fatal(err)
	}
	out, err := json.Marshal(map[string]any{"payloadType": "x", "payload": base64.StdEncoding.EncodeToString(payload), "signatures": []any{}})
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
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

// set writes files of the stub directory. A name that starts with build/ is a file of the build root of the rig, and an empty body removes it.
func (r *keysetsRig) set(t *testing.T, files map[string]string) {
	t.Helper()
	for name, body := range files {
		if strings.HasPrefix(name, "build/") {
			p := filepath.Join(r.root, name)
			if body == "" {
				if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				continue
			}
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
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

// TestVerifyOpKeyFromHeldSet: check_op_key_pinned accepts a mgmt-op-key that holds the live key, the staged key, a key of the held mgmt-keys set of the
// cell, or a key of a set in build/keysets/mgmt-keys.chain.json, which is what a rotation of the key of mgmtd with no cell pass leaves. Any other key
// in the mount is refused, also when the held set holds the live key.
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
	chain := func(sets ...[]string) string {
		var links []json.RawMessage
		for _, keys := range sets {
			links = append(links, json.RawMessage(keysetEnvelope(t, "mgmt-keys", "ed25519", keys...)))
		}
		out, _ := json.Marshal(links)
		return string(out)
	}
	base := map[string]string{"signing-pub": live, "celld-pods.json": `{"items":[{"metadata":{"name":"celld-0","annotations":{"poc.internal/op-key-sha256":"sum"}}}]}`}
	with := func(over map[string]string) map[string]string {
		m := map[string]string{"keyset-state.json": "", "build/keysets/mgmt-keys.chain.json": ""}
		for k, v := range base {
			m[k] = v
		}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	const chainFile = "build/keysets/mgmt-keys.chain.json"
	r.rows(t, "check_op_key_pinned", []keysetsRow{
		{name: "the mount holds the live key", files: with(map[string]string{"op-key.json": opKey(live)})},
		{name: "no cell pass: the mount holds the old key, the held set holds the live key, and the chain holds the old key",
			files: with(map[string]string{"op-key.json": opKey(old), "keyset-state.json": held(live), chainFile: chain([]string{old}, []string{live})})},
		{name: "no cell pass: the held set holds both keys", files: with(map[string]string{"op-key.json": opKey(old), "keyset-state.json": held(old, live)})},
		{name: "a stray key in the mount while the held set holds the live key", files: with(map[string]string{"op-key.json": opKey(live, stray), "keyset-state.json": held(live), chainFile: chain([]string{old}, []string{live})}),
			want: []string{"op.next.pub = " + stray, "neither the live key of mgmtd, nor its staged key, nor a key of an earlier mgmt-keys set", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "an empty key in the mount", files: with(map[string]string{"op-key.json": opKey(live, ""), "keyset-state.json": held(live), chainFile: chain([]string{old}, []string{live})}),
			want: []string{"mgmt-op-key holds an empty op.next.pub"}},
		{name: "the old key is in no chain, and the held set holds the live key", files: with(map[string]string{"op-key.json": opKey(old), "keyset-state.json": held(live), chainFile: chain([]string{live})}),
			want: []string{"op.pub = " + old, "nor a key of an earlier mgmt-keys set"}},
		{name: "the mount holds a key that nobody staged, and the held set lacks the live key", files: with(map[string]string{"op-key.json": opKey(live, stray), "keyset-state.json": held(old)}),
			want: []string{"op.next.pub = " + stray, "neither the live key of mgmtd", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "the held set lacks the live key", files: with(map[string]string{"op-key.json": opKey(old), "keyset-state.json": held(old)}),
			want: []string{"holds no key that equals the live key " + live, "the held mgmt-keys set of the cell does not hold it"}},
		{name: "no held set: the old mount is refused as before", files: with(map[string]string{"op-key.json": opKey(old)}),
			want: []string{"mgmt-op-key holds op.pub = " + old, "holds no key that equals the live key " + live}},
	})
}

// TestVerifyKeysetsPin: ConfigMap keysets-pin of the cell holds what the render prints for each key of ConfigMap mgmt-system/keysets (no recovery pin
// while build/recovery/keys.env is absent), and each celld pod carries its checksum. A newer set in management names CELL=<cell> mise run cell:up.
func TestVerifyKeysetsPin(t *testing.T) {
	t.Parallel()
	r := newKeysetsRig(t)
	pub := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	keysEnv := "RECOVERY_1_PUB=" + pub + "\n"
	const keysFile = "build/recovery/keys.env"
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
	without := func(drop string) map[string]string {
		m := map[string]string{}
		for k, v := range sets {
			if k != drop {
				m[k] = v
			}
		}
		return m
	}
	changed := without("")
	changed["env-roots.json"] = keysetEnvelope(t, "env-roots", "x509", "AAAA", "BBBB")
	otherEnv := without("")
	otherPayload, _ := json.Marshal(map[string]any{"class": "mgmt-keys", "env": "prod", "keys": []any{}})
	otherLink, _ := json.Marshal(map[string]any{"payloadType": "x", "payload": base64.StdEncoding.EncodeToString(otherPayload), "signatures": []any{}})
	otherEnv["mgmt-keys.json"] = string(otherLink)
	r.rows(t, "check_keysets_pin", []keysetsRow{
		{name: "the pin equals the sets", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(sets, "s1"), "celld-pods.json": pods("s1")}},
		{name: "no keys.env: the render prints no recovery pin", files: map[string]string{keysFile: "", "mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(without("recovery.json"), "s1"), "celld-pods.json": pods("s1")}},
		{name: "no keys.env: a recovery pin that the render drops", files: map[string]string{keysFile: "", "mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(sets, "s1"), "celld-pods.json": pods("s1")},
			want: []string{"holds the recovery set", "a newer set waits for a render", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "keys.env differs from the recovery set: the render stops", files: map[string]string{keysFile: "RECOVERY_1_PUB=other\n", "mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(sets, "s1"), "celld-pods.json": pods("s1")},
			want: []string{"the render of cell-identity would stop for the recovery set", "differs from"}},
		{name: "management holds no sets and the cell holds no pin", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": "", "keysets-pin.json": "", "celld-pods.json": noPodAnnotation}},
		{name: "management holds no sets and the cell holds no pin: the pod carries the absent marker", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": "", "keysets-pin.json": "", "celld-pods.json": pods("absent")}},
		{name: "a class is missing in the pin", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(without("env-roots.json"), "s1"), "celld-pods.json": pods("s1")},
			want: []string{"keysets-pin of dev-cell-1 holds the env-roots set", "a newer set waits for a render", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "a class differs in the pin", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(changed, "s1"), "celld-pods.json": pods("s1")},
			want: []string{"holds the env-roots set"}},
		{name: "a set of another env: the render stops", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": keysetsConfigMap(otherEnv, ""), "keysets-pin.json": keysetsConfigMap(sets, "s1"), "celld-pods.json": pods("s1")},
			want: []string{"the render of cell-identity would stop for the mgmt-keys set", "env dev"}},
		{name: "no pin while management holds sets", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": mgmt, "keysets-pin.json": "", "celld-pods.json": noPodAnnotation},
			want: []string{"holds the recovery set", "holds the mgmt-keys set", "holds the env-roots set"}},
		{name: "a pod started with another pin", files: map[string]string{keysFile: keysEnv, "mgmt-keysets.json": mgmt, "keysets-pin.json": keysetsConfigMap(sets, "s2"), "celld-pods.json": pods("s1")},
			want: []string{"celld-0 carries the key set checksum s1", "keysets-pin has s2", "reads only at start"}},
	})

	// roots makes the env-roots set of a counter. Each set names the SHA-256 of the payload of the set before it, so the sets of counters 1, 2, 3 are
	// real links, and a pin at counter 1 joins the held set at counter 3 only through them.
	var roots func(counter int, env string) string
	roots = func(counter int, env string) string {
		p := map[string]any{"class": "env-roots", "env": env, "version": map[string]int{"epoch": 1, "counter": counter},
			"keys": []map[string]string{{"id": "a", "kind": "x509", "data": "AAAA"}, {"id": "b", "kind": "x509", "data": "BBBB"}}}
		if counter > 1 {
			var before struct{ Payload string }
			_ = json.Unmarshal([]byte(roots(counter-1, env)), &before)
			raw, _ := base64.StdEncoding.DecodeString(before.Payload)
			sum := sha256.Sum256(raw)
			p["previousSHA256"] = hex.EncodeToString(sum[:])
		}
		body, _ := json.Marshal(p)
		out, _ := json.Marshal(map[string]any{"payloadType": "x", "payload": base64.StdEncoding.EncodeToString(body), "signatures": []any{}})
		return string(out)
	}
	const chainFile = "build/keysets/env-roots.chain.json"
	chainOf := func(counters ...int) string {
		var links []json.RawMessage
		for _, c := range counters {
			links = append(links, json.RawMessage(roots(c, "dev")))
		}
		out, _ := json.Marshal(links)
		return string(out)
	}
	with := func(class, env string) map[string]string {
		m := map[string]string{}
		for k, v := range sets {
			m[k] = v
		}
		m[class+".json"] = env
		return m
	}
	row := func(held map[string]string, pin string, chain string) map[string]string {
		return map[string]string{keysFile: keysEnv, "mgmt-keysets.json": keysetsConfigMap(with("env-roots", roots(3, "dev")), ""),
			"keyset-state.json": keysetState(t, held), "keysets-pin.json": keysetsConfigMap(with("env-roots", pin), "s1"), "celld-pods.json": pods("s1"), chainFile: chain}
	}
	heldAt := func(counter int) map[string]string { return map[string]string{"env-roots": roots(counter, "dev")} }
	r.rows(t, "check_keysets_pin", []keysetsRow{
		{name: "a trailing pin with a held set and no chain file fails", files: row(heldAt(3), roots(1, "dev"), ""),
			want: []string{"neither the held set nor the render", "build/keysets/env-roots.chain.json is absent", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "a forged pin with other roots and no chain file fails", files: row(heldAt(3), keysetEnvelopeAt(t, "env-roots", "dev", 1, 1, "x509", "AAAA", "ZZZZ"), ""),
			want: []string{"neither the held set nor the render"}},
		{name: "a pin at the held version with another payload and no chain file fails", files: row(heldAt(3), keysetEnvelopeAt(t, "env-roots", "dev", 1, 3, "x509", "AAAA", "ZZZZ"), ""),
			want: []string{"at the held version with another payload"}},
		{name: "a pin at the held version with another payload fails with a chain file", files: row(heldAt(3), keysetEnvelopeAt(t, "env-roots", "dev", 1, 3, "x509", "AAAA", "ZZZZ"), chainOf(1, 2, 3)),
			want: []string{"at the held version with another payload"}},
		{name: "the pin equals the held set and the render with no chain file", files: row(heldAt(3), roots(3, "dev"), "")},
		{name: "a trailing pin that equals the render passes with no chain file", files: func() map[string]string {
			f := row(heldAt(3), roots(1, "dev"), "")
			f["mgmt-keysets.json"] = keysetsConfigMap(with("env-roots", roots(1, "dev")), "")
			return f
		}()},
		{name: "a trailing pin that the chain holds passes", files: row(heldAt(3), roots(1, "dev"), chainOf(1, 2, 3))},
		{name: "the pin equals the held set", files: row(heldAt(3), roots(3, "dev"), chainOf(2, 3))},
		{name: "a pin at a skipped version fails when no real link reaches it", files: row(heldAt(4), roots(2, "dev"), func() string {
			var links []json.RawMessage
			for _, c := range []int{1, 2, 4} {
				links = append(links, json.RawMessage(roots(c, "dev")))
			}
			out, _ := json.Marshal(links)
			return string(out)
		}()), want: []string{"joins to the held set", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "a missed append: a pin at the version before the held one passes through the real link", files: row(heldAt(4), roots(3, "dev"), chainOf(1, 2, 3, 4))},
		{name: "a pin on the chain behind a break fails", files: row(heldAt(4), roots(1, "dev"), func() string {
			var links []json.RawMessage
			for _, c := range []int{1, 3, 4} {
				links = append(links, json.RawMessage(roots(c, "dev")))
			}
			out, _ := json.Marshal(links)
			return string(out)
		}()), want: []string{"joins to the held set"}},
		{name: "a pin outside the chain cache fails", files: row(heldAt(3), roots(1, "dev"), chainOf(2, 3)),
			want: []string{"no link of build/keysets/env-roots.chain.json joins to the held set", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "a pin above the held version fails", files: row(heldAt(2), roots(3, "dev"), ""),
			want: []string{"holds the env-roots set above the held version", "celld refused the pin or has not read it"}},
		{name: "a pin of another env fails", files: row(heldAt(3), roots(1, "prod"), ""),
			want: []string{"of env prod", "the cell is in env dev"}},
		{name: "a class that the cell does not hold: the pin must equal the render", files: row(map[string]string{"mgmt-keys": sets["mgmt-keys.json"]}, roots(1, "dev"), ""),
			want: []string{"keysets-pin of dev-cell-1 holds the env-roots set", "a newer set waits for a render"}},
		{name: "a class that the cell does not hold: the pin equals the render", files: row(map[string]string{"mgmt-keys": sets["mgmt-keys.json"]}, roots(3, "dev"), "")},
		{name: "a held set and a pod with another checksum fails", files: func() map[string]string {
			f := row(heldAt(3), roots(1, "dev"), "")
			f["celld-pods.json"] = pods("s2")
			return f
		}(),
			want: []string{"celld-0 carries the key set checksum s2"}},
	})
}

// TestVerifyCellTrustBundles: each of the four spire-trust-bundle ConfigMaps holds exactly the roots of the held env-roots set. A cell with no
// held set passes only while mgmtd publishes no env-roots set, and a failed read of mgmtd fails the check.
func TestVerifyCellTrustBundles(t *testing.T) {
	t.Parallel()
	r := newKeysetsRig(t)
	a, b, c := caPEM(t, 11), caPEM(t, 12), caPEM(t, 13)
	held := keysetState(t, map[string]string{"env-roots": keysetEnvelope(t, "env-roots", "x509", derOf(t, a), derOf(t, b))})
	envRoots := keysetEnvelope(t, "env-roots", "x509", derOf(t, a), derOf(t, b))
	published := keysetsConfigMap(map[string]string{"env-roots.json": envRoots}, "")
	pinned := keysetsConfigMap(map[string]string{"env-roots.json": envRoots}, "s1")
	names := []string{"spire-trust-bundle-argocd-agent", "spire-trust-bundle-mesh-view", "spire-trust-bundle-otel-uplink", "spire-trust-bundle"}
	bundles := func(over map[string]string) map[string]string {
		m := map[string]string{"keyset-state.json": held, "mgmt-keysets.json": published, "keysets-pin.json": pinned, "mgmt-keysets.fail": ""}
		for _, n := range names {
			m["bundle-"+n+".crt"] = b + a
		}
		for k, v := range over {
			m[k] = v
		}
		return m
	}
	noHeld := map[string]string{"keyset-state.json": ""}
	otherClass := keysetState(t, map[string]string{"mgmt-keys": keysetEnvelope(t, "mgmt-keys", "ed25519", "AAAA")})
	r.rows(t, "check_cell_trust_bundles", []keysetsRow{
		{name: "every bundle equals the held set, in any order", files: bundles(nil)},
		{name: "no held set and mgmtd publishes none", files: bundles(map[string]string{"keyset-state.json": "", "mgmt-keysets.json": "", "keysets-pin.json": "", "bundle-spire-trust-bundle.crt": c})},
		{name: "no held set, mgmtd publishes sets without env-roots", files: bundles(map[string]string{"keyset-state.json": "", "keysets-pin.json": "",
			"mgmt-keysets.json": keysetsConfigMap(map[string]string{"recovery.json": keysetEnvelope(t, "recovery", "ed25519", "AAAA")}, "")})},
		{name: "mgmtd publishes env-roots, no held set and no pin ConfigMap", files: bundles(map[string]string{"keyset-state.json": "", "keysets-pin.json": ""}),
			want: []string{"mgmtd publishes an env-roots set", "holds none", "keysets-pin holds no env-roots.json", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "mgmtd publishes env-roots, no held set and a pin without env-roots", files: bundles(map[string]string{"keyset-state.json": otherClass,
			"keysets-pin.json": keysetsConfigMap(map[string]string{"recovery.json": "{}"}, "s1")}),
			want: []string{"mgmtd publishes an env-roots set", "keysets-pin holds no env-roots.json", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "mgmtd publishes env-roots, no held set and a pin with env-roots", files: bundles(noHeld),
			want: []string{"mgmtd publishes an env-roots set", "keysets-pin holds env-roots.json", "Run: HARNESS_ONLY=cell-identity CELL=dev-cell-1 mise run cell:restart"}},
		{name: "mgmtd publishes an env-roots set of another env", files: bundles(map[string]string{"keyset-state.json": "",
			"mgmt-keysets.json": keysetsConfigMap(map[string]string{"env-roots.json": keysetEnvelope(t, "mgmt-keys", "x509", "AAAA")}, "")}),
			want: []string{"no valid pin"}},
		{name: "the read of mgmtd fails", files: bundles(map[string]string{"keyset-state.json": "", "mgmt-keysets.fail": "x"}),
			want: []string{"could not read ConfigMap mgmt-system/keysets in management"}},
		{name: "a held set and a failed read of mgmtd: the roots are compared", files: bundles(map[string]string{"mgmt-keysets.fail": "x"})},
		{name: "one bundle holds only one root", files: bundles(map[string]string{"bundle-spire-trust-bundle-mesh-view.crt": a}),
			want: []string{"ConfigMap mesh-view-system/spire-trust-bundle-mesh-view holds the roots", "Run: CELL=dev-cell-1 mise run cell:up"}},
		{name: "one bundle holds a root that the set dropped", files: bundles(map[string]string{"bundle-spire-trust-bundle-argocd-agent.crt": a + b + c}),
			want: []string{"ConfigMap argocd/spire-trust-bundle-argocd-agent holds the roots"}},
		{name: "one ConfigMap is absent", files: bundles(map[string]string{"bundle-spire-trust-bundle-otel-uplink.crt": ""}),
			want: []string{"ConfigMap observability-system/spire-trust-bundle-otel-uplink holds the roots"}},
	})
}
