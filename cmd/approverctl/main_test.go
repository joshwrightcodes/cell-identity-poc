package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

func run(t *testing.T, stdin string, args ...string) (string, int) {
	t.Helper()
	var out bytes.Buffer
	code := execute(args, strings.NewReader(stdin), &out)
	return out.String(), code
}

func must(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, code := run(t, stdin, args...)
	if code != 0 {
		t.Fatalf("approverctl %v: exit %d, %s", args[:min(len(args), 2)], code, out)
	}
	return out
}

// approver is a key that keygen made, with its seed line and its public file.
type approver struct {
	id, seed, pubFile string
	pub               ed25519.PublicKey
}

func newApprover(t *testing.T, dir, id string) approver {
	t.Helper()
	pubFile := filepath.Join(dir, id+".pub")
	seed := must(t, "", "keygen", "--public-file", pubFile)
	if !strings.HasPrefix(seed, approve.SeedPrefix) {
		t.Fatalf("keygen printed %q", seed)
	}
	b64 := strings.TrimSpace(must(t, seed, "pub"))
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		t.Fatal(err)
	}
	if file, _ := os.ReadFile(pubFile); strings.TrimSpace(string(file)) != b64 {
		t.Fatal("pub differs from the public file of keygen")
	}
	return approver{id: id, seed: seed, pubFile: pubFile, pub: raw}
}

const (
	digestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	digestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// setEnvelope writes an attestation whose payload is indented, so that an encode of the statement gives other bytes. It returns
// the path and the exact payload.
func setEnvelope(t *testing.T, dir string, mgmt ed25519.PrivateKey, comps []bundle.Component, author string, floor bundle.Version) (string, []byte, bundle.Statement) {
	t.Helper()
	st := bundle.NewStatement("dev", "cell-a", bundle.Set{Version: bundle.Version{Epoch: 2, Counter: 7}, Components: comps}, digestA)
	st.Predicate.Author = author
	st.Predicate.Floor = floor
	body, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	env, err := record.SignEnvelopeAs(bundle.PayloadType, approve.KeyIDMgmt, body, mgmt)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "set.json")
	if err := os.WriteFile(path, env, 0o600); err != nil {
		t.Fatal(err)
	}
	return path, body, st
}

func mgmtKey(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func twoComponents() []bundle.Component {
	return []bundle.Component{
		{Name: "apps-sample", Wave: 5, Namespace: "apps", Digest: digestA},
		{Name: "namespaces", Wave: 1, Namespace: "argocd", Digest: digestB},
	}
}

func writeBase(t *testing.T, path string, comps ...bundle.Component) {
	t.Helper()
	b, err := json.Marshal(comps)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestApproverctlShowPrintsItem(t *testing.T) {
	dir := t.TempDir()
	path, _, _ := setEnvelope(t, dir, mgmtKey(t), twoComponents(), "harness", bundle.Version{Epoch: 2, Counter: 7})
	base := filepath.Join(dir, "base-app.json")
	writeBase(t, base, bundle.Component{Name: "apps-sample", Wave: 5, Namespace: "apps", Digest: digestB},
		bundle.Component{Name: "namespaces", Wave: 1, Namespace: "argocd", Digest: digestB},
		bundle.Component{Name: "gone", Wave: 1, Namespace: "argocd", Digest: digestA})
	out := must(t, "", "show", "--envelope", path, "--base", base)
	for _, want := range []string{"kind: bundle set", "env: dev", "target: cell-a", "version: 2.7", "author: harness", "floor: 2.7",
		"apps-sample class=app changed digest=" + digestA, "namespaces class=platform same", "gone class=unknown removed",
		"role needed: platform", "mgmtd (not an approval)"} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	// Only an app component changes: any role may approve.
	writeBase(t, base, bundle.Component{Name: "apps-sample", Wave: 5, Namespace: "apps", Digest: digestB},
		bundle.Component{Name: "namespaces", Wave: 1, Namespace: "argocd", Digest: digestB})
	if out = must(t, "", "show", "--envelope", path, "--base", base); !strings.Contains(out, "role needed: any role") || !strings.Contains(out, "changed: 1\n") {
		t.Errorf("app-only change:\n%s", out)
	}
	// A platform component with the same digest and another wave, namespace or ignoreDifferences is changed.
	for name, c := range map[string]bundle.Component{
		"wave":      {Name: "namespaces", Wave: 2, Namespace: "argocd", Digest: digestB},
		"namespace": {Name: "namespaces", Wave: 1, Namespace: "other", Digest: digestB},
		"ignore":    {Name: "namespaces", Wave: 1, Namespace: "argocd", Digest: digestB, IgnoreDifferences: json.RawMessage(`[{"group":"","kind":"ConfigMap","name":"x","namespace":"argocd","jsonPointers":["/data"]}]`)},
	} {
		writeBase(t, base, bundle.Component{Name: "apps-sample", Wave: 5, Namespace: "apps", Digest: digestA}, c)
		if out = must(t, "", "show", "--envelope", path, "--base", base); !strings.Contains(out, "namespaces class=platform changed") || !strings.Contains(out, "role needed: platform") {
			t.Errorf("%s change shows as same:\n%s", name, out)
		}
	}
	// No base: every component counts as changed.
	if out = must(t, "", "show", "--envelope", path); strings.Count(out, " changed digest=") != 2 || !strings.Contains(out, "role needed: platform") {
		t.Errorf("no base:\n%s", out)
	}
}

func TestApproverctlSignsExactPayload(t *testing.T) {
	dir := t.TempDir()
	a := newApprover(t, dir, "approver-a")
	path, body, st := setEnvelope(t, dir, mgmtKey(t), twoComponents(), "harness", bundle.Version{})
	out := must(t, a.seed, "sign", "--id", "approver-a", "--envelope", path)
	var res struct{ KeyID, Sig string }
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.KeyID != "approver-a" {
		t.Fatalf("sign printed %q", out)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(res.Sig)
	if err != nil {
		t.Fatal(err)
	}
	s := record.Signature{KeyID: res.KeyID, Sig: sig}
	if !record.VerifySignature(bundle.PayloadType, body, s, a.pub) {
		t.Fatal("the signature does not verify over the payload bytes of the envelope")
	}
	again, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(again, body) {
		t.Fatal("the fixture payload equals its re-encode, so the test proves nothing")
	}
	if record.VerifySignature(bundle.PayloadType, again, s, a.pub) {
		t.Fatal("the signature also verifies over a re-encoded payload")
	}
}

func TestApproverctlErrorsCarryNoInput(t *testing.T) {
	dir := t.TempDir()
	a := newApprover(t, dir, "approver-a")
	path, _, _ := setEnvelope(t, dir, mgmtKey(t), twoComponents(), "harness", bundle.Version{})
	garbage := filepath.Join(dir, "garbage.json")
	if err := os.WriteFile(garbage, []byte(`{"payloadType":"`+bundle.PayloadType+`","payload":"c2VjcmV0LXBheWxvYWQ=","signatures":[{"sig":"c2VjcmV0"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	const secret = "TOPSECRETINPUT"
	good := a.seed
	for _, tc := range []struct {
		name  string
		stdin string
		args  []string
	}{
		{"seed with another prefix", "OPERATOR-ED25519-SEED:" + secret + "\n", []string{"pub"}},
		{"seed that is no base64", approve.SeedPrefix + secret + "\n", []string{"sign", "--id", "approver-a", "--envelope", path}},
		{"two lines", good + secret + "\n", []string{"pub"}},
		{"unknown flag", good, []string{"sign", "--id", "approver-a", "--" + secret, "x"}},
		{"unknown command", good, []string{secret}},
		{"garbage payload", good, []string{"sign", "--id", "approver-a", "--envelope", garbage}},
		{"garbage shown", "", []string{"show", "--envelope", garbage}},
		{"missing file", good, []string{"sign", "--id", "approver-a", "--envelope", filepath.Join(dir, secret)}},
		{"bad id", good, []string{"sign", "--id", "mgmtd", "--envelope", path}},
		{"existing public file", "", []string{"keygen", "--public-file", a.pubFile}},
	} {
		out, code := run(t, tc.stdin, tc.args...)
		if code != 1 {
			t.Errorf("%s: exit %d, want 1", tc.name, code)
		}
		if lines := strings.Split(strings.TrimRight(out, "\n"), "\n"); len(lines) != 1 || !json.Valid([]byte(lines[0])) {
			t.Errorf("%s: want one JSON line, got %q", tc.name, out)
		}
		for _, bad := range []string{secret, "c2VjcmV0", strings.TrimPrefix(strings.TrimSpace(good), approve.SeedPrefix)} {
			if strings.Contains(out, bad) {
				t.Errorf("%s: the error line holds input %q: %s", tc.name, bad, out)
			}
		}
	}
}

func TestDirectoryInitAndChange(t *testing.T) {
	dir := t.TempDir()
	a, b, c := newApprover(t, dir, "approver-a"), newApprover(t, dir, "approver-b"), newApprover(t, dir, "approver-c")
	mgmt := mgmtKey(t)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	// Genesis: every approver signs the unsigned line, and the assembled envelope passes VerifyGenesis.
	genesis := write("genesis.json", must(t, "", "directory", "init", "--env", "dev",
		"--approver", "approver-c:app:"+c.pubFile, "--approver", "approver-a:platform:"+a.pubFile, "--approver", "approver-b:platform,app:"+b.pubFile))
	sigs := []string{}
	for _, x := range []approver{a, b, c} {
		var r struct{ KeyID, Sig string }
		if err := json.Unmarshal([]byte(must(t, x.seed, "directory", "sign", "--id", x.id, "--envelope", genesis)), &r); err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, "--sig", r.KeyID+"="+r.Sig)
	}
	env := must(t, "", append([]string{"directory", "assemble", "--envelope", genesis}, sigs...)...)
	held, err := approve.VerifyGenesis([]byte(env), "dev")
	if err != nil {
		t.Fatalf("genesis: %v", err)
	}
	if ids := []string{held.Directory.Approvers[0].ID, held.Directory.Approvers[1].ID, held.Directory.Approvers[2].ID}; strings.Join(ids, ",") != "approver-a,approver-b,approver-c" {
		t.Fatalf("approvers %v are not sorted", ids)
	}
	if show := must(t, "", "show", "--envelope", write("genesis.env", env)); !strings.Contains(show, "kind: directory") || !strings.Contains(show, "approver-b roles=platform,app") {
		t.Errorf("show of a directory:\n%s", show)
	}

	// Change: approver-a gets a new key. The held approvers b and c sign. mgmtd signs as in ProposeApprovers.
	next := newApprover(t, dir, "approver-a2")
	line := write("change.json", must(t, "", "directory", "change", "--from", write("held.env", env), "--set-key", "approver-a:"+next.pubFile))
	// A line in another form is refused.
	if out, code := run(t, b.seed, "directory", "sign", "--id", "approver-b", "--envelope", write("loose.json", strings.Replace(mustRead(t, line), `{"env"`, `{ "env"`, 1))); code != 1 {
		t.Errorf("a non-canonical directory was signed: %s", out)
	}
	pending, err := record.SignEnvelopeAs(approve.DirectoryPayloadType, approve.KeyIDMgmt, bodyOf(t, line), mgmt)
	if err != nil {
		t.Fatal(err)
	}
	pendingFile := write("pending.env", string(pending))
	for _, x := range []approver{b, c} {
		var r struct{ KeyID, Sig string }
		if err := json.Unmarshal([]byte(must(t, x.seed, "directory", "sign", "--id", x.id, "--envelope", pendingFile)), &r); err != nil {
			t.Fatal(err)
		}
		sig, _ := base64.StdEncoding.DecodeString(r.Sig)
		if pending, err = record.AppendSignature(pending, approve.DirectoryPayloadType, record.Signature{KeyID: r.KeyID, Sig: sig}); err != nil {
			t.Fatal(err)
		}
	}
	got, changed, err := approve.Adopt(&held, pending, "dev", approve.Signers{MgmtKeys: []ed25519.PublicKey{mgmt.Public().(ed25519.PublicKey)}})
	if err != nil || !changed {
		t.Fatalf("Adopt: changed %v, %v", changed, err)
	}
	if got.Directory.Version.Counter != 2 || !got.Directory.Approvers[0].PublicKey.Equal(next.pub) || got.Directory.PreviousSHA256 != held.PayloadSHA256 {
		t.Fatalf("the change holds %+v", got.Directory)
	}

	// Add and remove.
	extra := newApprover(t, dir, "approver-d")
	more := must(t, "", "directory", "change", "--from", write("held2.env", string(pending)), "--add", "approver-d:app:"+extra.pubFile, "--remove", "approver-c")
	var d approve.Directory
	if err := json.Unmarshal([]byte(more), &d); err != nil || len(d.Approvers) != 3 || d.Approvers[2].ID != "approver-d" || d.Version.Counter != 3 {
		t.Fatalf("add and remove gave %q: %v", more, err)
	}
	if out, code := run(t, "", "directory", "change", "--from", write("held3.env", string(pending)), "--remove", "approver-zz"); code != 1 {
		t.Errorf("a remove of an unknown approver passed: %s", out)
	}
}

func mustRead(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func bodyOf(t *testing.T, line string) []byte {
	t.Helper()
	return bytes.TrimSuffix([]byte(mustRead(t, line)), []byte("\n"))
}

// TestApproverctlRefusesWhatACellRefuses: show and sign refuse each payload that a cell refuses, with one fixed JSON line.
func TestApproverctlRefusesWhatACellRefuses(t *testing.T) {
	dir := t.TempDir()
	a := newApprover(t, dir, "approver-a")
	mgmt := mgmtKey(t)
	good := func() bundle.Statement {
		return bundle.NewStatement("dev", "cell-a", bundle.Set{Version: bundle.Version{Epoch: 2, Counter: 7}, Components: twoComponents()}, digestA)
	}
	write := func(name, payloadType string, st bundle.Statement) string {
		body, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		env, err := record.SignEnvelopeAs(payloadType, approve.KeyIDMgmt, body, mgmt)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name+".json")
		if err := os.WriteFile(p, env, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	hidden := good()
	hidden.Subject[2].Name = "bundles/cell-a/hidden"
	dup := good()
	dup.Subject[0].Name = "bundles/cell-a/namespaces"
	noRoot := good()
	noRoot.Subject[0].Name = "bundles/cell-a/other"
	cases := map[string]string{
		"a component with no subject": write("hidden", bundle.PayloadType, hidden),
		"a duplicate subject":         write("dup", bundle.PayloadType, dup),
		"no root subject":             write("noroot", bundle.PayloadType, noRoot),
		"another payload type":        write("other", "application/vnd.poc.other+json", good()),
	}
	for name, path := range cases {
		for _, args := range [][]string{{"show", "--envelope", path}, {"sign", "--id", "approver-a", "--envelope", path}} {
			out, code := run(t, a.seed, args...)
			if code != 1 || strings.Count(out, "\n") != 1 || !json.Valid([]byte(out)) {
				t.Errorf("%s, %s: exit %d, output %q; want one JSON error line", name, args[0], code, out)
			}
		}
	}
	// A directory goes to directory sign, not to sign.
	genesis := filepath.Join(dir, "genesis.json")
	b := newApprover(t, dir, "approver-b")
	line := must(t, "", "directory", "init", "--env", "dev", "--approver", "approver-a:platform:"+a.pubFile, "--approver", "approver-b:platform:"+b.pubFile)
	if err := os.WriteFile(genesis, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	sig := must(t, a.seed, "directory", "sign", "--id", "approver-a", "--envelope", genesis)
	var r struct{ KeyID, Sig string }
	if err := json.Unmarshal([]byte(sig), &r); err != nil {
		t.Fatal(err)
	}
	env := filepath.Join(dir, "genesis.env")
	if err := os.WriteFile(env, []byte(must(t, "", "directory", "assemble", "--envelope", genesis, "--sig", "approver-a="+r.Sig)), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, code := run(t, a.seed, "sign", "--id", "approver-a", "--envelope", env); code != 1 {
		t.Errorf("sign took a directory envelope: %s", out)
	}
}

// TestDirectorySignExpect: with --expect, directory sign signs only a payload that equals the expected canonical line.
func TestDirectorySignExpect(t *testing.T) {
	dir := t.TempDir()
	a, b, c := newApprover(t, dir, "approver-a"), newApprover(t, dir, "approver-b"), newApprover(t, dir, "approver-c")
	mgmt := mgmtKey(t)
	line := must(t, "", "directory", "init", "--env", "dev", "--approver", "approver-a:platform:"+a.pubFile, "--approver", "approver-b:platform:"+b.pubFile)
	other := must(t, "", "directory", "init", "--env", "dev", "--approver", "approver-a:platform:"+a.pubFile, "--approver", "approver-b:platform:"+b.pubFile,
		"--approver", "approver-c:app:"+c.pubFile)
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	expect := write("expect.json", line)
	pendingOf := func(l string) string {
		env, err := record.SignEnvelopeAs(approve.DirectoryPayloadType, approve.KeyIDMgmt, bytes.TrimSuffix([]byte(l), []byte("\n")), mgmt)
		if err != nil {
			t.Fatal(err)
		}
		return write("pending-"+strings.ReplaceAll(l[:12], `"`, "")+fmt.Sprint(len(l)), string(env))
	}
	if out := must(t, a.seed, "directory", "sign", "--id", "approver-a", "--envelope", pendingOf(line), "--expect", expect); !strings.Contains(out, `"keyid":"approver-a"`) {
		t.Fatalf("sign of the expected payload printed %q", out)
	}
	if out, code := run(t, a.seed, "directory", "sign", "--id", "approver-a", "--envelope", pendingOf(other), "--expect", expect); code != 1 || strings.Contains(out, `"sig"`) {
		t.Fatalf("sign of a foreign payload: exit %d, %q", code, out)
	}
	if out, code := run(t, a.seed, "directory", "sign", "--id", "approver-a", "--envelope", pendingOf(line), "--expect", filepath.Join(dir, "none.json")); code != 1 {
		t.Fatalf("sign with an unreadable expect file: exit %d, %q", code, out)
	}
}

func TestDirectoryVerify(t *testing.T) {
	dir := t.TempDir()
	mk := func(seed byte) (ed25519.PrivateKey, string) {
		k := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
		return k, base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
	}
	mgmt, mgmtPub := mk(9)
	other, otherPub := mk(8)
	d := approve.Directory{Env: "dev", Version: approve.Version{Epoch: 3, Counter: 5}, Approvers: []approve.Approver{
		{ID: "a", Roles: []string{approve.RolePlatform}, PublicKey: mustPub(mk(1))},
		{ID: "b", Roles: []string{approve.RoleApp}, PublicKey: mustPub(mk(2))}}}
	sign := func(name, id string, k ed25519.PrivateKey) string {
		t.Helper()
		env, err := approve.SignDirectory(d, id, k)
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, env, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	good := sign("good.json", approve.KeyIDMgmt, mgmt)
	byOther := sign("other.json", approve.KeyIDMgmt, other)
	notMgmt := sign("notmgmt.json", "a", mgmt)
	if out := must(t, "", "directory", "verify", "--envelope", good, "--env", "dev", "--mgmt-key", mgmtPub); !strings.Contains(out, `"verified":true`) || !strings.Contains(out, `"counter":5`) {
		t.Errorf("verify printed %q", out)
	}
	if out := must(t, "", "directory", "verify", "--envelope", good, "--env", "dev", "--mgmt-key", otherPub, "--mgmt-key", mgmtPub); !strings.Contains(out, "verified") {
		t.Errorf("the second key does not count: %q", out)
	}
	for name, args := range map[string][]string{
		"another key":   {"--envelope", good, "--env", "dev", "--mgmt-key", otherPub},
		"signed by key": {"--envelope", byOther, "--env", "dev", "--mgmt-key", mgmtPub},
		"not keyid":     {"--envelope", notMgmt, "--env", "dev", "--mgmt-key", mgmtPub},
		"another env":   {"--envelope", good, "--env", "prod", "--mgmt-key", mgmtPub},
		"no key":        {"--envelope", good, "--env", "dev"},
		"bad key":       {"--envelope", good, "--env", "dev", "--mgmt-key", "AAAA"},
	} {
		if out, code := run(t, "", append([]string{"directory", "verify"}, args...)...); code != 1 || strings.Contains(out, "verified") {
			t.Errorf("%s: exit %d, %s", name, code, out)
		}
	}
}

func mustPub(_ ed25519.PrivateKey, b64 string) ed25519.PublicKey {
	raw, _ := base64.StdEncoding.DecodeString(b64)
	return raw
}

// addSignatures appends signatures with the given keyids to an envelope file. The signature bytes are not valid: show reads keyids only.
func addSignatures(t *testing.T, path string, keyIDs ...string) {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var env map[string]any
	if err := json.Unmarshal(data, &env); err != nil {
		t.Fatal(err)
	}
	sigs, _ := env["signatures"].([]any)
	for _, id := range keyIDs {
		s := map[string]any{"sig": base64.StdEncoding.EncodeToString(make([]byte, 64))}
		if id != "" {
			s["keyid"] = id
		}
		sigs = append(sigs, s)
	}
	env["signatures"] = sigs
	if data, err = json.Marshal(env); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestApproverctlShowListsOnlyCountedApprovals(t *testing.T) {
	cases := []struct {
		name  string
		extra []string
		want  string
	}{
		{"mgmtd_only", nil, "approvals: none\nother signatures:\n  mgmtd (not an approval)\n"},
		{"no_keyid_only", []string{""}, "approvals: none\nother signatures:\n  mgmtd (not an approval)\n  no keyid (not an approval)\n"},
		{"approver_and_mgmtd", []string{"approver-a"}, "approvals:\n  approver-a\nother signatures:\n  mgmtd (not an approval)\n"},
		{"duplicate_counts_once", []string{"approver-a", "approver-a"}, "approvals:\n  approver-a\nother signatures:\n  mgmtd (not an approval)\n  approver-a (duplicate, not an approval)\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			path, _, _ := setEnvelope(t, dir, mgmtKey(t), twoComponents(), "harness", bundle.Version{Epoch: 2, Counter: 7})
			addSignatures(t, path, c.extra...)
			out := must(t, "", "show", "--envelope", path)
			if !strings.HasSuffix(out, c.want) {
				t.Errorf("show ends with:\n%s\nwant suffix:\n%s", out, c.want)
			}
			if !strings.Contains(c.want, "approvals: none") && strings.Contains(out, "approvals: none") {
				t.Errorf("show says none:\n%s", out)
			}
		})
	}
}

// TestKeysetAndKeyChangeSignNeedExpect: keyset sign and keychange sign sign only the payload bytes that the expect file holds, refuse a
// call with no --expect before they read a seed, and keychange sign refuses a statement that mgmtd would not list.
func TestKeysetAndKeyChangeSignNeedExpect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	a := newApprover(t, dir, "approver-a")
	_, recKey, _ := ed25519.GenerateKey(rand.Reader)
	set := keyset.Set{Class: keyset.ClassMgmtKeys, Env: "dev", Version: keyset.Version{Epoch: 1, Counter: 1}, Keys: []keyset.Key{
		{ID: keyset.MgmtKeyID(a.pub), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(a.pub)}}}
	env, err := keyset.Sign(set, "mgmtd", recKey)
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := record.Signatures(env, keyset.PayloadType)
	if err != nil {
		t.Fatal(err)
	}
	envPath := filepath.Join(dir, "set.env")
	expect := filepath.Join(dir, "expect.json")
	other := filepath.Join(dir, "other.json")
	for p, b := range map[string][]byte{envPath: env, expect: append(append([]byte{}, body...), '\n'), other: []byte(`{"class":"mgmt-keys"}`)} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := must(t, a.seed, "keyset", "sign", "--id", "approver-a", "--envelope", envPath, "--expect", expect)
	var res struct{ KeyID, Sig string }
	if err := json.Unmarshal([]byte(out), &res); err != nil || res.KeyID != "approver-a" {
		t.Fatalf("keyset sign printed %q", out)
	}
	sig, _ := base64.StdEncoding.DecodeString(res.Sig)
	if !record.VerifySignature(keyset.PayloadType, body, record.Signature{KeyID: "approver-a", Sig: sig}, a.pub) {
		t.Fatal("the signature does not verify over the key set payload")
	}
	for name, args := range map[string][]string{
		"no expect":    {"keyset", "sign", "--id", "approver-a", "--envelope", envPath},
		"other expect": {"keyset", "sign", "--id", "approver-a", "--envelope", envPath, "--expect", other},
		"id mgmtd":     {"keyset", "sign", "--id", "mgmtd", "--envelope", envPath, "--expect", expect},
	} {
		if o, code := run(t, a.seed, args...); code != 1 || strings.Contains(o, `"sig"`) || strings.Contains(o, approve.SeedPrefix) {
			t.Errorf("%s: exit %d, %s", name, code, o)
		}
	}

	kc := approve.KeyChange{Env: "dev", Cell: "dev-cell-1", Record: approve.KeyChangeRecord{Epoch: 1, Counter: 4}, JWKSSHA256: strings.Repeat("a", 64),
		Added: []string{"k1", "k2", "k3"}, HeldAt: "2026-12-02T10:00:00Z"}
	canon, err := kc.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	stmt := filepath.Join(dir, "statement.json")
	kexpect := filepath.Join(dir, "kexpect.json")
	spaced := filepath.Join(dir, "spaced.json")
	for p, b := range map[string][]byte{stmt: append(append([]byte{}, canon...), '\n'), kexpect: canon, spaced: []byte(strings.Replace(string(canon), ",", ", ", 1))} {
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out = must(t, a.seed, "keychange", "sign", "--id", "approver-a", "--statement", stmt, "--expect", kexpect)
	if err := json.Unmarshal([]byte(out), &res); err != nil {
		t.Fatalf("keychange sign printed %q", out)
	}
	sig, _ = base64.StdEncoding.DecodeString(res.Sig)
	if !record.VerifySignature(approve.KeyChangePayloadType, canon, record.Signature{KeyID: "approver-a", Sig: sig}, a.pub) {
		t.Fatal("the signature does not verify over the statement bytes")
	}
	for name, args := range map[string][]string{
		"no expect":      {"keychange", "sign", "--id", "approver-a", "--statement", stmt},
		"another expect": {"keychange", "sign", "--id", "approver-a", "--statement", stmt, "--expect", other},
		"not canonical":  {"keychange", "sign", "--id", "approver-a", "--statement", spaced, "--expect", spaced},
	} {
		if o, code := run(t, a.seed, args...); code != 1 || strings.Contains(o, `"sig"`) {
			t.Errorf("%s: exit %d, %s", name, code, o)
		}
	}
}
