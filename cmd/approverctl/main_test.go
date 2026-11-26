package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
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

func TestApproverctlShowPrintsItem(t *testing.T) {
	dir := t.TempDir()
	path, _, _ := setEnvelope(t, dir, mgmtKey(t), twoComponents(), "harness", bundle.Version{Epoch: 2, Counter: 7})
	appOnly := filepath.Join(dir, "base-app.json")
	if err := os.WriteFile(appOnly, []byte(`{"apps-sample":"`+digestB+`","namespaces":"`+digestB+`","gone":"`+digestA+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	out := must(t, "", "show", "--envelope", path, "--base", appOnly)
	for _, want := range []string{"kind: bundle set", "env: dev", "target: cell-a", "version: 2.7", "author: harness", "floor: 2.7",
		"apps-sample class=app changed digest=" + digestA, "namespaces class=platform same", "gone class=unknown removed",
		"role needed: platform", "signature mgmtd"} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	// Only an app component changes: any role may approve.
	if err := os.WriteFile(appOnly, []byte(`{"apps-sample":"`+digestB+`","namespaces":"`+digestB+`"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out = must(t, "", "show", "--envelope", path, "--base", appOnly); !strings.Contains(out, "role needed: any role") || !strings.Contains(out, "changed: 1\n") {
		t.Errorf("app-only change:\n%s", out)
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
			if strings.Contains(out, bad) && tc.name != "missing file" {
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
	got, changed, err := approve.Adopt(&held, pending, "dev", []ed25519.PublicKey{mgmt.Public().(ed25519.PublicKey)})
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
