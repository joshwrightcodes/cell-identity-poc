package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyseed"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const testEnv = "dev"

// run runs keysetctl with stdin and returns standard output and the exit code.
func run(t *testing.T, stdin string, args ...string) (string, int) {
	t.Helper()
	out, _, code := runErr(t, stdin, args...)
	return out, code
}

// runErr is run with standard error.
func runErr(t *testing.T, stdin string, args ...string) (string, string, int) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := execute(args, strings.NewReader(stdin), &out, &errOut)
	return out.String(), errOut.String(), code
}

func mustRun(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, code := run(t, stdin, args...)
	if code != 0 {
		t.Fatalf("keysetctl %v: exit %d, output %s", args, code, out)
	}
	return out
}

// errorLine returns the error text of one JSON error line, and fails when the output has another form.
func errorLine(t *testing.T, out string) string {
	t.Helper()
	lines := strings.Split(strings.TrimRight(out, "\n"), "\n")
	if len(lines) != 1 {
		t.Fatalf("want one line, got %q", out)
	}
	var rec map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &rec); err != nil || rec["level"] != "ERROR" || rec["msg"] != "keysetctl failed" {
		t.Fatalf("not an error line: %q", out)
	}
	s, _ := rec["error"].(string)
	return s
}

func seedLine(k ed25519.PrivateKey) string { return keyseed.Format(SeedPrefix, k) + "\n" }

func pubText(k ed25519.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(k.Public().(ed25519.PublicKey))
}

func gen(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func write(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// recoveryKeys makes five keys.
func recoveryKeys(t *testing.T) []ed25519.PrivateKey {
	t.Helper()
	var ks []ed25519.PrivateKey
	for range 5 {
		ks = append(ks, gen(t))
	}
	return ks
}

// genesisSet builds the genesis of the recovery class through the command.
func genesisSet(t *testing.T, ks []ed25519.PrivateKey) string {
	t.Helper()
	args := []string{"build", "--class", "recovery", "--env", testEnv, "--genesis"}
	for _, k := range ks {
		args = append(args, "--add", pubText(k))
	}
	return mustRun(t, "", args...)
}

// envelopeOf signs the payload bytes of body with each key, in order.
func envelopeOf(t *testing.T, payloadType string, body []byte, signers map[string]ed25519.PrivateKey, order ...string) []byte {
	t.Helper()
	var sigs []record.Signature
	for _, id := range order {
		env, err := record.SignEnvelopeAs(payloadType, id, body, signers[id])
		if err != nil {
			t.Fatal(err)
		}
		_, s, err := record.Signatures(env, payloadType)
		if err != nil {
			t.Fatal(err)
		}
		sigs = append(sigs, s...)
	}
	env, err := record.Assemble(payloadType, body, sigs)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func recoverySigners(ks []ed25519.PrivateKey) map[string]ed25519.PrivateKey {
	m := map[string]ed25519.PrivateKey{"mgmtd": gen2()}
	for i, k := range ks {
		m["recovery-"+string(rune('1'+i))] = k
	}
	return m
}

func gen2() ed25519.PrivateKey {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	return k
}

// heldRecovery writes the held recovery envelope and returns its path.
func heldRecovery(t *testing.T, dir string, ks []ed25519.PrivateKey) string {
	t.Helper()
	body := []byte(strings.TrimSpace(genesisSet(t, ks)))
	return write(t, dir, "held.env", envelopeOf(t, keyset.PayloadType, body, recoverySigners(ks), "recovery-1"))
}

func TestKeysetctlShowPrintsChange(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	held := heldRecovery(t, dir, ks)
	fresh := gen(t)
	next := mustRun(t, "", "build", "--class", "recovery", "--from", held, "--replace", "recovery-2="+pubText(fresh))
	signers := recoverySigners(ks)
	signers["recovery-2"] = fresh
	env := write(t, dir, "next.env", envelopeOf(t, keyset.PayloadType, []byte(strings.TrimSpace(next)), signers, "mgmtd", "recovery-1", "recovery-3", "recovery-2"))

	out := mustRun(t, "", "show", "--envelope", env, "--held", held)
	for _, want := range []string{"class: recovery", "env: dev", "version: 1.2", "added: 1", "removed: 1",
		"recovery-1 ed25519", "recovery-2 ed25519", "mgmtd role=mgmtd", "recovery-1 role=recovery", "recovery-2 role=recovery"} {
		if !strings.Contains(out, want) {
			t.Errorf("show lacks %q:\n%s", want, out)
		}
	}
	marks := map[string]int{}
	for _, line := range strings.Split(out, "\n") {
		for _, m := range []string{" added", " removed", " same"} {
			if strings.HasPrefix(line, "  recovery-") && strings.HasSuffix(line, m) {
				marks[strings.TrimSpace(m)]++
			}
		}
	}
	if marks["added"] != 1 || marks["removed"] != 1 || marks["same"] != 4 {
		t.Errorf("marks %v, want 1 added, 1 removed and 4 same:\n%s", marks, out)
	}
	if all := mustRun(t, "", "show", "--envelope", env); !strings.Contains(all, "added: 5") || !strings.Contains(all, "removed: 0") {
		t.Errorf("show without --held:\n%s", all)
	}
}

func TestKeysetctlSignsExactPayload(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	// A payload with white space that a second encode would change.
	var set keyset.Set
	if err := json.Unmarshal([]byte(genesisSet(t, ks)), &set); err != nil {
		t.Fatal(err)
	}
	body, err := json.MarshalIndent(set, "", "    ")
	if err != nil {
		t.Fatal(err)
	}
	env := write(t, dir, "set.env", envelopeOf(t, keyset.PayloadType, body, recoverySigners(ks), "mgmtd"))
	out := mustRun(t, seedLine(ks[2]), "sign", "--id", "recovery-3", "--envelope", env)
	var got struct{ KeyID, Sig string }
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.KeyID != "recovery-3" {
		t.Fatalf("sign printed %q", out)
	}
	raw, err := base64.StdEncoding.DecodeString(got.Sig)
	if err != nil {
		t.Fatal(err)
	}
	if !record.VerifySignature(keyset.PayloadType, body, record.Signature{KeyID: got.KeyID, Sig: raw}, ks[2].Public().(ed25519.PublicKey)) {
		t.Error("the signature does not cover the exact payload bytes")
	}
	canon, _ := json.Marshal(set)
	if record.VerifySignature(keyset.PayloadType, canon, record.Signature{Sig: raw}, ks[2].Public().(ed25519.PublicKey)) {
		t.Error("the signature covers an encoded copy of the payload")
	}
	merged, err := record.AppendSignature(mustRead(t, env), keyset.PayloadType, record.Signature{KeyID: got.KeyID, Sig: raw})
	if err != nil {
		t.Fatal(err)
	}
	if _, sigs, err := keyset.Parse(merged); err != nil || len(sigs) != 2 {
		t.Errorf("the merged envelope: %v", err)
	}

	st := mustRun(t, "", "epoch", "build", "--env", testEnv, "--epoch", "2")
	senv := write(t, dir, "st.env", envelopeOf(t, keyset.EpochPayloadType, []byte(strings.TrimSpace(st)), map[string]ed25519.PrivateKey{"mgmtd": gen(t)}, "mgmtd"))
	out = mustRun(t, seedLine(ks[0]), "sign", "--id", "recovery-1", "--envelope", senv)
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.KeyID != "recovery-1" {
		t.Fatalf("sign of a statement printed %q", out)
	}
	if show := mustRun(t, "", "epoch", "show", "--envelope", senv); !strings.Contains(show, "epoch: 2") || !strings.Contains(show, "mgmtd role=mgmtd") {
		t.Errorf("epoch show:\n%s", show)
	}
	for _, id := range []string{"mgmtd", "approver-a", "recovery-6", ""} {
		if o, code := run(t, seedLine(ks[0]), "sign", "--id", id, "--envelope", env); code != 1 || strings.Contains(errorLine(t, o), "approver-a") {
			t.Errorf("sign --id %q: exit %d, %s", id, code, o)
		}
	}
}

func mustRead(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestKeysetctlReadsOneSeed(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	env := write(t, dir, "set.env", envelopeOf(t, keyset.PayloadType, []byte(strings.TrimSpace(genesisSet(t, ks))), recoverySigners(ks), "mgmtd"))
	set := write(t, dir, "set.json", []byte(genesisSet(t, ks)))
	one, two := seedLine(ks[0]), seedLine(ks[0])+seedLine(ks[1])
	for _, args := range [][]string{{"pub"}, {"sign", "--id", "recovery-1", "--envelope", env}, {"pop", "--id", "recovery-1", "--set", set}} {
		if _, code := run(t, one, args...); code != 0 {
			t.Fatalf("%v with one seed: exit %d", args, code)
		}
		for _, in := range []string{two, one + one, one + "\n"} {
			out, code := run(t, in, args...)
			if code != 1 {
				t.Fatalf("%v with %d lines: exit %d, want 1", args, strings.Count(in, "\n"), code)
			}
			errorLine(t, out)
		}
	}
}

func TestKeysetctlErrorsCarryNoInput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	const mark = "SECRETMARK"
	badEnvelope := write(t, dir, "bad.env", []byte(`{"payloadType":"`+keyset.PayloadType+`","payload":"`+base64.StdEncoding.EncodeToString([]byte(`{"class":"`+mark+`"}`))+`","signatures":[{"keyid":"`+mark+`","sig":"`+mark+`"}]}`))
	notJSON := write(t, dir, "not.json", []byte(mark+mark))
	other := write(t, dir, "other.env", []byte(`{"payloadType":"`+mark+`","payload":"","signatures":[]}`))
	held := heldRecovery(t, dir, ks)
	seedMark := SeedPrefix + mark + "\n"
	for _, tc := range []struct {
		stdin string
		args  []string
	}{
		{seedMark, []string{"pub"}},
		{seedMark, []string{"sign", "--id", "recovery-1", "--envelope", held}},
		{seedMark, []string{"pop", "--id", "recovery-1", "--set", notJSON}},
		{"", []string{"show", "--envelope", badEnvelope}},
		{"", []string{"show", "--envelope", notJSON}},
		{"", []string{"show", "--envelope", other}},
		{"", []string{"show", "--envelope", held, "--held", badEnvelope}},
		{seedLine(ks[0]), []string{"sign", "--id", "recovery-1", "--envelope", badEnvelope}},
		{seedLine(ks[0]), []string{"sign", "--id", "recovery-1", "--envelope", filepath.Join(dir, mark+"-missing")}},
		{"", []string{"build", "--class", "recovery", "--from", badEnvelope, "--replace", mark + "=" + mark}},
		{"", []string{"build", "--class", "recovery", "--from", held, "--replace", "recovery-1=" + mark}},
		{"", []string{"build", "--class", mark, "--env", testEnv, "--genesis", "--add", mark}},
		{"", []string{"epoch", "build", "--env", mark, "--epoch", "1"}},
		{"", []string{"epoch", "build", "--env", testEnv, "--epoch", mark}},
		{"", []string{"epoch", "show", "--envelope", badEnvelope}},
		{"", []string{"--" + mark}},
		{"", []string{"pub", mark}},
		{"", []string{mark}},
		{"", []string{"keygen", "--public-file", held}},
		{"", []string{"keygen", "--public-file", filepath.Join(dir, mark, "x", "y.pub")}},
	} {
		out, code := run(t, tc.stdin, tc.args...)
		if code != 1 {
			t.Errorf("%v: exit %d, want 1: %s", tc.args, code, out)
			continue
		}
		msg := errorLine(t, out)
		if strings.Contains(out, mark) || strings.Contains(out, "ED25519-SEED") || strings.Contains(msg, pubText(ks[0])) {
			t.Errorf("%v: the error line holds input: %s", tc.args, out)
		}
	}
}

// testRoot makes a self-signed CA root of the trust domain of testEnv.
func testRoot(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	u, _ := url.Parse("spiffe://" + testEnv + ".env.poc.internal")
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "root"}, NotBefore: notBefore, NotAfter: notAfter,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{u}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

func TestKeysetctlBuildRules(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	held := heldRecovery(t, dir, ks)
	heldSet, _, err := keyset.Parse(mustRead(t, held))
	if err != nil {
		t.Fatal(err)
	}
	decode := func(out string) keyset.Set {
		t.Helper()
		var s keyset.Set
		if err := record.DecodeStrict([]byte(out), &s); err != nil {
			t.Fatalf("not a set: %q", out)
		}
		return s
	}

	// A recovery change replaces one key, keeps the epoch, takes the next counter and names the held digest.
	fresh := gen(t)
	next := decode(mustRun(t, "", "build", "--class", "recovery", "--from", held, "--replace", "recovery-4="+pubText(fresh)))
	if next.Version != (keyset.Version{Epoch: 1, Counter: 2}) || next.PreviousSHA256 != heldSet.PayloadSHA256 || len(next.Keys) != 5 {
		t.Errorf("recovery change: %+v", next)
	}
	diff := 0
	for i, k := range next.Keys {
		if k.Data != heldSet.Set.Keys[i].Data {
			diff++
			if k.ID != "recovery-4" || k.Data != pubText(fresh) {
				t.Errorf("replaced key %+v", k)
			}
		}
	}
	if diff != 1 {
		t.Errorf("%d keys differ, want 1", diff)
	}

	rootA := testRoot(t, time.Now().Add(-time.Hour), time.Now().Add(48*time.Hour))
	rootB := testRoot(t, time.Now().Add(-time.Hour), time.Now().Add(72*time.Hour))
	rootC := testRoot(t, time.Now().Add(-time.Hour), time.Now().Add(96*time.Hour))
	rootOld := testRoot(t, time.Now().Add(-48*time.Hour), time.Now().Add(-time.Hour))
	mgmtA, mgmtB, mgmtC := pubText(gen(t)), pubText(gen(t)), pubText(gen(t))

	genesis := func(class string, keys ...string) string {
		args := []string{"build", "--class", class, "--env", testEnv, "--genesis"}
		for _, k := range keys {
			args = append(args, "--add", k)
		}
		return strings.TrimSpace(mustRun(t, "", args...))
	}
	envelopeFile := func(name, body string) string {
		return write(t, dir, name, envelopeOf(t, keyset.PayloadType, []byte(body), map[string]ed25519.PrivateKey{"mgmtd": gen(t)}, "mgmtd"))
	}
	// A held env-roots set that keeps an expired root: built by hand, because the signing path refuses it.
	var oldSet keyset.Set
	oldSet.Class, oldSet.Env, oldSet.Version = keyset.ClassEnvRoots, testEnv, keyset.Version{Epoch: 1, Counter: 3}
	for _, r := range []string{rootA, rootOld} {
		k, err := keyOf(keyset.ClassEnvRoots, "", r)
		if err != nil {
			t.Fatal(err)
		}
		oldSet.Keys = append(oldSet.Keys, k)
	}
	if oldSet.Keys[0].ID > oldSet.Keys[1].ID {
		oldSet.Keys[0], oldSet.Keys[1] = oldSet.Keys[1], oldSet.Keys[0]
	}
	oldBody, _ := json.Marshal(oldSet)
	rootsOld := envelopeFile("roots-old.env", string(oldBody))
	rootsOne := envelopeFile("roots-one.env", genesis("env-roots", rootA))
	rootsTwo := envelopeFile("roots-two.env", genesis("env-roots", rootA, rootB))
	mgmtOne := envelopeFile("mgmt-one.env", genesis("mgmt-keys", mgmtA))
	mgmtTwo := envelopeFile("mgmt-two.env", genesis("mgmt-keys", mgmtA, mgmtB))

	rootIDOf := func(r string) string {
		k, err := keyOf(keyset.ClassEnvRoots, "", r)
		if err != nil {
			t.Fatal(err)
		}
		return k.ID
	}

	for _, tc := range []struct {
		name     string
		args     []string
		wantKeys int // 0 for a refusal
		check    func(keyset.Set)
	}{
		{"recovery_add", []string{"--class", "recovery", "--from", held, "--add", pubText(fresh)}, 0, nil},
		{"recovery_remove", []string{"--class", "recovery", "--from", held, "--remove", "recovery-1"}, 0, nil},
		{"recovery_replace_unknown", []string{"--class", "recovery", "--from", held, "--replace", "recovery-9=" + pubText(fresh)}, 0, nil},
		{"recovery_replace_same_key", []string{"--class", "recovery", "--from", held, "--replace", "recovery-1=" + pubText(ks[1])}, 0, nil},
		{"class_mismatch", []string{"--class", "mgmt-keys", "--from", held, "--add", mgmtA}, 0, nil},
		{"two_changes", []string{"--class", "mgmt-keys", "--from", mgmtOne, "--add", mgmtB, "--remove", "x"}, 0, nil},
		{"no_change", []string{"--class", "mgmt-keys", "--from", mgmtOne}, 0, nil},
		{"mgmt_replace", []string{"--class", "mgmt-keys", "--from", mgmtOne, "--replace", "x=" + mgmtB}, 0, nil},
		{"mgmt_add", []string{"--class", "mgmt-keys", "--from", mgmtOne, "--add", mgmtB}, 2, nil},
		{"mgmt_add_third", []string{"--class", "mgmt-keys", "--from", mgmtTwo, "--add", mgmtC}, 0, nil},
		{"mgmt_remove_last", []string{"--class", "mgmt-keys", "--from", mgmtOne, "--remove", "sha256:0000000000000000"}, 0, nil},
		{"mgmt_remove_one", []string{"--class", "mgmt-keys", "--from", mgmtTwo, "--remove", "FIRST"}, 1, nil},
		{"roots_add", []string{"--class", "env-roots", "--from", rootsOne, "--add", rootB}, 2, nil},
		{"roots_add_third", []string{"--class", "env-roots", "--from", rootsTwo, "--add", rootC}, 0, nil},
		{"roots_add_expired", []string{"--class", "env-roots", "--from", rootsOne, "--add", rootOld}, 0, nil},
		{"roots_add_held", []string{"--class", "env-roots", "--from", rootsOne, "--add", rootA}, 0, nil},
		{"roots_drop_expired", []string{"--class", "env-roots", "--from", rootsOld, "--add", rootB}, 2, func(s keyset.Set) {
			for _, k := range s.Keys {
				if k.ID == rootIDOf(rootOld) {
					t.Error("the expired root stays in the set")
				}
			}
		}},
		{"roots_remove_leaves_none", []string{"--class", "env-roots", "--from", rootsOld, "--remove", rootIDOf(rootA)}, 0, nil},
	} {
		args := append([]string{"build"}, tc.args...)
		for i, a := range args {
			if a == "FIRST" {
				var s keyset.Set
				if h, _, err := keyset.Parse(mustRead(t, mgmtTwo)); err == nil {
					s = h.Set
				}
				args[i] = s.Keys[0].ID
			}
		}
		out, code := run(t, "", args...)
		if tc.wantKeys == 0 {
			if code != 1 {
				t.Errorf("%s: exit %d, want a refusal: %s", tc.name, code, out)
			} else {
				errorLine(t, out)
			}
			continue
		}
		if code != 0 {
			t.Errorf("%s: exit %d: %s", tc.name, code, out)
			continue
		}
		s := decode(out)
		if len(s.Keys) != tc.wantKeys {
			t.Errorf("%s: %d keys, want %d", tc.name, len(s.Keys), tc.wantKeys)
		}
		if s.Version.Counter == 1 || s.PreviousSHA256 == "" {
			t.Errorf("%s: version %+v, previous %q", tc.name, s.Version, s.PreviousSHA256)
		}
		if tc.check != nil {
			tc.check(s)
		}
	}

	// A genesis needs five recovery keys, and the proofs of possession pass keyset.Genesis.
	if _, code := run(t, "", "build", "--class", "recovery", "--env", testEnv, "--genesis", "--add", pubText(ks[0])); code != 1 {
		t.Error("a genesis of one recovery key is accepted")
	}
	setFile := write(t, dir, "genesis.json", []byte(genesisSet(t, ks)))
	var pops [][]byte
	for i, k := range ks {
		id := "recovery-" + string(rune('1'+i))
		pops = append(pops, []byte(strings.TrimSpace(mustRun(t, seedLine(k), "pop", "--id", id, "--set", setFile))))
	}
	if _, err := keyset.Genesis(pops[0], testEnv, pops); err != nil {
		t.Errorf("the genesis with its proofs: %v", err)
	}
	if out, code := run(t, seedLine(ks[1]), "pop", "--id", "recovery-1", "--set", setFile); code != 1 {
		t.Errorf("pop accepts a seed of another key: %s", out)
	}

	// keygen writes a seed that pub reads back to the public file.
	pubFile := filepath.Join(dir, "k.pub")
	seed := mustRun(t, "", "keygen", "--public-file", pubFile)
	if !strings.HasPrefix(seed, SeedPrefix) || strings.TrimSpace(mustRun(t, seed, "pub")) != strings.TrimSpace(string(mustRead(t, pubFile))) {
		t.Error("keygen and pub disagree")
	}
	if _, code := run(t, "", "keygen", "--public-file", pubFile); code != 1 {
		t.Error("keygen overwrites a public file")
	}
	if _, err := keyseed.Parse(approve.SeedPrefix, strings.NewReader(seed)); err == nil {
		t.Error("a recovery seed parses as an approver seed")
	}
}

func TestKeysetctlSignExpect(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	held := heldRecovery(t, dir, ks)
	built := mustRun(t, "", "build", "--class", "recovery", "--from", held, "--replace", "recovery-2="+pubText(gen(t)))
	change := write(t, dir, "change.json", []byte(built))
	signers := recoverySigners(ks)
	good := write(t, dir, "good.env", envelopeOf(t, keyset.PayloadType, []byte(strings.TrimSpace(built)), signers, "mgmtd"))
	// Another set: the same change with the key of index 5 swapped.
	other := mustRun(t, "", "build", "--class", "recovery", "--from", held, "--replace", "recovery-5="+pubText(gen(t)))
	bad := write(t, dir, "bad.env", envelopeOf(t, keyset.PayloadType, []byte(strings.TrimSpace(other)), signers, "mgmtd"))
	st := mustRun(t, "", "epoch", "build", "--env", testEnv, "--epoch", "2")
	badStatement := write(t, dir, "st.env", envelopeOf(t, keyset.EpochPayloadType, []byte(strings.TrimSpace(st)), signers, "mgmtd"))

	out, errOut, code := runErr(t, seedLine(ks[0]), "sign", "--id", "recovery-1", "--envelope", good, "--expect", change)
	if code != 0 || errOut != "" || !strings.Contains(out, `"keyid":"recovery-1"`) {
		t.Fatalf("sign with a matching --expect: exit %d, %s, %s", code, out, errOut)
	}
	for _, env := range []string{bad, badStatement} {
		out, _, code = runErr(t, seedLine(ks[0]), "sign", "--id", "recovery-1", "--envelope", env, "--expect", change)
		if code != 1 || strings.Contains(out, `"sig"`) {
			t.Fatalf("sign over another payload: exit %d, %s", code, out)
		}
		errorLine(t, out)
	}
	if out, _, code = runErr(t, seedLine(ks[0]), "sign", "--id", "recovery-1", "--envelope", good, "--expect", filepath.Join(dir, "none")); code != 1 {
		t.Fatalf("sign with a missing --expect file: exit %d, %s", code, out)
	}
	out, errOut, code = runErr(t, seedLine(ks[0]), "sign", "--id", "recovery-1", "--envelope", bad)
	if code != 0 || !strings.Contains(errOut, "warning") || strings.Contains(out, "warning") {
		t.Fatalf("sign without --expect: exit %d, stdout %s, stderr %s", code, out, errOut)
	}
}

// TestKeysetctlGenesisOneSeedPerKey: one seed gives the proof of possession and the signatures over the genesis sets of the other
// classes, and the signatures join into envelopes that keyset.Genesis and keyset.GenesisSigned accept.
func TestKeysetctlGenesisOneSeedPerKey(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	recovery := write(t, dir, "recovery.json", []byte(genesisSet(t, ks)))
	mgmt := write(t, dir, "mgmt-keys.json", []byte(mustRun(t, "", "build", "--class", "mgmt-keys", "--env", testEnv, "--genesis", "--add", pubText(gen(t)))))
	var proofs [][]byte
	sigArgs := []string{"assemble", "--set", mgmt}
	for i, k := range ks {
		id := "recovery-" + string(rune('1'+i))
		args := []string{"genesis", "--id", id, "--recovery", recovery, "--pop"}
		if i < 3 {
			args = append(args, "--sign", mgmt)
		}
		var res struct {
			Pop  json.RawMessage `json:"pop"`
			Sigs []struct{ Class, Sig string }
		}
		if err := json.Unmarshal([]byte(mustRun(t, seedLine(k), args...)), &res); err != nil {
			t.Fatal(err)
		}
		proofs = append(proofs, res.Pop)
		if i < 3 {
			if len(res.Sigs) != 1 || res.Sigs[0].Class != "mgmt-keys" {
				t.Fatalf("%s signed %+v, want the mgmt-keys set", id, res.Sigs)
			}
			sigArgs = append(sigArgs, "--sig", id+"="+res.Sigs[0].Sig)
		} else if len(res.Sigs) != 0 {
			t.Fatalf("%s signed %+v with no --sign", id, res.Sigs)
		}
	}
	rh, err := keyset.Genesis(proofs[0], testEnv, proofs)
	if err != nil {
		t.Fatalf("keyset.Genesis refused the proofs: %v", err)
	}
	mgmtEnv := []byte(mustRun(t, "", sigArgs...))
	if _, err := keyset.GenesisSigned(mgmtEnv, testEnv, keyset.Trust{Recovery: &rh}); err != nil {
		t.Fatalf("keyset.GenesisSigned refused the assembled set: %v", err)
	}

	t.Run("a seed of another key signs nothing", func(t *testing.T) {
		t.Parallel()
		out, _, code := runErr(t, seedLine(gen(t)), "genesis", "--id", "recovery-1", "--recovery", recovery, "--pop", "--sign", mgmt)
		if code != 1 || strings.Contains(out, `"sigs"`) {
			t.Fatalf("exit %d, %s", code, out)
		}
		errorLine(t, out)
	})
	t.Run("the sets must be genesis sets of another class", func(t *testing.T) {
		t.Parallel()
		next := write(t, dir, "next.json", []byte(mustRun(t, "", "build", "--class", "recovery", "--from", heldRecovery(t, dir, ks), "--replace", "recovery-2="+pubText(gen(t)))))
		for _, args := range [][]string{{"--sign", recovery}, {"--sign", next}, {"--sign", mgmt, "--sign", mgmt}, {}} {
			out, _, code := runErr(t, seedLine(ks[0]), append([]string{"genesis", "--id", "recovery-1", "--recovery", recovery}, args...)...)
			if code != 1 {
				t.Errorf("%v: exit %d, %s", args, code, out)
			}
		}
	})
}

// TestKeysetctlSignsDirectoryAndRebuiltStatement: sign takes an approver directory under a recovery ID, and epoch build with
// --issued-at rebuilds the bytes of a statement that another party proposed.
func TestKeysetctlSignsDirectoryAndRebuiltStatement(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ks := recoveryKeys(t)
	mgmtKey := gen(t)
	a, b := gen(t), gen(t)
	d := approve.Directory{Env: testEnv, Version: approve.Version{Epoch: 1, Counter: 1}, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{"platform"}, PublicKey: a.Public().(ed25519.PublicKey)},
		{ID: "approver-b", Roles: []string{"app"}, PublicKey: b.Public().(ed25519.PublicKey)}}}
	env, err := approve.SignDirectory(d, approve.KeyIDMgmt, mgmtKey)
	if err != nil {
		t.Fatal(err)
	}
	body, _, err := record.Signatures(env, approve.DirectoryPayloadType)
	if err != nil {
		t.Fatal(err)
	}
	envPath := write(t, dir, "dir.env", env)
	want := write(t, dir, "want.json", body)
	out := mustRun(t, seedLine(ks[0]), "sign", "--id", "recovery-1", "--envelope", envPath, "--expect", want)
	var sig struct{ KeyID, Sig string }
	if err := json.Unmarshal([]byte(out), &sig); err != nil || sig.KeyID != "recovery-1" {
		t.Fatalf("sign: %s", out)
	}
	raw, _ := base64.StdEncoding.DecodeString(sig.Sig)
	if !record.VerifySignature(approve.DirectoryPayloadType, body, record.Signature{KeyID: "recovery-1", Sig: raw}, ks[0].Public().(ed25519.PublicKey)) {
		t.Fatal("the signature does not verify over the directory payload")
	}
	other := write(t, dir, "other.json", []byte(`{"env":"dev"}`))
	if o, _, code := runErr(t, seedLine(ks[0]), "sign", "--id", "recovery-1", "--envelope", envPath, "--expect", other); code != 1 || strings.Contains(o, `"sig"`) {
		t.Fatalf("sign over another payload: exit %d, %s", code, o)
	}

	at := "2026-12-02T10:11:12Z"
	built := mustRun(t, "", "epoch", "build", "--env", testEnv, "--epoch", "3", "--issued-at", at+"")
	var st keyset.Statement
	if err := json.Unmarshal([]byte(built), &st); err != nil || st.Epoch != 3 || st.IssuedAt.Format(time.RFC3339) != at {
		t.Fatalf("epoch build --issued-at: %s", built)
	}
	if o, code := run(t, "", "epoch", "build", "--env", testEnv, "--epoch", "3", "--issued-at", "yesterday"); code != 1 {
		t.Fatalf("a bad --issued-at: exit %d, %s", code, o)
	}
}
