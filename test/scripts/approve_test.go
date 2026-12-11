package scripts

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const (
	apDigestA = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	apDigestB = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	apOpID    = "cccccccccccccccccccccccccccccccc"
)

// fakeBundle answers `bundle pending|get|approve --target <t>` as mgmtd does, from files in $STUB_DIR/mgmt: pending-<t>.json (the
// PendingBundle) and get-<t>.json (the last set). An approval is checked against the pending envelope and the approver key of the held
// directory, as mgmtd checks it, and is kept in approved-<t>.json. STUB_APPROVE_WAITING makes the answer say that the set waits.
func fakeBundle(dir string, args []string, in io.Reader, out io.Writer) int {
	target, id := "", ""
	for i := 2; i+1 < len(args); i++ {
		switch args[i] {
		case "--target":
			target = args[i+1]
		case "--id":
			id = args[i+1]
		}
	}
	read := func(name string) ([]byte, bool) {
		b, err := os.ReadFile(filepath.Join(dir, name+"-"+target+".json"))
		return b, err == nil
	}
	switch args[1] {
	case "pending", "get":
		b, ok := read(args[1])
		if !ok {
			return fakeFail(out, "payload_invalid no_pending")
		}
		fmt.Fprintf(out, "%s\n", bytes.TrimSpace(b))
		return 0
	case "approve":
		raw, _ := io.ReadAll(in)
		sig, err := base64.StdEncoding.Strict().DecodeString(strings.TrimSpace(string(raw)))
		if err != nil || len(sig) != ed25519.SignatureSize {
			return fakeFail(out, "bundle approve needs the signature as standard base64 on standard input")
		}
		pb, ok := read("pending")
		if !ok {
			return fakeFail(out, "payload_invalid no_pending")
		}
		var pending struct {
			Envelope json.RawMessage `json:"envelope"`
		}
		if json.Unmarshal(pb, &pending) != nil {
			return fakeFail(out, "pending unreadable")
		}
		body, _, err := record.Signatures(pending.Envelope, bundle.PayloadType)
		if err != nil {
			return fakeFail(out, "pending envelope unreadable")
		}
		held, err := os.ReadFile(filepath.Join(dir, "held.env"))
		if err != nil {
			return fakeFail(out, "approval_missing no_directory")
		}
		h, _, err := approve.ParseDirectory(held)
		if err != nil {
			return fakeFail(out, "held directory unreadable")
		}
		var pub ed25519.PublicKey
		for _, a := range h.Directory.Approvers {
			if a.ID == id {
				pub = a.PublicKey
			}
		}
		if pub == nil {
			return fakeFail(out, "approval_missing unknown_approver")
		}
		if !record.VerifySignature(bundle.PayloadType, body, record.Signature{KeyID: id, Sig: sig}, pub) {
			return fakeFail(out, "approval_missing signature")
		}
		_ = os.WriteFile(filepath.Join(dir, "approved-"+target+".json"), []byte(`{"id":"`+id+`"}`), 0o644)
		answer := map[string]any{"target": target, "approvals": []string{id}, "served": true, "opId": apOpID}
		if w := os.Getenv("STUB_APPROVE_WAITING"); w != "" {
			answer = map[string]any{"target": target, "approvals": []string{id}, "waiting": w}
		}
		b, _ := json.Marshal(answer)
		fmt.Fprintf(out, "%s\n", b)
		return 0
	}
	return fakeFail(out, "unexpected mgmt call")
}

// setPending writes the pending set of target: an attestation that mgmtd signed, with the author and the two components.
func (r *apRig) setPending(target, author string) []byte {
	r.t.Helper()
	st := bundle.NewStatement(fakeEnv, target, bundle.Set{Version: bundle.Version{Epoch: 1, Counter: 5}, Components: []bundle.Component{
		{Name: "apps-sample", Wave: 5, Namespace: "apps", Digest: apDigestA},
		{Name: "namespaces", Wave: 1, Namespace: "argocd", Digest: apDigestB},
	}}, apDigestA)
	st.Predicate.Author = author
	body, err := json.Marshal(st)
	if err != nil {
		r.t.Fatal(err)
	}
	env, err := record.SignEnvelopeAs(bundle.PayloadType, approve.KeyIDMgmt, body, r.mgmt)
	if err != nil {
		r.t.Fatal(err)
	}
	view, err := json.Marshal(map[string]any{"target": target, "version": map[string]int{"epoch": 1, "counter": 5}, "author": author,
		"envelope": json.RawMessage(env), "approvals": []string{}, "changed": []string{"apps-sample", "namespaces"}})
	if err != nil {
		r.t.Fatal(err)
	}
	r.writeMgmt("pending-"+target+".json", view)
	return body
}

// setLast writes the last signed set of target with an outcome and the digests of apps-sample and namespaces.
func (r *apRig) setLast(target, outcome, apps, namespaces string) {
	r.t.Helper()
	b, err := json.Marshal(map[string]any{"opId": apOpID, "version": map[string]int{"epoch": 1, "counter": 4}, "components": []map[string]any{
		{"name": "apps-sample", "wave": 5, "namespace": "apps", "digest": apps},
		{"name": "namespaces", "wave": 1, "namespace": "argocd", "digest": namespaces},
	}, "result": map[string]string{"opId": apOpID, "outcome": outcome}})
	if err != nil {
		r.t.Fatal(err)
	}
	r.writeMgmt("get-"+target+".json", b)
}

func (r *apRig) writeMgmt(name string, b []byte) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.stub, "mgmt", name), b, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// runS runs a script of the checkout with the environment of the rig, and returns its output and exit code. A seed in any output or file
// fails the test.
func (r *apRig) runS(script string, env []string, args ...string) (stdout, stderr string, code int) {
	r.t.Helper()
	path, err := filepath.Abs(filepath.Join("../../scripts", script))
	if err != nil {
		r.t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{path}, args...)...)
	cmd.Env = r.env(env...)
	var out, errBuf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errBuf
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			r.t.Fatal(err)
		}
		code = ee.ExitCode()
	}
	r.assertNoSeed(out.String(), errBuf.String())
	return out.String(), errBuf.String(), code
}

// callsOf returns the log lines that start with prefix.
func (r *apRig) callsOf(prefix string) []string {
	var out []string
	for _, l := range r.calls() {
		if strings.HasPrefix(l, prefix) {
			out = append(out, l)
		}
	}
	return out
}

func firstCall(calls []string, parts ...string) int {
	for i, l := range calls {
		ok := true
		for _, p := range parts {
			ok = ok && strings.Contains(l, p)
		}
		if ok {
			return i
		}
	}
	return -1
}

func newApproveRig(t *testing.T, author string) *apRig {
	t.Helper()
	r := newApRig(t)
	r.install()
	r.setPending("dev-cell-1", author)
	return r
}

// TestApproveShowsBeforeSign: sign prints the pending set before it reads the secret manager, and the answer of a person comes
// before the read. With no terminal and no --yes it signs nothing.
func TestApproveShowsBeforeSign(t *testing.T) {
	t.Parallel()
	t.Run("show prints what a person approves, with the class base of the applied set", func(t *testing.T) {
		t.Parallel()
		r := newApproveRig(t, "harness")
		r.setLast("dev-cell-1", "applied", apDigestB, apDigestB)
		out, errOut, code := r.runS("approve.sh", nil, "show", "--target", "dev-cell-1")
		if code != 0 {
			t.Fatalf("show: exit %d\n%s\n%s", code, out, errOut)
		}
		for _, want := range []string{"target: dev-cell-1", "author: harness", "apps-sample class=app changed", "namespaces class=platform same", "role needed: any role"} {
			if !strings.Contains(out, want) {
				t.Errorf("show lacks %q:\n%s", want, out)
			}
		}
		// A last set that was refused is no class base, so every component counts as changed.
		r.setLast("dev-cell-1", "refused", apDigestB, apDigestB)
		if out, _, _ = r.runS("approve.sh", nil, "show", "--target", "dev-cell-1"); !strings.Contains(out, "role needed: platform") {
			t.Errorf("a refused last set served as the class base:\n%s", out)
		}
		if got := r.callsOf("secret-read"); len(got) != 0 {
			t.Errorf("show read the secret manager: %v", got)
		}
	})
	t.Run("sign shows, then reads the seed, then posts", func(t *testing.T) {
		t.Parallel()
		r := newApproveRig(t, "harness")
		out, errOut, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--as", "approver-a", "--yes")
		if code != 0 {
			t.Fatalf("sign: exit %d\n%s\n%s", code, out, errOut)
		}
		calls := r.calls()
		pend, show := firstCall(calls, "mise run mgmt -- bundle pending --target dev-cell-1"), firstCall(calls, "mise run approverctl -- show --envelope")
		read, sign := firstCall(calls, "secret-read poc/approver/approver-a/"), firstCall(calls, "mise run approverctl -- sign --id approver-a")
		post := firstCall(calls, "mgmt bundle approve --target dev-cell-1 --id approver-a")
		// The read and approverctl sign are the two ends of one pipe, so they start together. Both come after the show and before the post.
		if pend < 0 || show <= pend || read <= show || sign <= show || post <= read || post <= sign {
			t.Fatalf("calls in the wrong order or missing (pending %d, show %d, read %d, sign %d, post %d):\n%s", pend, show, read, sign, post, strings.Join(calls, "\n"))
		}
		if !strings.Contains(errOut, "target: dev-cell-1") {
			t.Errorf("sign printed no summary of the set on standard error:\n%s", errOut)
		}
		var answer struct {
			Served bool
			OpID   string
		}
		if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &answer); err != nil || !answer.Served || answer.OpID != apOpID {
			t.Errorf("sign printed %q, want the answer of mgmtd", out)
		}
		if b, err := os.ReadFile(filepath.Join(r.stub, "mgmt", "approved-dev-cell-1.json")); err != nil || !strings.Contains(string(b), "approver-a") {
			t.Errorf("mgmtd kept no approval of approver-a (the signature did not verify against the pending payload): %v", err)
		}
	})
	t.Run("no terminal and no --yes signs nothing", func(t *testing.T) {
		t.Parallel()
		r := newApproveRig(t, "harness")
		out, _, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--as", "approver-a")
		if code == 0 || !strings.Contains(out, "--yes") {
			t.Fatalf("exit %d, output %q, want a refusal that names --yes", code, out)
		}
		calls := r.calls()
		if firstCall(calls, "approverctl -- show") < 0 {
			t.Errorf("the set was not shown before the refusal:\n%s", strings.Join(calls, "\n"))
		}
		for _, bad := range []string{"secret-read", "approverctl -- sign", "bundle approve"} {
			if firstCall(calls, bad) >= 0 {
				t.Errorf("%s ran without a yes:\n%s", bad, strings.Join(calls, "\n"))
			}
		}
	})
	t.Run("the approver defaults to POC_APPROVER", func(t *testing.T) {
		t.Parallel()
		r := newApproveRig(t, "harness")
		if out, errOut, code := r.runS("approve.sh", []string{"POC_APPROVER=approver-b"}, "sign", "--target", "dev-cell-1", "--yes"); code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
		if firstCall(r.calls(), "mgmt bundle approve --target dev-cell-1 --id approver-b") < 0 {
			t.Errorf("no approval as approver-b:\n%s", strings.Join(r.calls(), "\n"))
		}
	})
}

// TestApproveBindsToExpectedSet: with --expect-root and --expect-version, sign refuses any other pending set before it reads a seed, and it
// reads the author from the signed payload.
func TestApproveBindsToExpectedSet(t *testing.T) {
	t.Parallel()
	for name, args := range map[string][]string{
		"another root":    {"--expect-root", apDigestB, "--expect-version", "1.5"},
		"another version": {"--expect-root", apDigestA, "--expect-version", "1.6"},
		"root only":       {"--expect-root", apDigestB},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := newApproveRig(t, "mallory")
			out, _, code := r.runS("approve.sh", nil, append([]string{"sign", "--target", "dev-cell-1", "--as", "approver-a", "--yes"}, args...)...)
			if code == 0 || !strings.Contains(out, "nothing was signed") {
				t.Fatalf("exit %d, output %q, want a refusal", code, out)
			}
			for _, bad := range []string{"secret-read", "approverctl -- sign", "bundle approve"} {
				if firstCall(r.calls(), bad) >= 0 {
					t.Errorf("%s ran for another set:\n%s", bad, strings.Join(r.calls(), "\n"))
				}
			}
		})
	}
	t.Run("an unknown argument shows the usage with the expect flags", func(t *testing.T) {
		t.Parallel()
		r := newApproveRig(t, "harness")
		out, errOut, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--bogus")
		if text := out + errOut; code == 0 || !strings.Contains(text, "--expect-root") || !strings.Contains(text, "--expect-version") {
			t.Fatalf("exit %d, output %q, want a usage with --expect-root and --expect-version", code, text)
		}
	})
	t.Run("the expected set is approved", func(t *testing.T) {
		t.Parallel()
		r := newApproveRig(t, "harness")
		if out, errOut, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--as", "approver-a", "--yes", "--expect-root", apDigestA, "--expect-version", "1.5"); code != 0 {
			t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
		}
	})
	t.Run("the author comes from the signed payload", func(t *testing.T) {
		t.Parallel()
		r := newApproveRig(t, "approver-a")
		// A view that names another author does not hide the author of the payload.
		b, err := os.ReadFile(filepath.Join(r.stub, "mgmt", "pending-dev-cell-1.json"))
		if err != nil {
			t.Fatal(err)
		}
		r.writeMgmt("pending-dev-cell-1.json", []byte(strings.Replace(string(b), `"author":"approver-a"`, `"author":"harness"`, 1)))
		out, _, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--as", "approver-a", "--yes")
		if code == 0 || !strings.Contains(out, "author") || firstCall(r.calls(), "secret-read") >= 0 {
			t.Fatalf("exit %d, output %q, want the refusal of the author", code, out)
		}
	})
}

// TestApproveRefusesOwnAuthor: the author of a set never approves it. The refusal comes before the first read of the secret manager.
func TestApproveRefusesOwnAuthor(t *testing.T) {
	t.Parallel()
	r := newApproveRig(t, "approver-a")
	out, _, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--as", "approver-a", "--yes")
	if code == 0 || !strings.Contains(out, "author") {
		t.Fatalf("exit %d, output %q, want a refusal that names the author", code, out)
	}
	for _, bad := range []string{"secret-read", "approverctl -- sign", "bundle approve"} {
		if firstCall(r.calls(), bad) >= 0 {
			t.Errorf("%s ran for the author:\n%s", bad, strings.Join(r.calls(), "\n"))
		}
	}
	if out, errOut, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--as", "approver-b", "--yes"); code != 0 {
		t.Fatalf("another approver was refused: exit %d\n%s\n%s", code, out, errOut)
	}
}

// TestApprovePrintOnly: --print-only prints {"keyid","sig"} and posts nothing. It skips the refusal of the author with a note on standard error.
func TestApprovePrintOnly(t *testing.T) {
	t.Parallel()
	r := newApproveRig(t, "approver-a")
	body := r.setPending("dev-cell-1", "approver-a")
	out, errOut, code := r.runS("approve.sh", nil, "sign", "--target", "dev-cell-1", "--as", "approver-a", "--yes", "--print-only")
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	var got struct{ KeyID, Sig string }
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &got); err != nil || got.KeyID != "approver-a" {
		t.Fatalf("print-only printed %q, want {keyid, sig}", out)
	}
	sig, err := base64.StdEncoding.Strict().DecodeString(got.Sig)
	if err != nil || !record.VerifySignature(bundle.PayloadType, body, record.Signature{KeyID: "approver-a", Sig: sig}, r.keys[0].key.Public().(ed25519.PublicKey)) {
		t.Errorf("the printed signature does not verify over the pending payload: %v", err)
	}
	if !strings.Contains(errOut, "author") {
		t.Errorf("no note about the author on standard error:\n%s", errOut)
	}
	if firstCall(r.calls(), "bundle approve") >= 0 {
		t.Errorf("--print-only posted an approval:\n%s", strings.Join(r.calls(), "\n"))
	}
	if _, err := os.Stat(filepath.Join(r.stub, "mgmt", "approved-dev-cell-1.json")); err == nil {
		t.Error("mgmtd holds an approval after --print-only")
	}
}

var seedForbidden = []*regexp.Regexp{
	regexp.MustCompile(`<<<`), regexp.MustCompile(`<<-?\s*['"]?[A-Za-z_]`), regexp.MustCompile(`\bmktemp\b`),
	regexp.MustCompile(`\bset\s+-[a-wyz]*x`), regexp.MustCompile(`xtrace`), regexp.MustCompile(`\bBASH_XTRACEFD\b`),
	regexp.MustCompile(`bash\s+-c\s+["']?\$\{!`), regexp.MustCompile(`=\s*["']?\$?\{?POC_SECRET_(READ|WRITE)_CMD`),
}

// TestApproveKeepsSeedInPipes: the approve scripts read a seed only through approver_seed_sign, and no line of them has a here-string, a
// heredoc, a temporary file or a trace. Runs under xtrace leave no seed on standard error or on disk (the rig scans both).
func TestApproveKeepsSeedInPipes(t *testing.T) {
	t.Parallel()
	settingsLine := regexp.MustCompile(`^\s*(load_local_settings|need_settings) |^\s*for name in`)
	for _, f := range []string{"../../scripts/approve.sh", "../../scripts/approvers.sh", "../../scripts/approver-lib.sh"} {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, bad := range seedForbidden {
				if bad.MatchString(line) {
					t.Errorf("%s line %d has %q: %s", filepath.Base(f), i+1, bad, line)
				}
			}
			if (strings.Contains(line, "POC_SECRET_READ_CMD") || strings.Contains(line, "POC_SECRET_WRITE_CMD")) && !settingsLine.MatchString(line) {
				t.Errorf("%s line %d uses a secret command outside the settings check: %s", filepath.Base(f), i+1, line)
			}
			if strings.Contains(line, "approverctl -- keygen") {
				t.Errorf("%s line %d makes a key: %s", filepath.Base(f), i+1, line)
			}
		}
	}
	trace := "SHELLOPTS=xtrace"
	r := newApproveRig(t, "harness")
	for _, args := range [][]string{
		{"sign", "--target", "dev-cell-1", "--as", "approver-a", "--yes"},
		{"sign", "--target", "dev-cell-1", "--as", "approver-b", "--yes", "--print-only"},
	} {
		out, errOut, code := r.runS("approve.sh", []string{trace}, args...)
		if code != 0 || !strings.Contains(errOut, "+ ") {
			t.Fatalf("%v under xtrace: exit %d, traced %v\n%s\n%s", args, code, strings.Contains(errOut, "+ "), out, errOut)
		}
	}
	for _, args := range [][]string{{"propose", "--add", "approver-d:app:" + apPubB64(t)}} {
		out, errOut, code := r.runS("approvers.sh", []string{trace, "POC_APPROVER=approver-b"}, args...)
		if code != 0 || !strings.Contains(errOut, "+ ") {
			t.Fatalf("%v under xtrace: exit %d\n%s\n%s", args, code, out, errOut)
		}
	}
	r2 := newApRig(t)
	r2.install()
	if err := os.Remove(filepath.Join(r2.stub, "mgmt", "held.env")); err != nil {
		t.Fatal(err)
	}
	if out, errOut, code := r2.runS("approvers.sh", []string{trace}, "init"); code != 0 || !strings.Contains(errOut, "+ ") {
		t.Fatalf("init under xtrace: exit %d\n%s\n%s", code, out, errOut)
	}
}

// apPubB64 returns the standard base64 public key of a new key.
func apPubB64(t *testing.T) string {
	t.Helper()
	pub, _ := apGen(t)
	return base64.StdEncoding.EncodeToString(pub)
}

// keysHeldRig writes the hold of cluster keys that mgmtd lists for dev-cell-1, and returns the statement bytes.
func (r *apRig) keysHeld() []byte {
	r.t.Helper()
	kc := approve.KeyChange{Env: fakeEnv, Cell: "dev-cell-1", Record: approve.KeyChangeRecord{Epoch: 1, Counter: 4}, JWKSSHA256: strings.Repeat("ab", 32),
		Added: []string{"kid-one", "kid-two", "kid-three"}, HeldAt: "2026-12-02T10:00:00Z"}
	stmt, err := kc.Marshal()
	if err != nil {
		r.t.Fatal(err)
	}
	list, _ := json.Marshal([]map[string]any{{"cell": "dev-cell-1", "statement": json.RawMessage(stmt)}})
	r.writeMgmt("keys-held.json", list)
	return stmt
}

// TestApproveKeysShowsBeforeSign: keys prints the held keys of the cell before it reads a seed, fetches the hold again after the answer,
// signs only the statement that it showed, and posts the signature. mgmtd checks the signature against the statement and the role. A hold
// that changes between the show and the signature is refused with no seed read, and no terminal and no --yes signs nothing.
func TestApproveKeysShowsBeforeSign(t *testing.T) {
	t.Parallel()
	t.Run("show, then read, then sign, then post", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.keysHeld()
		out, errOut, code := r.runS("approve.sh", nil, "keys", "--cell", "dev-cell-1", "--as", "approver-a", "--yes")
		if code != 0 {
			t.Fatalf("keys: exit %d\n%s\n%s", code, out, errOut)
		}
		for _, want := range []string{"cell:      dev-cell-1", "kid-one, kid-two, kid-three", "held at:   2026-12-02T10:00:00Z", "sha256:" + strings.Repeat("ab", 32)} {
			if !strings.Contains(errOut, want) {
				t.Errorf("the show lacks %q:\n%s", want, errOut)
			}
		}
		calls := r.calls()
		held, read := firstCall(calls, "mgmt keys held"), firstCall(calls, "secret-read poc/approver/approver-a/")
		sign, post := firstCall(calls, "mise run approverctl -- keychange sign --id approver-a"), firstCall(calls, "mgmt keys approve --cell dev-cell-1 --id approver-a")
		if held < 0 || read <= held || sign <= held || post <= read || post <= sign {
			t.Fatalf("calls in the wrong order (held %d, read %d, sign %d, post %d):\n%s", held, read, sign, post, strings.Join(calls, "\n"))
		}
		if got := len(r.callsOf("mgmt keys held")); got != 2 {
			t.Errorf("%d reads of keys held, want 2: the show and the check before the signature", got)
		}
		if b, err := os.ReadFile(filepath.Join(r.stub, "mgmt", "keys-approved")); err != nil || !strings.Contains(string(b), "dev-cell-1 approver-a") {
			t.Errorf("mgmtd kept no approval (the signature did not verify over the statement): %v", err)
		}
		if !strings.Contains(out, "keys_updated") {
			t.Errorf("keys printed %q, want the answer of mgmtd", out)
		}
	})
	t.Run("a hold that changes after the show is refused", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.keysHeld()
		out, _, code := r.runS("approve.sh", []string{"STUB_HELD_SWAP=1"}, "keys", "--cell", "dev-cell-1", "--as", "approver-a", "--yes")
		if code != 1 || !strings.Contains(out, "changed after they were shown") {
			t.Fatalf("exit %d, output %q, want a refusal", code, out)
		}
		for _, bad := range []string{"secret-read", "approverctl -- keychange", "mgmt keys approve"} {
			if firstCall(r.calls(), bad) >= 0 {
				t.Errorf("%s ran for a hold that changed:\n%s", bad, strings.Join(r.calls(), "\n"))
			}
		}
	})
	t.Run("expect-sha binds the approval to one key set", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.keysHeld()
		out, _, code := r.runS("approve.sh", nil, "keys", "--cell", "dev-cell-1", "--as", "approver-a", "--yes", "--expect-sha", strings.Repeat("cd", 32))
		if code != 1 || !strings.Contains(out, "another key set") {
			t.Fatalf("exit %d, output %q, want a refusal for a digest that differs", code, out)
		}
		for _, bad := range []string{"secret-read", "approverctl -- keychange", "mgmt keys approve"} {
			if firstCall(r.calls(), bad) >= 0 {
				t.Errorf("%s ran for a hold with another digest:\n%s", bad, strings.Join(r.calls(), "\n"))
			}
		}
		out, _, code = r.runS("approve.sh", nil, "keys", "--cell", "dev-cell-1", "--as", "approver-a", "--yes", "--expect-sha", "xyz")
		if code != 1 || !strings.Contains(out, "64 lower-case hex") {
			t.Errorf("exit %d, output %q, want a refusal for a malformed digest", code, out)
		}
		out, errOut, code := r.runS("approve.sh", nil, "keys", "--cell", "dev-cell-1", "--as", "approver-a", "--yes", "--expect-sha", strings.Repeat("ab", 32))
		if code != 0 || firstCall(r.calls(), "mgmt keys approve --cell dev-cell-1") < 0 {
			t.Errorf("exit %d, output %q, stderr %q, want the approval for the matching digest", code, out, errOut)
		}
	})
	t.Run("no terminal and no --yes signs nothing", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.keysHeld()
		out, errOut, code := r.runS("approve.sh", nil, "keys", "--cell", "dev-cell-1", "--as", "approver-a")
		if code != 1 || !strings.Contains(out, "--yes") || !strings.Contains(errOut, "kid-one") {
			t.Fatalf("exit %d, output %q, want the show and a refusal that names --yes", code, out)
		}
		if firstCall(r.calls(), "secret-read") >= 0 {
			t.Error("a seed was read without a yes")
		}
	})
	t.Run("an approver without the role platform gets no release", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.keysHeld()
		out, _, code := r.runS("approve.sh", nil, "keys", "--cell", "dev-cell-1", "--as", "approver-c", "--yes")
		if code != 1 || !strings.Contains(out, "refused the approval") {
			t.Fatalf("exit %d, output %q, want the refusal of mgmtd", code, out)
		}
		if _, err := os.Stat(filepath.Join(r.stub, "mgmt", "keys-approved")); err == nil {
			t.Error("mgmtd kept an approval of a non-platform approver")
		}
	})
	t.Run("print-only posts nothing", func(t *testing.T) {
		t.Parallel()
		r := newApRig(t)
		r.install()
		r.keysHeld()
		out, _, code := r.runS("approve.sh", nil, "keys", "--cell", "dev-cell-1", "--as", "approver-a", "--yes", "--print-only")
		if code != 0 || !strings.Contains(out, `"keyid":"approver-a"`) || firstCall(r.calls(), "mgmt keys approve") >= 0 {
			t.Fatalf("exit %d, output %q, calls:\n%s", code, out, strings.Join(r.calls(), "\n"))
		}
	})
}
