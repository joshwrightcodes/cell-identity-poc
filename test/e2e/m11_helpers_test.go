//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

const (
	// m11KeysetState is the ConfigMap in which celld keeps its key sets.
	m11KeysetState = "keyset-state"
	// m11OpsNamespace is the namespace of m11KeysetState.
	m11OpsNamespace = "cell-ops-system"
	// m11ServeGap is the shortest gap between two forced serves. celld logs one refusal for each class and detail in a minute.
	m11ServeGap = 65 * time.Second
	// m11SignScript signs the payload in $4 of the envelope $3 as recovery key $2. The seed moves only through the pipe of recovery_seed_sign.
	m11SignScript = `set -euo pipefail
export CELL=management
source "$1/scripts/lib.sh"
source "$ROOT/scripts/recovery-seed.sh"
source "$ROOT/scripts/keysets-lib.sh"
fail() { printf '{"error":"%s"}\n' "$1"; exit 1; }
load_local_settings POC_SECRET_READ_CMD
[[ -n "${POC_SECRET_READ_CMD:-}" ]] || fail "POC_SECRET_READ_CMD is not set"
cd "$ROOT"
recovery_seed_sign "$(rk_value "$2" NAME)" --id "recovery-$2" --envelope "$3" --expect "$4"`
)

// m11Cells are the cells that hold key sets.
var m11Cells = []string{"dev-cell-1", "dev-cell-2"}

// m11LastServe is the time of the last forced serve, and m11LastRefusal the time at which a wait saw the last refusal line. celld logs one
// refusal for each class and detail in a minute, counted from the line that it logged, so a serve waits for the gap after the later of them.
var m11LastServe, m11LastRefusal time.Time

// m11Sig is one signature of a recovery key over the payload of a set.
type m11Sig struct{ ID, Sig string }

// m11Need skips the test when no harness answers or mgmtd holds no recovery set.
func m11Need(t *testing.T) {
	t.Helper()
	if _, err := kubectl(t, mgmtCluster, "", "-n", mgmtNamespace, "get", "pod", "mgmtd-0", "-o", "name"); err != nil {
		t.Skipf("no harness answers (pod mgmtd-0 in %s): %v", mgmtNamespace, err)
	}
	if _, err := os.Stat(m10BuildFile("recovery/keys.env")); err != nil {
		t.Skipf("no recovery keys: %v", err)
	}
	if v := m11View(t); len(v.Classes["recovery"].Envelope) == 0 {
		t.Skip("mgmtd holds no recovery set. Run: mise run keysets -- init")
	}
}

// m11View returns the key sets that mgmtd holds.
func m11View(t *testing.T) mgmtapi.KeysetsView {
	t.Helper()
	out, err := m8Command(t, m10Bound, "", "run", "mgmt", "--", "keysets", "get")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var v mgmtapi.KeysetsView
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &v); err != nil {
		t.Fatalf("mgmt -- keysets get printed %q: %v", out, err)
	}
	return v
}

// m11Held returns the held envelope of the class and its set.
func m11Held(t *testing.T, class string) (json.RawMessage, keyset.Set) {
	t.Helper()
	env := m11View(t).Classes[class].Envelope
	h, _, err := keyset.Parse(env)
	if err != nil {
		t.Fatalf("mgmtd holds no valid %s set: %v", class, err)
	}
	return env, h.Set
}

// m11SetOf returns the set of an envelope.
func m11SetOf(t *testing.T, envelope []byte) keyset.Set {
	t.Helper()
	h, _, err := keyset.Parse(envelope)
	if err != nil {
		t.Fatalf("the envelope is no key set: %v", err)
	}
	return h.Set
}

// m11Unsigned is a signature of 64 zero bytes. m11Assemble and keysetctl check no signature, so it only gives an envelope for m11Sign to read.
var m11Unsigned = base64.StdEncoding.EncodeToString(make([]byte, 64))

// m11File writes data to a file in the test directory and returns the path.
func m11File(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// m11Line encodes a set as the line that keysetctl build prints and sign --expect reads.
func m11Line(t *testing.T, s keyset.Set) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return append(b, '\n')
}

// m11Next returns the set that follows the held envelope with the same keys: the next counter and the digest of the held payload. A cell that
// adopts it changes no key, so a wrongly adopted set leaves the trust of the class as it is. An env-roots set drops the roots that have expired,
// as keysetctl build does, because mgmtd refuses a new set that holds one.
func m11Next(t *testing.T, held json.RawMessage) keyset.Set {
	t.Helper()
	h, _, err := keyset.Parse(held)
	if err != nil {
		t.Fatalf("the held envelope is no key set: %v", err)
	}
	next := h.Set
	next.Version.Counter++
	next.PreviousSHA256 = h.PayloadSHA256
	next.Keys = slices.DeleteFunc(slices.Clone(h.Set.Keys), func(k keyset.Key) bool {
		if h.Set.Class != keyset.ClassEnvRoots {
			return false
		}
		der, err := base64.StdEncoding.DecodeString(k.Data)
		if err != nil {
			return false
		}
		cert, err := x509.ParseCertificate(der)
		return err == nil && !time.Now().Before(cert.NotAfter)
	})
	return next
}

// m11Digest returns the SHA-256 in hex of the payload of the set, which is the digest that a holder records for it.
func m11Digest(t *testing.T, s keyset.Set) string {
	t.Helper()
	sum := sha256.Sum256(bytes.TrimSuffix(m11Line(t, s), []byte("\n")))
	return hex.EncodeToString(sum[:])
}

// m11Post gives mgmtd the signature of a recovery key over the pending set of the class.
func m11Post(t *testing.T, class string, sig m11Sig) {
	t.Helper()
	out, err := m8Command(t, m10Bound, sig.Sig, "run", "mgmt", "--", "keysets", "sign", "--class", class, "--id", sig.ID)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
}

// m11Propose has mgmtd sign the set and hold it as pending, and returns the pending envelope. With emergency it skips the change gate.
func m11Propose(t *testing.T, s keyset.Set, emergency bool) json.RawMessage {
	t.Helper()
	args := []string{"run", "mgmt", "--", "keysets", "propose", "--class", s.Class}
	if emergency {
		args = append(args, "--emergency")
	}
	out, err := m8Command(t, m10Bound, string(m11Line(t, s)), args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var v mgmtapi.KeysetsView
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &v); err != nil || len(v.Pending[s.Class]) == 0 {
		t.Fatalf("mgmt -- keysets propose printed %q, want a pending %s set: %v", out, s.Class, err)
	}
	return v.Pending[s.Class]
}

// m11Sign signs the payload of the set as recovery-<index>, in an envelope that holds that payload. keysetctl signs only when the payload equals
// the set, and the seed moves only through the pipe of the script.
func m11Sign(t *testing.T, index int, envelope []byte, s keyset.Set) m11Sig {
	t.Helper()
	return m11SignExpect(t, index, envelope, m11Line(t, s))
}

// m11SignExpect signs the payload of the envelope as recovery-<index>, and only when the payload equals the line in expect.
func m11SignExpect(t *testing.T, index int, envelope, expect []byte) m11Sig {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), m10Bound)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", "-c", m11SignScript, "_", root, fmt.Sprint(index),
		m11File(t, "sign.env", envelope), m11File(t, "sign.expect", expect))
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("recovery-%d could not sign: %v\n%s%s", index, err, stdout.String(), stderr.String())
	}
	var sig struct {
		KeyID string `json:"keyid"`
		Sig   string `json:"sig"`
	}
	if err := json.Unmarshal([]byte(m10LastJSON(stdout.String())), &sig); err != nil || sig.Sig == "" {
		t.Fatalf("recovery-%d signed with no signature in the output: %v", index, err)
	}
	return m11Sig{ID: sig.KeyID, Sig: sig.Sig}
}

// m11Assemble returns the envelope of the set with the signatures in the order given. It checks nothing, so a signature can repeat.
func m11Assemble(t *testing.T, s keyset.Set, sigs ...m11Sig) json.RawMessage {
	t.Helper()
	args := []string{"run", "keysetctl", "--", "assemble", "--set", m11File(t, "set.json", m11Line(t, s))}
	for _, g := range sigs {
		args = append(args, "--sig", g.ID+"="+g.Sig)
	}
	out, err := m8Command(t, m10Bound, "", args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return json.RawMessage(m10LastJSON(out))
}

// m11Serve records the class in build/gate/m11-served, and then has mgmtd put the envelope into every record with no check, through
// keysets -- serve. It waits until m11ServeGap has passed since the later of the last serve and the last refusal that a wait saw. It returns the
// time on the clock scale of the nodes, taken before the serve, for the filter of the log lines.
func m11Serve(t *testing.T, class string, envelope []byte) time.Time {
	t.Helper()
	last := m11LastServe
	if m11LastRefusal.After(last) {
		last = m11LastRefusal
	}
	if wait := m11ServeGap - time.Since(last); wait > 0 {
		time.Sleep(wait)
	}
	m10Mark(t, "m11-served", class)
	since := m9Now(t)
	out, err := m8Command(t, m10Bound, "", "run", "keysets", "--", "serve", "--class", class, "--envelope", m11File(t, "serve.env", envelope))
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	m11LastServe = time.Now()
	return since
}

// m11Unserve puts the held envelope of the class back with mgmt -- keysets restore, which ends a forced envelope and a pending set. It removes
// the marker only when mgmtd serves no forced envelope any more.
func m11Unserve(t *testing.T, class string) {
	t.Helper()
	held, _ := m11Held(t, class)
	out, err := m8Command(t, m10Bound, "["+string(held)+"]", "run", "mgmt", "--", "keysets", "restore")
	if err != nil {
		t.Errorf("restore the held %s set: %v\n%s", class, err, out)
		return
	}
	if f := m11View(t).Classes[class].Forced; len(f) > 0 && string(f) != "null" {
		t.Errorf("mgmtd serves a forced %s envelope after the restore", class)
		return
	}
	m10Unmark(t, "m11-served", class)
}

// m11CellHeld returns the key set of each class that the cell holds in its ConfigMap keyset-state.
func m11CellHeld(t *testing.T, cell string) map[string]keyset.Held {
	t.Helper()
	out, err := kubectl(t, cell, "", "-n", m11OpsNamespace, "get", "configmap", m11KeysetState, "--ignore-not-found", "-o", `jsonpath={.data.keysets\.json}`)
	if err != nil {
		t.Fatal(err)
	}
	sets := map[string]keyset.Held{}
	if strings.TrimSpace(out) == "" {
		return sets
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(out), &m); err != nil {
		t.Fatalf("the key sets of %s do not decode: %v", cell, err)
	}
	for class, raw := range m {
		if len(raw) > 0 && raw[0] == '"' {
			var s string
			if err := json.Unmarshal(raw, &s); err != nil {
				t.Fatalf("the %s set of %s does not decode: %v", class, cell, err)
			}
			raw = json.RawMessage(s)
		}
		h, _, err := keyset.Parse(raw)
		if err != nil {
			t.Fatalf("the %s set of %s is no key set: %v", class, cell, err)
		}
		sets[class] = h
	}
	return sets
}

// m11CellSets returns the version of each class that the cell holds.
func m11CellSets(t *testing.T, cell string) map[string]keyset.Version {
	t.Helper()
	sets := map[string]keyset.Version{}
	for class, h := range m11CellHeld(t, cell) {
		sets[class] = h.Set.Version
	}
	return sets
}

// m11WaitVersion waits until each cell holds the version of the class. For the recovery class it also waits until mgmtd lists envd among the
// members that acknowledged the held version, and no member that did not.
func m11WaitVersion(t *testing.T, class string, want keyset.Version, within time.Duration) {
	t.Helper()
	waitFor(t, "each cell and envd to hold the "+class+" set "+m10Version(want), within, func() (bool, string) {
		seen := ""
		for _, cell := range m11Cells {
			got, ok := m11CellSets(t, cell)[class]
			seen += cell + "=" + m10Version(got) + " "
			if !ok || got != want {
				return false, seen
			}
		}
		if class == "recovery" {
			kv := m11View(t).Classes[class]
			seen += "acked=" + strings.Join(kv.Acked, ",") + " unacked=" + strings.Join(kv.Unacked, ",")
			return kv.Version == want && len(kv.Unacked) == 0 && slices.Contains(kv.Acked, "envd"), seen
		}
		return true, seen
	})
}

// m11CelldLines returns the celld log lines of the cell from the time on that carry the message and, when not empty, the class, the detail and
// a text in the error. The time is on the clock scale of the nodes (m9Now).
func m11CelldLines(t *testing.T, cell string, since time.Time, msg, class, detail, text string) []logLine {
	t.Helper()
	logs, err := m9ptCelldLog(t, cell, since.Add(-time.Second))
	if err != nil {
		t.Logf("read the celld log of %s: %v", cell, err)
		return nil
	}
	return matching(logs, func(l logLine) bool {
		return l.str("msg") == msg && (class == "" || l.str("class") == class) && (detail == "" || l.str("detail") == detail) &&
			strings.Contains(l.str("error"), text) && !lineTime(l).Before(since)
	})
}

// m11Refusals returns the lines keyset_refused of celld in the cell from the time on, for the class, the detail and the text in the error.
func m11Refusals(t *testing.T, cell string, since time.Time, class, detail, text string) []logLine {
	t.Helper()
	return m11CelldLines(t, cell, since, "keyset_refused", class, detail, text)
}

// m11WaitRefusal waits until celld of each cell logs keyset_refused with the class, the detail and the text in the error after the time, and
// records when it saw the lines.
func m11WaitRefusal(t *testing.T, since time.Time, class, detail, text string, within time.Duration) {
	t.Helper()
	for _, cell := range m11Cells {
		waitFor(t, cell+" to log keyset_refused "+detail+" ("+text+") for the "+class+" set", within, func() (bool, string) {
			n := len(m11Refusals(t, cell, since, class, detail, text))
			return n > 0, fmt.Sprintf("%d lines", n)
		})
	}
	m11LastRefusal = time.Now()
}

// m11WantSets fails the test when a cell holds another version of a class than before.
func m11WantSets(t *testing.T, before map[string]map[string]keyset.Version) {
	t.Helper()
	for _, cell := range m11Cells {
		got := m11CellSets(t, cell)
		for class, v := range before[cell] {
			if got[class] != v {
				t.Errorf("%s holds the %s set %s, want %s", cell, class, m10Version(got[class]), m10Version(v))
			}
		}
	}
}

// m11SnapshotSets returns the versions that each cell holds.
func m11SnapshotSets(t *testing.T) map[string]map[string]keyset.Version {
	t.Helper()
	out := map[string]map[string]keyset.Version{}
	for _, cell := range m11Cells {
		out[cell] = m11CellSets(t, cell)
	}
	return out
}
