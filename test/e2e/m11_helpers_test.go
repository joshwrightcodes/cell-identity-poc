//go:build e2e

package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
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

// m11LastServe is the time of the last forced serve.
var m11LastServe time.Time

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

// m11Root returns a new CA certificate of the trust domain of env, as standard base64 of its DER. No key of it is kept.
func m11Root(t *testing.T, env string) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "m11 test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		URIs: []*url.URL{{Scheme: "spiffe", Host: env + ".env.poc.internal"}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(der)
}

// m11Build returns the next set of the class that keysetctl build makes from the held envelope, with the flags that follow --class and --from.
func m11Build(t *testing.T, class string, held json.RawMessage, change ...string) keyset.Set {
	t.Helper()
	args := append([]string{"run", "keysetctl", "--", "build", "--class", class, "--from", m11File(t, "held.env", held)}, change...)
	out, err := m8Command(t, m10Bound, "", args...)
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	var s keyset.Set
	if err := json.Unmarshal([]byte(m10LastJSON(out)), &s); err != nil {
		t.Fatalf("keysetctl build printed %q: %v", out, err)
	}
	return s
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
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", "-c", m11SignScript, "_", root, fmt.Sprint(index),
		m11File(t, "sign.env", envelope), m11File(t, "sign.expect", m11Line(t, s)))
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

// m11Serve records the class in build/gate/m11-served, and then has mgmtd put the envelope into every record with no check. It keeps
// m11ServeGap between two serves.
func m11Serve(t *testing.T, class string, envelope []byte) time.Time {
	t.Helper()
	if wait := m11ServeGap - time.Since(m11LastServe); wait > 0 {
		time.Sleep(wait)
	}
	m10Mark(t, "m11-served", class)
	out, err := m8Command(t, m10Bound, string(envelope), "run", "mgmt", "--", "keysets", "serve", "--class", class, "--force")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	m11LastServe = time.Now()
	return m11LastServe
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

// m11CellSets returns the version of each class that the cell holds in its ConfigMap keyset-state.
func m11CellSets(t *testing.T, cell string) map[string]keyset.Version {
	t.Helper()
	out, err := kubectl(t, cell, "", "-n", m11OpsNamespace, "get", "configmap", m11KeysetState, "--ignore-not-found", "-o", `jsonpath={.data.keysets\.json}`)
	if err != nil {
		t.Fatal(err)
	}
	sets := map[string]keyset.Version{}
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

// m11CelldLines returns the celld log lines of the cell from the time on that carry the message and, when not empty, the class and the detail.
func m11CelldLines(t *testing.T, cell string, since time.Time, msg, class, detail string) []logLine {
	t.Helper()
	logs, err := m9ptCelldLog(t, cell, since.Add(-time.Second))
	if err != nil {
		t.Logf("read the celld log of %s: %v", cell, err)
		return nil
	}
	return matching(logs, func(l logLine) bool {
		return l.str("msg") == msg && (class == "" || l.str("class") == class) && (detail == "" || l.str("detail") == detail) && !lineTime(l).Before(since)
	})
}

// m11Refusals returns the lines keyset_refused of celld in the cell from the time on, for the class and the detail.
func m11Refusals(t *testing.T, cell string, since time.Time, class, detail string) []logLine {
	t.Helper()
	return m11CelldLines(t, cell, since, "keyset_refused", class, detail)
}

// m11WaitRefusal waits until celld of each cell logs keyset_refused with the class and the detail after the time.
func m11WaitRefusal(t *testing.T, since time.Time, class, detail string, within time.Duration) {
	t.Helper()
	for _, cell := range m11Cells {
		waitFor(t, cell+" to log keyset_refused "+detail+" for the "+class+" set", within, func() (bool, string) {
			n := len(m11Refusals(t, cell, since, class, detail))
			return n > 0, fmt.Sprintf("%d lines", n)
		})
	}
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
