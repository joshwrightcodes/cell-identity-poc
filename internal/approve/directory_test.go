package approve

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

func key(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

// Seeds: approver-a 1, approver-b 2, approver-c 3, mgmtd 9.
var (
	keyA, keyB, keyC, keyM = key(1), key(2), key(3), key(9)
	mgmtKeys               = []ed25519.PublicKey{pub(keyM)}
)

func approvers() []Approver {
	return []Approver{
		{ID: "approver-a", Roles: []string{RolePlatform}, PublicKey: pub(keyA)},
		{ID: "approver-b", Roles: []string{RolePlatform}, PublicKey: pub(keyB)},
		{ID: "approver-c", Roles: []string{RoleApp}, PublicKey: pub(keyC)},
	}
}

func genesisDir() Directory {
	return Directory{Env: "dev", Version: Version{Epoch: 1, Counter: 1}, Approvers: approvers()}
}

// rawEnvelope signs the JSON text as a directory payload, to test the decoder on exact text.
func rawEnvelope(t *testing.T, body string) []byte {
	t.Helper()
	env, err := record.SignEnvelopeAs(DirectoryPayloadType, KeyIDMgmt, []byte(body), keyM)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func mustSign(t *testing.T, d Directory, id string, k ed25519.PrivateKey) []byte {
	t.Helper()
	env, err := SignDirectory(d, id, k)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func add(t *testing.T, env []byte, id string, k ed25519.PrivateKey) []byte {
	t.Helper()
	out, err := record.AddSignature(env, DirectoryPayloadType, id, k)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// genesisEnv is a genesis signed by mgmtd and the three approvers... as 3 approvers + mgmtd = 4.
func genesisEnv(t *testing.T) []byte {
	env := mustSign(t, genesisDir(), KeyIDMgmt, keyM)
	env = add(t, env, "approver-a", keyA)
	env = add(t, env, "approver-b", keyB)
	return add(t, env, "approver-c", keyC)
}

func heldGenesis(t *testing.T) *Held {
	h, err := VerifyGenesis(genesisEnv(t), "dev")
	if err != nil {
		t.Fatal(err)
	}
	return &h
}

func TestDirectoryRules(t *testing.T) {
	good := `{"env":"dev","version":{"epoch":1,"counter":1},"previousSHA256":"","approvers":[` +
		`{"id":"a","roles":["platform"],"publicKey":"%s"},{"id":"b","roles":["app"],"publicKey":"%s"}]}`
	ka, kb := fmt.Sprint(b64(pub(keyA))), fmt.Sprint(b64(pub(keyB)))
	if _, _, err := ParseDirectory(rawEnvelope(t, fmt.Sprintf(good, ka, kb))); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	mut := func(f func(d *Directory)) Directory {
		d := genesisDir()
		d.Approvers = approvers()[:2]
		f(&d)
		return d
	}
	many := func(n int) Directory {
		d := genesisDir()
		d.Approvers = nil
		for i := range n {
			d.Approvers = append(d.Approvers, Approver{ID: fmt.Sprintf("a%02d", i), Roles: []string{RoleApp}, PublicKey: pub(key(byte(20 + i)))})
		}
		return d
	}
	rows := []struct {
		name string
		d    Directory
	}{
		{"ids_not_ascending", mut(func(d *Directory) { d.Approvers[0], d.Approvers[1] = d.Approvers[1], d.Approvers[0] })},
		{"duplicate_id", mut(func(d *Directory) { d.Approvers[1].ID = d.Approvers[0].ID })},
		{"duplicate_key", mut(func(d *Directory) { d.Approvers[1].PublicKey = d.Approvers[0].PublicKey })},
		{"unknown_role", mut(func(d *Directory) { d.Approvers[0].Roles = []string{"root"} })},
		{"no_role", mut(func(d *Directory) { d.Approvers[0].Roles = nil })},
		{"one_approver", mut(func(d *Directory) { d.Approvers = d.Approvers[:1] })},
		{"seventeen", many(17)},
		{"env_empty", mut(func(d *Directory) { d.Env = "" })},
		{"epoch_zero", mut(func(d *Directory) { d.Version.Epoch = 0 })},
		{"mgmtd_id", mut(func(d *Directory) { d.Approvers[0].ID = KeyIDMgmt; d.Approvers[1].ID = "zz" })},
		{"short_key", mut(func(d *Directory) { d.Approvers[0].PublicKey = d.Approvers[0].PublicKey[:8] })},
		{"bad_previous", mut(func(d *Directory) { d.PreviousSHA256 = "xyz" })},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			body, _ := json.Marshal(r.d)
			_, _, err := ParseDirectory(rawEnvelope(t, string(body)))
			if err == nil || RefusalDetail(err) != DetailDecode {
				t.Errorf("ParseDirectory: %v", err)
			}
			if _, err := SignDirectory(r.d, KeyIDMgmt, keyM); err == nil {
				t.Error("SignDirectory signs it")
			}
		})
	}
	if _, err := SignDirectory(many(16), KeyIDMgmt, keyM); err != nil {
		t.Errorf("sixteen approvers: %v", err)
	}
	t.Run("too_large", func(t *testing.T) {
		pad := strings.Repeat("x", MaxDirectoryBytes)
		body := fmt.Sprintf(good, ka, kb)
		body = strings.Replace(body, `"env":"dev"`, `"env":"dev","pad":"`+pad+`"`, 1)
		if _, _, err := ParseDirectory(rawEnvelope(t, body)); err == nil || !strings.Contains(err.Error(), "above") {
			t.Errorf("err %v", err)
		}
	})
	t.Run("unknown_field", func(t *testing.T) {
		body := strings.Replace(fmt.Sprintf(good, ka, kb), `"env":"dev"`, `"env":"dev","extra":1`, 1)
		if _, _, err := ParseDirectory(rawEnvelope(t, body)); err == nil || RefusalDetail(err) != DetailDecode {
			t.Errorf("err %v", err)
		}
	})
	t.Run("case_and_duplicate_member", func(t *testing.T) {
		body := strings.Replace(fmt.Sprintf(good, ka, kb), `"env":"dev"`, `"env":"dev","Env":"x"`, 1)
		if _, _, err := ParseDirectory(rawEnvelope(t, body)); err == nil {
			t.Error("accepted")
		}
	})
	t.Run("other_payload_type", func(t *testing.T) {
		env, _ := record.SignEnvelope("text/x", []byte(fmt.Sprintf(good, ka, kb)), keyM)
		if _, _, err := ParseDirectory(env); err == nil {
			t.Error("accepted")
		}
	})
}

func b64(k ed25519.PublicKey) string {
	b, _ := json.Marshal(k)
	return strings.Trim(string(b), `"`)
}

func TestDirectoryGenesis(t *testing.T) {
	d := genesisDir()
	if h, err := VerifyGenesis(genesisEnv(t), "dev"); err != nil || h.Directory.Version.Counter != 1 || len(h.PayloadSHA256) != 64 {
		t.Fatalf("valid genesis: %v", err)
	}
	// Only the approvers sign, with no mgmtd signature: still a genesis for VerifyGenesis.
	env := mustSign(t, d, "approver-a", keyA)
	env = add(t, env, "approver-b", keyB)
	env = add(t, env, "approver-c", keyC)
	if _, err := VerifyGenesis(env, "dev"); err != nil {
		t.Errorf("approvers only: %v", err)
	}
	unsigned := mustSign(t, d, KeyIDMgmt, keyM)
	unsigned = add(t, unsigned, "approver-a", keyA)
	unsigned = add(t, unsigned, "approver-b", keyB)
	wrongKey := mustSign(t, d, KeyIDMgmt, keyM)
	wrongKey = add(t, wrongKey, "approver-a", keyA)
	wrongKey = add(t, wrongKey, "approver-b", keyB)
	wrongKey = add(t, wrongKey, "approver-c", keyA)
	four := d
	four.Approvers = append(approvers(), Approver{ID: "approver-d", Roles: []string{RoleApp}, PublicKey: pub(key(4))})
	fourEnv := mustSign(t, four, "approver-a", keyA)
	fourEnv = add(t, fourEnv, "approver-b", keyB)
	fourEnv = add(t, fourEnv, "approver-c", keyC)
	fourEnv = add(t, fourEnv, "approver-d", key(4))
	notGenesis := d
	notGenesis.Version.Counter = 2
	prev := d
	prev.PreviousSHA256 = strings.Repeat("a", 64)
	for _, r := range []struct {
		name   string
		env    []byte
		envArg string
		detail string
	}{
		{"one_listed_unsigned", unsigned, "dev", DetailSigners},
		{"wrong_key", wrongKey, "dev", DetailSigners},
		{"four_approvers", fourEnv, "dev", DetailSigners},
		{"other_env", genesisEnv(t), "prod", DetailEnv},
		{"counter_two", mustSign(t, notGenesis, KeyIDMgmt, keyM), "dev", DetailVersion},
		{"previous_set", mustSign(t, prev, KeyIDMgmt, keyM), "dev", DetailVersion},
	} {
		t.Run(r.name, func(t *testing.T) {
			_, err := VerifyGenesis(r.env, r.envArg)
			if err == nil || RefusalDetail(err) != r.detail {
				t.Errorf("err %v, detail %q", err, RefusalDetail(err))
			}
		})
	}
}

// next returns the directory that follows held: approver-d joins.
func next(h *Held) Directory {
	d := h.Directory
	d.Version.Counter++
	d.PreviousSHA256 = h.PayloadSHA256
	d.Approvers = append(append([]Approver(nil), d.Approvers...), Approver{ID: "approver-d", Roles: []string{RoleApp}, PublicKey: pub(key(4))})
	return d
}

func TestDirectoryChainRules(t *testing.T) {
	h := heldGenesis(t)
	signed := func(d Directory, signers ...string) []byte {
		env := mustSign(t, d, KeyIDMgmt, keyM)
		ks := map[string]ed25519.PrivateKey{"approver-a": keyA, "approver-b": keyB, "approver-c": keyC, "approver-d": key(4), "x": key(77)}
		for _, s := range signers {
			if s == "mgmtd-key-as-approver" {
				continue
			}
			env = add(t, env, s, ks[s])
		}
		return env
	}
	okDir := next(h)
	mod := func(f func(d *Directory)) Directory { d := next(h); f(&d); return d }
	noMgmt := mustSign(t, okDir, "approver-a", keyA)
	noMgmt = add(t, noMgmt, "approver-b", keyB)
	badMgmt := mustSign(t, okDir, KeyIDMgmt, key(77))
	badMgmt = add(t, badMgmt, "approver-a", keyA)
	badMgmt = add(t, badMgmt, "approver-b", keyB)
	rows := []struct {
		name    string
		env     []byte
		env2    string
		changed bool
		detail  string
	}{
		{"mgmtd_only", signed(okDir), "dev", false, DetailSigners},
		{"one_approver", signed(okDir, "approver-a"), "dev", false, DetailSigners},
		{"same_approver_twice", signed(okDir, "approver-a", "approver-a"), "dev", false, DetailSigners},
		{"approvers_of_new_not_held", signed(okDir, "approver-a", "approver-d"), "dev", false, DetailSigners},
		{"unknown_signer", signed(okDir, "approver-a", "x"), "dev", false, DetailSigners},
		{"no_mgmtd", noMgmt, "dev", false, DetailSigners},
		{"wrong_mgmtd_key", badMgmt, "dev", false, DetailSigners},
		{"counter_skip", signed(mod(func(d *Directory) { d.Version.Counter = 3 }), "approver-a", "approver-b"), "dev", false, DetailVersion},
		{"conflict", signed(mod(func(d *Directory) { d.Version = h.Directory.Version; d.PreviousSHA256 = "" }), "approver-a", "approver-b"), "dev", false, DetailConflict},
		{"previous_mismatch", signed(mod(func(d *Directory) { d.PreviousSHA256 = strings.Repeat("b", 64) }), "approver-a", "approver-b"), "dev", false, DetailPrevious},
		{"other_env", signed(okDir, "approver-a", "approver-b"), "prod", false, DetailEnv},
		{"epoch_change", signed(mod(func(d *Directory) { d.Version = Version{Epoch: 2, Counter: 1} }), "approver-a", "approver-b"), "dev", false, DetailVersion},
		{"valid", signed(okDir, "approver-a", "approver-b"), "dev", true, ""},
		{"valid_any_two", signed(okDir, "approver-c", "approver-b"), "dev", true, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, changed, err := Adopt(h, r.env, r.env2, mgmtKeys)
			if r.detail == "" {
				if err != nil || !changed || got.Directory.Version.Counter != 2 {
					t.Fatalf("changed %v err %v", changed, err)
				}
				if got.PayloadSHA256 == h.PayloadSHA256 {
					t.Error("digest does not change")
				}
				return
			}
			if err == nil || changed || RefusalDetail(err) != r.detail {
				t.Errorf("changed %v err %v detail %q, want %q", changed, err, RefusalDetail(err), r.detail)
			}
		})
	}
	t.Run("lower", func(t *testing.T) {
		h2, _, err := Adopt(h, signed(okDir, "approver-a", "approver-b"), "dev", mgmtKeys)
		if err != nil {
			t.Fatal(err)
		}
		if _, changed, err := Adopt(&h2, genesisEnv(t), "dev", mgmtKeys); changed || RefusalDetail(err) != DetailVersion {
			t.Errorf("changed %v err %v", changed, err)
		}
	})
	t.Run("genesis_on_trust", func(t *testing.T) {
		got, changed, err := Adopt(nil, genesisEnv(t), "dev", mgmtKeys)
		if err != nil || !changed || got.Directory.Version.Counter != 1 {
			t.Fatalf("changed %v err %v", changed, err)
		}
		if _, _, err := Adopt(nil, signed(okDir, "approver-a", "approver-b"), "dev", mgmtKeys); RefusalDetail(err) != DetailVersion {
			t.Errorf("non-genesis on trust: %v", err)
		}
		if _, _, err := Adopt(nil, genesisEnv(t), "prod", mgmtKeys); RefusalDetail(err) != DetailEnv {
			t.Errorf("other env on trust: %v", err)
		}
	})
}

func TestDirectorySameEnvelopeNoop(t *testing.T) {
	h := heldGenesis(t)
	got, changed, err := Adopt(h, h.Envelope, "dev", mgmtKeys)
	if err != nil || changed || got.PayloadSHA256 != h.PayloadSHA256 {
		t.Errorf("changed %v err %v", changed, err)
	}
}
