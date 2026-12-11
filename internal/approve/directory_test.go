package approve

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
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

// genesisEnv is a genesis that mgmtd and the three approvers sign: 4 signatures, the cap.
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
			d.Approvers = append(d.Approvers, Approver{ID: fmt.Sprintf("a%02d", i), Roles: []string{RolePlatform}, PublicKey: pub(key(byte(20 + i)))})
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
		{"repeated_role", mut(func(d *Directory) { d.Approvers[0].Roles = []string{RolePlatform, RolePlatform} })},
		{"no_platform", mut(func(d *Directory) { d.Approvers[0].Roles = []string{RoleApp}; d.Approvers[1].Roles = []string{RoleApp} })},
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
	t.Run("five_signatures", func(t *testing.T) {
		if _, _, err := ParseDirectory(fiveSigs(t, genesisEnv(t))); err == nil || RefusalDetail(err) != DetailDecode {
			t.Errorf("err %v", err)
		}
	})
	t.Run("bad_base64_signature", func(t *testing.T) {
		env := badBase64(t, mustSign(t, genesisDir(), "approver-a", keyA))
		if _, err := VerifyGenesis(env, "dev"); err == nil || RefusalDetail(err) != DetailSigners {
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
			got, changed, err := Adopt(h, r.env, r.env2, Signers{MgmtKeys: mgmtKeys})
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
		h2, _, err := Adopt(h, signed(okDir, "approver-a", "approver-b"), "dev", Signers{MgmtKeys: mgmtKeys})
		if err != nil {
			t.Fatal(err)
		}
		if _, changed, err := Adopt(&h2, genesisEnv(t), "dev", Signers{MgmtKeys: mgmtKeys}); changed || RefusalDetail(err) != DetailVersion {
			t.Errorf("changed %v err %v", changed, err)
		}
	})
	t.Run("nil_held_unpinned", func(t *testing.T) {
		for _, env := range [][]byte{genesisEnv(t), signed(okDir, "approver-a", "approver-b")} {
			if _, changed, err := Adopt(nil, env, "dev", Signers{MgmtKeys: mgmtKeys}); changed || RefusalDetail(err) != DetailUnpinned {
				t.Errorf("changed %v err %v", changed, err)
			}
		}
	})
	t.Run("approver_key_is_mgmtd_key", func(t *testing.T) {
		d := mod(func(d *Directory) { d.Approvers[2].PublicKey = pub(keyM) })
		if _, _, err := Adopt(h, signed(d, "approver-a", "approver-b"), "dev", Signers{MgmtKeys: mgmtKeys}); RefusalDetail(err) != DetailSigners {
			t.Errorf("err %v", err)
		}
	})
	t.Run("trust_pin", func(t *testing.T) {
		later, _, err := Adopt(h, signed(okDir, "approver-a", "approver-b"), "dev", Signers{MgmtKeys: mgmtKeys})
		if err != nil {
			t.Fatal(err)
		}
		for _, env := range [][]byte{genesisEnv(t), later.Envelope} {
			got, err := TrustPin(env, "dev")
			if err != nil || !bytes.Equal(got.Envelope, env) || len(got.PayloadSHA256) != 64 {
				t.Errorf("TrustPin: %v", err)
			}
		}
		if _, err := TrustPin(later.Envelope, "prod"); RefusalDetail(err) != DetailEnv {
			t.Errorf("other env: %v", err)
		}
		if _, err := TrustPin([]byte("{}"), "dev"); err == nil || RefusalDetail(err) != DetailDecode {
			t.Errorf("garbage: %v", err)
		}
	})
}

// A change that adds, removes or re-keys a platform approver, or that gives the platform role, needs
// a platform approver among the signers of the held directory.
func TestDirectoryPlatformChangeNeedsPlatformSigner(t *testing.T) {
	keyD, keyE, keyF := key(4), key(5), key(6)
	ks := map[string]ed25519.PrivateKey{"approver-a": keyA, "approver-b": keyB, "approver-c": keyC, "approver-d": keyD, "approver-e": keyE}
	signed := func(dir Directory, ids ...string) []byte {
		env := mustSign(t, dir, KeyIDMgmt, keyM)
		for _, id := range ids {
			env = add(t, env, id, ks[id])
		}
		return env
	}
	// The held directory has two platform approvers and three application approvers.
	h := *heldGenesis(t)
	for _, extra := range []Approver{
		{ID: "approver-d", Roles: []string{RoleApp}, PublicKey: pub(keyD)},
		{ID: "approver-e", Roles: []string{RoleApp}, PublicKey: pub(keyE)},
	} {
		d := h.Directory
		d.Version.Counter++
		d.PreviousSHA256 = h.PayloadSHA256
		d.Approvers = append(slices.Clone(d.Approvers), extra)
		next, _, err := Adopt(&h, signed(d, "approver-a", "approver-b"), "dev", Signers{MgmtKeys: mgmtKeys})
		if err != nil {
			t.Fatal(err)
		}
		h = next
	}
	withApprovers := func(as ...Approver) Directory {
		d := h.Directory
		d.Version.Counter++
		d.PreviousSHA256 = h.PayloadSHA256
		d.Approvers = as
		return d
	}
	by := func(id string) Approver {
		for _, a := range h.Directory.Approvers {
			if a.ID == id {
				return a
			}
		}
		t.Fatalf("no approver %s", id)
		return Approver{}
	}
	a, b, c, d, e := by("approver-a"), by("approver-b"), by("approver-c"), by("approver-d"), by("approver-e")
	f := func(roles ...string) Approver { return Approver{ID: "approver-f", Roles: roles, PublicKey: pub(keyF)} }
	cPlatform := Approver{ID: c.ID, Roles: []string{RolePlatform, RoleApp}, PublicKey: c.PublicKey}
	bRekeyed := Approver{ID: b.ID, Roles: b.Roles, PublicKey: pub(keyF)}
	for _, r := range []struct {
		name string
		dir  Directory
		ids  []string
		ok   bool
	}{
		{"add_platform_by_app_approvers", withApprovers(a, b, c, d, e, f(RolePlatform)), []string{"approver-c", "approver-d"}, false},
		{"add_platform_with_platform_signer", withApprovers(a, b, c, d, e, f(RolePlatform)), []string{"approver-a", "approver-c"}, true},
		{"grant_platform_by_app_approvers", withApprovers(a, b, cPlatform, d, e), []string{"approver-c", "approver-d"}, false},
		{"remove_platform_by_app_approvers", withApprovers(a, c, d, e), []string{"approver-c", "approver-d"}, false},
		{"remove_platform_with_platform_signer", withApprovers(a, c, d, e), []string{"approver-a", "approver-c"}, true},
		{"rekey_platform_by_app_approvers", withApprovers(a, bRekeyed, c, d, e), []string{"approver-c", "approver-d"}, false},
		{"add_app_by_app_approvers", withApprovers(a, b, c, d, e, f(RoleApp)), []string{"approver-c", "approver-d"}, true},
	} {
		t.Run(r.name, func(t *testing.T) {
			got, changed, err := Adopt(&h, signed(r.dir, r.ids...), "dev", Signers{MgmtKeys: mgmtKeys})
			if r.ok {
				if err != nil || !changed || got.Directory.Version.Counter != h.Directory.Version.Counter+1 {
					t.Fatalf("changed %v err %v", changed, err)
				}
				return
			}
			if err == nil || changed || RefusalDetail(err) != DetailSigners {
				t.Errorf("changed %v err %v detail %q, want %q", changed, err, RefusalDetail(err), DetailSigners)
			}
		})
	}
}

// chainOf returns n directory envelopes after the genesis. Change i renames the env label of
// approver-c's key owner by adding then removing approver-d, so each change is a valid step.
func chainOf(t *testing.T, g *Held, n int) [][]byte {
	t.Helper()
	var chain [][]byte
	cur := *g
	for i := range n {
		d := cur.Directory
		d.Version.Counter++
		d.PreviousSHA256 = cur.PayloadSHA256
		if i%2 == 0 {
			d.Approvers = append(append([]Approver(nil), d.Approvers...), Approver{ID: "approver-d", Roles: []string{RoleApp}, PublicKey: pub(key(4))})
		} else {
			d.Approvers = d.Approvers[:3]
		}
		env := mustSign(t, d, KeyIDMgmt, keyM)
		env = add(t, env, "approver-a", keyA)
		env = add(t, env, "approver-b", keyB)
		next, ch, err := Adopt(&cur, env, "dev", Signers{MgmtKeys: mgmtKeys})
		if err != nil || !ch {
			t.Fatalf("link %d: %v", i, err)
		}
		chain, cur = append(chain, env), next
	}
	return chain
}

func TestAdoptChain(t *testing.T) {
	g := heldGenesis(t)
	chain := chainOf(t, g, 9)
	for _, n := range []int{1, 2, 3, 8} {
		t.Run(fmt.Sprintf("behind_%d", n), func(t *testing.T) {
			got, changed, err := AdoptChain(g, chain[:n], "dev", Signers{MgmtKeys: mgmtKeys})
			if err != nil || !changed || got.Directory.Version.Counter != uint64(1+n) {
				t.Fatalf("changed %v err %v", changed, err)
			}
		})
	}
	t.Run("ahead_of_part", func(t *testing.T) {
		mid, _, err := AdoptChain(g, chain[:2], "dev", Signers{MgmtKeys: mgmtKeys})
		if err != nil {
			t.Fatal(err)
		}
		got, changed, err := AdoptChain(&mid, chain[:4], "dev", Signers{MgmtKeys: mgmtKeys})
		if err != nil || !changed || got.Directory.Version.Counter != 5 {
			t.Fatalf("changed %v err %v", changed, err)
		}
		same, changed, err := AdoptChain(&got, chain[:4], "dev", Signers{MgmtKeys: mgmtKeys})
		if err != nil || changed || same.PayloadSHA256 != got.PayloadSHA256 {
			t.Errorf("repeat: changed %v err %v", changed, err)
		}
	})
	t.Run("nine_links", func(t *testing.T) {
		if _, _, err := AdoptChain(g, chain, "dev", Signers{MgmtKeys: mgmtKeys}); err == nil || RefusalDetail(err) != DetailDecode {
			t.Errorf("err %v", err)
		}
	})
	t.Run("gap", func(t *testing.T) {
		if _, changed, err := AdoptChain(g, chain[1:3], "dev", Signers{MgmtKeys: mgmtKeys}); changed || RefusalDetail(err) != DetailVersion {
			t.Errorf("changed %v err %v", changed, err)
		}
	})
	t.Run("bad_link_changes_nothing", func(t *testing.T) {
		bad := append([][]byte(nil), chain[:3]...)
		bad[2] = mustSign(t, mustParse(t, chain[2]).Directory, KeyIDMgmt, keyM)
		if _, changed, err := AdoptChain(g, bad, "dev", Signers{MgmtKeys: mgmtKeys}); changed || RefusalDetail(err) != DetailSigners {
			t.Errorf("changed %v err %v", changed, err)
		}
	})
	t.Run("fork", func(t *testing.T) {
		d := mustParse(t, chain[0]).Directory
		d.Approvers = d.Approvers[:3]
		fork := mustSign(t, d, KeyIDMgmt, keyM)
		fork = add(t, fork, "approver-a", keyA)
		fork = add(t, fork, "approver-b", keyB)
		if _, changed, err := AdoptChain(g, [][]byte{chain[0], fork}, "dev", Signers{MgmtKeys: mgmtKeys}); changed || err == nil || RefusalDetail(err) != DetailConflict {
			t.Errorf("changed %v err %v", changed, err)
		}
	})
	t.Run("nil_held", func(t *testing.T) {
		if _, _, err := AdoptChain(nil, chain[:1], "dev", Signers{MgmtKeys: mgmtKeys}); err == nil || RefusalDetail(err) != DetailUnpinned {
			t.Errorf("err %v", err)
		}
	})
	t.Run("empty", func(t *testing.T) {
		if got, changed, err := AdoptChain(g, nil, "dev", Signers{MgmtKeys: mgmtKeys}); err != nil || changed || got.PayloadSHA256 != g.PayloadSHA256 {
			t.Errorf("changed %v err %v", changed, err)
		}
	})
}

func mustParse(t *testing.T, env []byte) Held {
	t.Helper()
	h, _, err := ParseDirectory(env)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func TestDirectorySameEnvelopeNoop(t *testing.T) {
	h := heldGenesis(t)
	got, changed, err := Adopt(h, h.Envelope, "dev", Signers{MgmtKeys: mgmtKeys})
	if err != nil || changed || got.PayloadSHA256 != h.PayloadSHA256 {
		t.Errorf("changed %v err %v", changed, err)
	}
}

func TestRefusalDetailNil(t *testing.T) {
	if RefusalDetail(nil) != "" {
		t.Error("nil error has a detail")
	}
}

// recoveryKeys holds four recovery keys by keyid, with seeds 41 to 44.
func recoveryKeys() (map[string]ed25519.PublicKey, map[string]ed25519.PrivateKey) {
	pubs, privs := map[string]ed25519.PublicKey{}, map[string]ed25519.PrivateKey{}
	for i := 1; i <= 4; i++ {
		id := fmt.Sprintf("%s%d", KeyIDRecoveryPrefix, i)
		privs[id] = key(byte(40 + i))
		pubs[id] = pub(privs[id])
	}
	return pubs, privs
}

// signAll signs d once per signer, in order. A signer name is mgmtd, an approver ID or a recovery
// keyid.
func signAll(t *testing.T, d Directory, signers ...string) []byte {
	t.Helper()
	_, rec := recoveryKeys()
	ks := map[string]ed25519.PrivateKey{KeyIDMgmt: keyM, "approver-a": keyA, "approver-b": keyB, "approver-c": keyC}
	for id, k := range rec {
		ks[id] = k
	}
	var env []byte
	for i, id := range signers {
		if i == 0 {
			env = mustSign(t, d, id, ks[id])
		} else {
			env = add(t, env, id, ks[id])
		}
	}
	return env
}

func TestDirectoryQuorumChange(t *testing.T) {
	h := heldGenesis(t)
	recPub, _ := recoveryKeys()
	s := Signers{MgmtKeys: mgmtKeys, Recovery: recPub}
	removePlatform := next(h)
	removePlatform.Approvers = removePlatform.Approvers[1:3]
	// The recovery key signs under the keyid of another recovery key.
	_, rec := recoveryKeys()
	wrongID := signAll(t, next(h), "recovery-1", "recovery-2")
	wrongID = add(t, wrongID, "recovery-3", rec["recovery-4"])
	rows := []struct {
		name string
		env  []byte
		ok   bool
	}{
		{"quorum_add", signAll(t, next(h), "recovery-1", "recovery-2", "recovery-3"), true},
		{"quorum_without_mgmtd", signAll(t, removePlatform, "recovery-2", "recovery-3", "recovery-4"), true},
		{"two_recovery", signAll(t, next(h), "recovery-1", "recovery-2"), false},
		{"recovery_key_twice", signAll(t, next(h), "recovery-1", "recovery-1", "recovery-2"), false},
		{"recovery_keyid_on_other_key", wrongID, false},
		{"two_recovery_and_one_approver", signAll(t, next(h), "recovery-1", "recovery-2", "approver-a"), false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, changed, err := Adopt(h, r.env, "dev", s)
			if r.ok {
				if err != nil || !changed || got.Directory.Version.Counter != 2 {
					t.Fatalf("changed %v err %v", changed, err)
				}
				return
			}
			if err == nil || changed || RefusalDetail(err) != DetailSigners {
				t.Errorf("changed %v err %v detail %q", changed, err, RefusalDetail(err))
			}
		})
	}
	t.Run("recovery_ids_without_prefix", func(t *testing.T) {
		keys := map[string]ed25519.PublicKey{"other-1": recPub["recovery-1"], "other-2": recPub["recovery-2"], "other-3": recPub["recovery-3"]}
		env := mustSign(t, next(h), "other-1", rec["recovery-1"])
		env = add(t, env, "other-2", rec["recovery-2"])
		env = add(t, env, "other-3", rec["recovery-3"])
		if _, _, err := Adopt(h, env, "dev", Signers{Recovery: keys}); RefusalDetail(err) != DetailSigners {
			t.Errorf("err %v", err)
		}
	})
	t.Run("recovery_ids_share_a_key", func(t *testing.T) {
		keys := maps.Clone(recPub)
		keys["recovery-3"] = keys["recovery-2"]
		env := signAll(t, next(h), "recovery-1", "recovery-2")
		env = add(t, env, "recovery-3", rec["recovery-2"])
		if _, _, err := Adopt(h, env, "dev", Signers{Recovery: keys}); RefusalDetail(err) != DetailSigners {
			t.Errorf("err %v", err)
		}
	})
	t.Run("recovery_keys_not_held", func(t *testing.T) {
		env := signAll(t, next(h), "recovery-1", "recovery-2", "recovery-3")
		if _, _, err := Adopt(h, env, "dev", Signers{MgmtKeys: mgmtKeys}); RefusalDetail(err) != DetailSigners {
			t.Errorf("err %v", err)
		}
	})
	t.Run("approver_key_of_mgmtd", func(t *testing.T) {
		d := next(h)
		d.Approvers[3].PublicKey = pub(keyM)
		env := signAll(t, d, "recovery-1", "recovery-2", "recovery-3")
		if _, _, err := Adopt(h, env, "dev", s); RefusalDetail(err) != DetailSigners {
			t.Errorf("err %v", err)
		}
	})
}

func TestDirectoryRemovalByTwo(t *testing.T) {
	h := heldGenesis(t)
	s := Signers{MgmtKeys: mgmtKeys}
	remove := func(d *Directory) { d.Approvers = d.Approvers[:2] }
	roleChange := func(d *Directory) { d.Approvers[2].Roles = []string{RolePlatform, RoleApp} }
	withDir := func(f func(d *Directory)) Directory {
		d := h.Directory
		d.Version.Counter++
		d.PreviousSHA256 = h.PayloadSHA256
		d.Approvers = slices.Clone(d.Approvers)
		if f != nil {
			f(&d)
		}
		return d
	}
	rows := []struct {
		name string
		dir  Directory
		ok   bool
	}{
		{"remove_valid", withDir(remove), true},
		{"add_by_two_refused", next(h), false},
		{"role_change_by_two_refused", withDir(roleChange), false},
		{"no_change_by_two_refused", withDir(nil), false},
		{"remove_and_rekey_refused", withDir(func(d *Directory) {
			d.Approvers[1].PublicKey = pub(key(77))
			d.Approvers = d.Approvers[:2]
		}), false},
		{"remove_and_rerole_refused", withDir(func(d *Directory) {
			d.Approvers[1].Roles = []string{RolePlatform, RoleApp}
			d.Approvers = d.Approvers[:2]
		}), false},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, changed, err := Adopt(h, signAll(t, r.dir, "approver-a", "approver-b"), "dev", s)
			if r.ok {
				if err != nil || !changed || len(got.Directory.Approvers) != 2 {
					t.Fatalf("changed %v err %v", changed, err)
				}
				return
			}
			if err == nil || changed || RefusalDetail(err) != DetailSigners {
				t.Errorf("changed %v err %v detail %q", changed, err, RefusalDetail(err))
			}
		})
	}
	t.Run("two_app_approvers_refused", func(t *testing.T) {
		keyD := key(4)
		d := h.Directory
		d.Version.Counter++
		d.PreviousSHA256 = h.PayloadSHA256
		d.Approvers = append(slices.Clone(d.Approvers), Approver{ID: "approver-d", Roles: []string{RoleApp}, PublicKey: pub(keyD)})
		with, _, err := Adopt(h, signAll(t, d, KeyIDMgmt, "approver-a", "approver-b"), "dev", s)
		if err != nil {
			t.Fatal(err)
		}
		rm := with.Directory
		rm.Version.Counter++
		rm.PreviousSHA256 = with.PayloadSHA256
		rm.Approvers = []Approver{rm.Approvers[0], rm.Approvers[2], rm.Approvers[3]}
		env := add(t, mustSign(t, rm, "approver-c", keyC), "approver-d", keyD)
		if _, changed, err := Adopt(&with, env, "dev", s); changed || RefusalDetail(err) != DetailSigners {
			t.Errorf("changed %v err %v", changed, err)
		}
		okEnv := add(t, mustSign(t, rm, "approver-a", keyA), "approver-c", keyC)
		if _, changed, err := Adopt(&with, okEnv, "dev", s); !changed || err != nil {
			t.Errorf("platform signer: changed %v err %v", changed, err)
		}
	})
	t.Run("one_approver_refused", func(t *testing.T) {
		if _, _, err := Adopt(h, signAll(t, withDir(remove), "approver-a"), "dev", s); RefusalDetail(err) != DetailSigners {
			t.Errorf("err %v", err)
		}
	})
}

func TestDirectoryEpochChange(t *testing.T) {
	h := heldGenesis(t)
	raised := func(epoch, counter uint64) Directory {
		d := next(h)
		d.Version = Version{Epoch: epoch, Counter: counter}
		return d
	}
	rows := []struct {
		name   string
		dir    Directory
		epoch  uint64
		detail string
	}{
		{"with_statement", raised(2, 1), 2, ""},
		{"with_higher_statement", raised(2, 1), 5, ""},
		{"without_statement", raised(2, 1), 1, DetailVersion},
		{"counter_not_one", raised(2, 2), 2, DetailVersion},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			s := Signers{MgmtKeys: mgmtKeys, Epoch: r.epoch}
			got, changed, err := Adopt(h, signAll(t, r.dir, KeyIDMgmt, "approver-a", "approver-b"), "dev", s)
			if r.detail == "" {
				if err != nil || !changed || got.Directory.Version != r.dir.Version {
					t.Fatalf("changed %v err %v", changed, err)
				}
				return
			}
			if err == nil || changed || RefusalDetail(err) != r.detail {
				t.Errorf("changed %v err %v detail %q, want %q", changed, err, RefusalDetail(err), r.detail)
			}
		})
	}
}

func TestDirectoryReservedIDs(t *testing.T) {
	rows := []struct {
		name string
		id   string
		ok   bool
	}{
		{"mgmtd", "mgmtd", false},
		{"recovery_1", "recovery-1", false},
		{"recovery_prefix", "recovery-abc", false},
		{"recoverylike_allowed", "recovery1", true},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			d := genesisDir()
			d.Approvers = append(slices.Clone(d.Approvers), Approver{ID: r.id, Roles: []string{RoleApp}, PublicKey: pub(key(60))})
			_, err := SignDirectory(d, KeyIDMgmt, keyM)
			if r.ok != (err == nil) || (err != nil && RefusalDetail(err) != DetailDecode) {
				t.Errorf("err %v", err)
			}
		})
	}
}
