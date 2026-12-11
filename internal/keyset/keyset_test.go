package keyset

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const testEnv = "dev"

func key(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func pub(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }

func b64(b []byte) string { return base64.StdEncoding.EncodeToString(b) }

// Seeds: recovery-1 to recovery-5 are 11 to 15, a replacement recovery key is 16, mgmtd keys are 21
// and 22, approvers a, b and c are 31, 32 and 33.
var (
	recKeys                = []ed25519.PrivateKey{key(11), key(12), key(13), key(14), key(15)}
	newRec                 = key(16)
	mgmtA, mgmtB           = key(21), key(22)
	keyA, keyB, keyC, keyZ = key(31), key(32), key(33), key(99)
)

func ver(epoch, counter uint64) Version { return Version{Epoch: epoch, Counter: counter} }

func recID(i int) string { return fmt.Sprintf("recovery-%d", i+1) }

// signer is a key with the keyid that it signs under.
type signer struct {
	id  string
	key ed25519.PrivateKey
}

func rec(i int) signer { return signer{recID(i), recKeys[i]} }

func recoverySet(ver Version, prev string, keys []ed25519.PrivateKey) Set {
	s := Set{Class: ClassRecovery, Env: testEnv, Version: ver, PreviousSHA256: prev}
	for i, k := range keys {
		s.Keys = append(s.Keys, Key{ID: recID(i), Kind: KindEd25519, Data: b64(pub(k))})
	}
	return s
}

func mgmtSet(ver Version, prev string, keys ...ed25519.PrivateKey) Set {
	s := Set{Class: ClassMgmtKeys, Env: testEnv, Version: ver, PreviousSHA256: prev}
	for _, k := range keys {
		s.Keys = append(s.Keys, Key{ID: MgmtKeyID(pub(k)), Kind: KindEd25519, Data: b64(pub(k))})
	}
	// The IDs ascend by their hex digits.
	if len(s.Keys) == 2 && s.Keys[0].ID > s.Keys[1].ID {
		s.Keys[0], s.Keys[1] = s.Keys[1], s.Keys[0]
	}
	return s
}

func serial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(1<<60))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// rootOfSize returns a P-256 root whose DER has exactly n bytes. The signature length varies by a
// byte or two, so the helper adjusts the name until the size fits.
func rootOfSize(t *testing.T, n int) Key {
	t.Helper()
	pad := n/2 - 300
	for range 200 {
		k := oddRoot(t, "p256", pad)
		der, _ := base64.StdEncoding.DecodeString(k.Data)
		if len(der) == n {
			return k
		}
		// The name sits in the subject and in the issuer, so a pad counts twice.
		pad = max(0, pad+(n-len(der)+1)/2)
		if len(der) == n-1 {
			pad++
		}
	}
	t.Fatalf("no root of %d bytes", n)
	return Key{}
}

// rootKey returns an x509 key entry for a self-signed CA with the given URI SAN.
func rootKey(t *testing.T, uri string, notBefore, notAfter time.Time) Key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(uri)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: "root"},
		NotBefore: notBefore, NotAfter: notAfter, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return Key{ID: rootID(cert), Kind: KindX509, Data: b64(der)}
}

// oddRoot returns a root that differs from goodRoot by its key algorithm or its size. A pad adds
// bytes of subject name.
func oddRoot(t *testing.T, algo string, pad int) Key {
	t.Helper()
	var priv, pubk any
	switch algo {
	case "ed25519":
		k := key(70)
		priv, pubk = k, pub(k)
	case "p384":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pubk = k, &k.PublicKey
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		priv, pubk = k, &k.PublicKey
	default:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		priv, pubk = k, &k.PublicKey
	}
	u, _ := url.Parse("spiffe://dev.env.poc.internal")
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial(t), Subject: pkix.Name{CommonName: "root" + strings.Repeat("x", pad)},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign, URIs: []*url.URL{u},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pubk, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return Key{ID: rootID(cert), Kind: KindX509, Data: b64(der)}
}

func goodRoot(t *testing.T) Key {
	now := time.Now()
	return rootKey(t, "spiffe://dev.env.poc.internal", now.Add(-time.Hour), now.Add(24*time.Hour))
}

func rootsSet(ver Version, prev string, keys ...Key) Set {
	s := Set{Class: ClassEnvRoots, Env: testEnv, Version: ver, PreviousSHA256: prev, Keys: keys}
	if len(keys) == 2 && keys[0].ID > keys[1].ID {
		s.Keys = []Key{keys[1], keys[0]}
	}
	return s
}

// envelope signs s by the first signer and adds the others in order.
func envelope(t *testing.T, s Set, by ...signer) []byte {
	t.Helper()
	env, err := Sign(s, by[0].id, by[0].key)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range by[1:] {
		if env, err = record.AddSignature(env, PayloadType, g.id, g.key); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func heldOf(t *testing.T, env []byte) *Held {
	t.Helper()
	h, _, err := Parse(env)
	if err != nil {
		t.Fatal(err)
	}
	return &h
}

// rawBy signs s with no check of its shape, to build a set that Sign refuses.
func rawBy(t *testing.T, s Set, by ...signer) []byte {
	t.Helper()
	body := mustMarshal(t, s)
	env, err := record.SignEnvelopeAs(PayloadType, by[0].id, body, by[0].key)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range by[1:] {
		if env, err = record.AddSignature(env, PayloadType, g.id, g.key); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

// rawEnvelope signs JSON text as a key set payload, to test the decoder on exact text.
func rawEnvelope(t *testing.T, body []byte) []byte {
	t.Helper()
	env, err := record.SignEnvelopeAs(PayloadType, "recovery-1", body, recKeys[0])
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// wantDetail fails the test unless err carries the detail.
func wantDetail(t *testing.T, err error, detail string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want detail %q", detail)
	}
	if got := Detail(err); got != detail {
		t.Fatalf("detail %q (%v), want %q", got, err, detail)
	}
}

// TestKeysetRootIntake pins the intake of a new root: ECDSA P-256 only, and at most MaxRootDER bytes.
// A root that a held set already holds is not checked again.
func TestKeysetRootIntake(t *testing.T) {
	huge := rootOfSize(t, MaxRootDER+1)
	for name, c := range map[string]struct {
		root Key
		ok   bool
	}{
		"p256":           {goodRoot(t), true},
		"ed25519":        {oddRoot(t, "ed25519", 0), false},
		"p384":           {oddRoot(t, "p384", 0), false},
		"rsa2048":        {oddRoot(t, "rsa", 0), false},
		"p256_at_cap":    {rootOfSize(t, MaxRootDER), true},
		"p256_above_cap": {huge, false},
	} {
		t.Run(name, func(t *testing.T) {
			set := rootsSet(ver(1, 1), "", c.root)
			_, signErr := Sign(set, "recovery-1", recKeys[0])
			raw := rawBy(t, set, rec(0), rec(1), rec(2))
			_, genErr := GenesisSigned(raw, testEnv, Trust{Recovery: heldOf(t, envelope(t, recoverySet(ver(1, 1), "", recKeys), rec(0)))})
			for what, err := range map[string]error{"Sign": signErr, "GenesisSigned": genErr} {
				if c.ok && err != nil || !c.ok && Detail(err) != DetailShape {
					t.Errorf("%s: %v", what, err)
				}
			}
		})
	}
	t.Run("held_root_not_rechecked", func(t *testing.T) {
		old := oddRoot(t, "rsa", 0)
		held := heldOf(t, rawBy(t, rootsSet(ver(1, 1), "", old), rec(0)))
		recovery := heldOf(t, envelope(t, recoverySet(ver(1, 1), "", recKeys), rec(0)))
		next := rootsSet(ver(1, 2), held.PayloadSHA256, old)
		if _, _, err := Adopt(held, rawBy(t, next, rec(0), rec(1), rec(2)), testEnv, Trust{Recovery: recovery}, Quorum); err != nil {
			t.Fatalf("a held RSA root: %v", err)
		}
	})
	t.Run("adopt_added_root", func(t *testing.T) {
		held := heldOf(t, envelope(t, rootsSet(ver(1, 1), "", goodRoot(t)), rec(0)))
		recovery := heldOf(t, envelope(t, recoverySet(ver(1, 1), "", recKeys), rec(0)))
		next := rootsSet(ver(1, 2), held.PayloadSHA256, held.Set.Keys[0], oddRoot(t, "rsa", 0))
		_, _, err := Adopt(held, rawBy(t, next, rec(0), rec(1), rec(2)), testEnv, Trust{Recovery: recovery}, Quorum)
		if Detail(err) != DetailShape {
			t.Fatalf("an added RSA root: %v", err)
		}
	})
}

func TestKeysetFormatRules(t *testing.T) {
	base := recoverySet(ver(1, 1), "", recKeys)
	if _, _, err := Parse(rawEnvelope(t, mustMarshal(t, base))); err != nil {
		t.Fatalf("baseline: %v", err)
	}
	now := time.Now()
	otherDomain := rootKey(t, "spiffe://prod.env.poc.internal", now.Add(-time.Hour), now.Add(time.Hour))
	mut := func(f func(s *Set)) Set {
		s := recoverySet(ver(1, 1), "", recKeys)
		f(&s)
		return s
	}
	sixth := Key{ID: "recovery-6", Kind: KindEd25519, Data: b64(pub(newRec))}
	rows := []struct {
		name   string
		set    Set
		detail string
	}{
		{"unknown_class", mut(func(s *Set) { s.Class = "export" }), DetailClass},
		{"ids_not_ascending", mut(func(s *Set) { s.Keys[0], s.Keys[1] = s.Keys[1], s.Keys[0] }), DetailShape},
		{"duplicate_id", mut(func(s *Set) { s.Keys[1].ID = s.Keys[0].ID }), DetailShape},
		{"duplicate_data", mut(func(s *Set) { s.Keys[1].Data = s.Keys[0].Data }), DetailShape},
		{"recovery_four", mut(func(s *Set) { s.Keys = s.Keys[:4] }), DetailShape},
		{"recovery_six", mut(func(s *Set) { s.Keys = append(s.Keys, sixth) }), DetailShape},
		{"mgmt_three", mgmtSet(ver(1, 1), "", mgmtA, mgmtB, key(23)), DetailShape},
		{"roots_zero", rootsSet(ver(1, 1), ""), DetailShape},
		{"root_other_domain", rootsSet(ver(1, 1), "", otherDomain), DetailShape},
		{"epoch_zero", mut(func(s *Set) { s.Version.Epoch = 0 }), DetailDecode},
		{"counter_zero", mut(func(s *Set) { s.Version.Counter = 0 }), DetailDecode},
		{"bad_previous", mut(func(s *Set) { s.PreviousSHA256 = "xyz" }), DetailDecode},
		{"bad_env", mut(func(s *Set) { s.Env = "Dev" }), DetailDecode},
		{"wrong_kind", mut(func(s *Set) { s.Keys[0].Kind = KindX509 }), DetailShape},
		{"wrong_mgmt_id", mut(func(s *Set) { s.Class = ClassMgmtKeys; s.Keys = s.Keys[:1] }), DetailShape},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			_, _, err := Parse(rawEnvelope(t, mustMarshal(t, r.set)))
			wantDetail(t, err, r.detail)
			if _, err := Sign(r.set, "recovery-1", recKeys[0]); err == nil {
				t.Error("Sign signs it")
			}
		})
	}
	t.Run("envelope_too_large", func(t *testing.T) {
		_, _, err := Parse(bytes.Repeat([]byte("x"), MaxEnvelopeBytes+1))
		wantDetail(t, err, DetailDecode)
		if err == nil || !strings.Contains(err.Error(), "envelope of") {
			t.Errorf("the size check did not run first: %v", err)
		}
	})
	t.Run("held_set_with_expired_root_parses", func(t *testing.T) {
		now := time.Now()
		old := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(-48*time.Hour), now.Add(-time.Hour))
		set := rootsSet(ver(1, 1), "", old, goodRoot(t))
		h, _, err := Parse(rawBy(t, set, rec(0)))
		if err != nil {
			t.Fatalf("Parse: %v", err)
		}
		certs, err := Roots(h)
		if err != nil || len(certs) != 2 {
			t.Fatalf("Roots: %d certificates, %v", len(certs), err)
		}
	})
	t.Run("sign_expired_root_refused", func(t *testing.T) {
		now := time.Now()
		old := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(-48*time.Hour), now.Add(-time.Hour))
		_, err := Sign(rootsSet(ver(1, 1), "", old), "recovery-1", recKeys[0])
		wantDetail(t, err, DetailShape)
	})
	t.Run("sign_onto_keeps_expired_root_of_held_set", func(t *testing.T) {
		now := time.Now()
		old := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(-48*time.Hour), now.Add(-time.Hour))
		fresh := goodRoot(t)
		held := heldOf(t, rawBy(t, rootsSet(ver(1, 1), "", old), rec(0)))
		next := rootsSet(ver(1, 2), held.PayloadSHA256, old, fresh)
		if _, err := SignOnto(held, next, "recovery-1", recKeys[0]); err != nil {
			t.Fatalf("SignOnto keeps the expired root of the held set: %v", err)
		}
		_, err := SignOnto(held, rootsSet(ver(1, 2), held.PayloadSHA256, old, rootKey(t, "spiffe://dev.env.poc.internal", now.Add(-48*time.Hour), now.Add(-time.Hour))), "recovery-1", recKeys[0])
		wantDetail(t, err, DetailShape)
	})
	t.Run("not_before_skew_within_5m", func(t *testing.T) {
		now := time.Now()
		near := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(4*time.Minute), now.Add(time.Hour))
		if _, err := Sign(rootsSet(ver(1, 1), "", near), "recovery-1", recKeys[0]); err != nil {
			t.Errorf("4 minutes ahead: %v", err)
		}
		far := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(10*time.Minute), now.Add(time.Hour))
		_, err := Sign(rootsSet(ver(1, 1), "", far), "recovery-1", recKeys[0])
		wantDetail(t, err, DetailShape)
	})
	t.Run("too_large", func(t *testing.T) {
		body := append(mustMarshal(t, base), bytes.Repeat([]byte(" "), MaxBytes)...)
		_, _, err := Parse(rawEnvelope(t, body))
		wantDetail(t, err, DetailDecode)
	})
	t.Run("unknown_field", func(t *testing.T) {
		body := bytes.Replace(mustMarshal(t, base), []byte(`"keys"`), []byte(`"extra":1,"keys"`), 1)
		_, _, err := Parse(rawEnvelope(t, body))
		wantDetail(t, err, DetailDecode)
	})
	t.Run("wrong_payload_type", func(t *testing.T) {
		env, err := record.SignEnvelope(EpochPayloadType, mustMarshal(t, base), recKeys[0])
		if err != nil {
			t.Fatal(err)
		}
		_, _, err = Parse(env)
		wantDetail(t, err, DetailDecode)
	})
	t.Run("accessors", func(t *testing.T) {
		held := heldOf(t, envelope(t, base, rec(0)))
		if got := RecoveryKeys(*held); len(got) != 5 || !got["recovery-3"].Equal(pub(recKeys[2])) {
			t.Errorf("RecoveryKeys: %v", got)
		}
		if MgmtKeys(*held) != nil {
			t.Error("MgmtKeys of a recovery set")
		}
		m := heldOf(t, envelope(t, mgmtSet(ver(1, 1), "", mgmtA, mgmtB), rec(0)))
		if got := MgmtKeys(*m); len(got) != 2 {
			t.Errorf("MgmtKeys: %d keys", len(got))
		}
		r := heldOf(t, envelope(t, rootsSet(ver(1, 1), "", goodRoot(t), goodRoot(t)), rec(0)))
		certs, err := Roots(*r)
		if err != nil || len(certs) != 2 {
			t.Errorf("Roots: %d, %v", len(certs), err)
		}
		if got, _ := Roots(*held); got != nil {
			t.Error("Roots of a recovery set")
		}
	})
}

func TestKeysetGenesis(t *testing.T) {
	set := recoverySet(ver(1, 1), "", recKeys)
	genesis := envelope(t, set, rec(0))
	body := payload(genesis)
	proof := func(i int) []byte {
		p, err := record.SignEnvelopeAs(PayloadType, recID(i), body, recKeys[i])
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	all := [][]byte{proof(0), proof(1), proof(2), proof(3), proof(4)}
	other, err := record.SignEnvelopeAs(PayloadType, "recovery-5", []byte(`{}`), recKeys[4])
	if err != nil {
		t.Fatal(err)
	}
	rows := []struct {
		name   string
		env    []byte
		pop    [][]byte
		genEnv string
		detail string
	}{
		{"recovery_pop_missing_one", genesis, all[:4], testEnv, DetailSigners},
		{"proof_of_other_payload", genesis, append(all[:4:4], other), testEnv, DetailSigners},
		{"proof_twice", genesis, append(all[:4:4], all[3]), testEnv, DetailSigners},
		{"not_a_genesis", envelope(t, recoverySet(ver(1, 2), strings.Repeat("a", 64), recKeys), rec(0)), all, testEnv, DetailVersion},
		{"other_env", genesis, all, "prod", DetailEnv},
		{"too_many_proofs", genesis, append(all[:5:5], all[0]), testEnv, DetailSigners},
		{"non_recovery_class", envelope(t, mgmtSet(ver(1, 1), "", mgmtA), rec(0)), all, testEnv, DetailClass},
		{"valid", genesis, all, testEnv, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			h, err := Genesis(r.env, r.genEnv, r.pop)
			if r.detail == "" {
				if err != nil || h.Set.Version != (ver(1, 1)) || h.PayloadSHA256 == "" {
					t.Fatalf("Genesis: %+v, %v", h.Set.Version, err)
				}
				return
			}
			wantDetail(t, err, r.detail)
		})
	}
	t.Run("signed_genesis_refuses_recovery_class", func(t *testing.T) {
		_, err := GenesisSigned(genesis, testEnv, Trust{Recovery: heldOf(t, genesis)})
		wantDetail(t, err, DetailClass)
	})
	t.Run("signed_genesis_of_roots", func(t *testing.T) {
		recovery := heldOf(t, genesis)
		g := rootsSet(ver(1, 1), "", goodRoot(t))
		if _, err := GenesisSigned(envelope(t, g, rec(0), rec(1), rec(2)), testEnv, Trust{Recovery: recovery}); err != nil {
			t.Fatalf("GenesisSigned: %v", err)
		}
		now := time.Now()
		old := rootKey(t, "spiffe://dev.env.poc.internal", now.Add(-48*time.Hour), now.Add(-time.Hour))
		_, err := GenesisSigned(rawBy(t, rootsSet(ver(1, 1), "", old), rec(0), rec(1), rec(2)), testEnv, Trust{Recovery: recovery})
		wantDetail(t, err, DetailShape)
	})
	t.Run("signed_genesis_needs_quorum", func(t *testing.T) {
		recovery := heldOf(t, genesis)
		g := mgmtSet(ver(1, 1), "", mgmtA)
		_, err := GenesisSigned(envelope(t, g, rec(0), rec(1)), testEnv, Trust{Recovery: recovery})
		wantDetail(t, err, DetailSigners)
		if _, err := GenesisSigned(envelope(t, g, rec(0), rec(1), rec(2)), testEnv, Trust{Recovery: recovery}); err != nil {
			t.Fatalf("GenesisSigned: %v", err)
		}
	})
}

// statementEnv signs a statement by the signers.
func statementEnv(t *testing.T, st Statement, by ...signer) []byte {
	t.Helper()
	body := mustMarshal(t, st)
	env, err := record.SignEnvelopeAs(EpochPayloadType, by[0].id, body, by[0].key)
	if err != nil {
		t.Fatal(err)
	}
	for _, g := range by[1:] {
		if env, err = record.AddSignature(env, EpochPayloadType, g.id, g.key); err != nil {
			t.Fatal(err)
		}
	}
	return env
}

func approverDir() *approve.Held {
	return &approve.Held{Directory: approve.Directory{Env: testEnv, Approvers: []approve.Approver{
		{ID: "approver-a", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyA)},
		{ID: "approver-b", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyB)},
		{ID: "approver-c", Roles: []string{approve.RoleApp}, PublicKey: pub(keyC)},
		{ID: "recovery-9", Roles: []string{approve.RolePlatform}, PublicKey: pub(keyZ)},
	}}}
}

func strings64() string { return strings.Repeat("a", 64) }

// signRaw signs the text as an epoch statement payload by the signers.
func signRaw(body string, by ...signer) ([]byte, error) {
	env, err := record.SignEnvelopeAs(EpochPayloadType, by[0].id, []byte(body), by[0].key)
	if err != nil {
		return nil, err
	}
	for _, g := range by[1:] {
		if env, err = record.AddSignature(env, EpochPayloadType, g.id, g.key); err != nil {
			return nil, err
		}
	}
	return env, nil
}
