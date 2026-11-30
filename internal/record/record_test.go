package record

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

// testJWKS is a key set with one P-256 public key.
var testJWKS = func() json.RawMessage {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	raw, err := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "ec-1"}}})
	if err != nil {
		panic(err)
	}
	return raw
}()

func testCell() Cell {
	return Cell{
		Name:     "dev-cell-1",
		Env:      "dev",
		Issuer:   "https://10.0.0.1:6443",
		JWKS:     testJWKS,
		Subjects: []Subject{{Namespace: "celld", ServiceAccount: "celld"}},
		Epoch:    1,
		Counter:  7,
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv := testKey(t)
	env, err := Sign(testCell(), priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(env, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "dev-cell-1" || got.Counter != 7 || got.Epoch != 1 || got.Revoked ||
		len(got.Subjects) != 1 || got.Subjects[0].Namespace != "celld" {
		t.Fatalf("unexpected cell %+v", got)
	}
}

func TestVerifyRejectsWrongKey(t *testing.T) {
	_, priv := testKey(t)
	other, _ := testKey(t)
	env, _ := Sign(testCell(), priv)
	if _, err := Verify(env, []ed25519.PublicKey{other}); err == nil {
		t.Fatal("expected an error for a wrong key")
	}
	if _, err := Verify(env, nil); err == nil {
		t.Fatal("expected an error for no keys")
	}
}

func mutate(t *testing.T, env []byte, f func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(env, &m); err != nil {
		t.Fatal(err)
	}
	f(m)
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestVerifyRejectsTamperedPayload(t *testing.T) {
	pub, priv := testKey(t)
	env, _ := Sign(testCell(), priv)
	c := testCell()
	c.Revoked = false
	c.Counter = 8
	body, _ := json.Marshal(c)
	bad := mutate(t, env, func(m map[string]any) {
		m["payload"] = base64.StdEncoding.EncodeToString(body)
	})
	if _, err := Verify(bad, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("expected an error for a tampered payload")
	}
}

func TestVerifyRejectsWrongPayloadType(t *testing.T) {
	pub, priv := testKey(t)
	env, _ := Sign(testCell(), priv)
	bad := mutate(t, env, func(m map[string]any) { m["payloadType"] = "text/plain" })
	_, err := Verify(bad, []ed25519.PublicKey{pub})
	if err == nil || !strings.Contains(err.Error(), "payload type") {
		t.Fatalf("expected a payload type error, got %v", err)
	}
}

func TestVerifyRejectsNoSignatures(t *testing.T) {
	pub, priv := testKey(t)
	env, _ := Sign(testCell(), priv)
	bad := mutate(t, env, func(m map[string]any) { m["signatures"] = []any{} })
	if _, err := Verify(bad, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("expected an error for no signatures")
	}
}

func TestVerifyRejectsUnknownFields(t *testing.T) {
	pub, priv := testKey(t)
	body := []byte(`{"name":"dev-cell-1","bogus":true}`)
	env, err := signPayload(body, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("expected an error for an unknown field")
	}
}

func TestPAEMatchesSpecVector(t *testing.T) {
	got := string(pae("http://example.com/HelloWorld", []byte("hello world")))
	want := "DSSEv1 29 http://example.com/HelloWorld 11 hello world"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestVerifyRejectsIncompleteRecords(t *testing.T) {
	pub, priv := testKey(t)
	cases := map[string]func(c *Cell){
		"empty name":   func(c *Cell) { c.Name = "" },
		"empty env":    func(c *Cell) { c.Env = "" },
		"empty issuer": func(c *Cell) { c.Issuer = "" },
		"empty keys":   func(c *Cell) { c.JWKS = json.RawMessage(`{"keys":[]}`) },
		"not a set":    func(c *Cell) { c.JWKS = json.RawMessage(`[1]`) },
		// A key that go-jose cannot parse, and a symmetric key, are no public key that checks a token.
		"no usable key": func(c *Cell) { c.JWKS = json.RawMessage(`{"keys":[{"kty":"RSA"}]}`) },
		"only a secret": func(c *Cell) { c.JWKS = json.RawMessage(`{"keys":[{"kty":"oct","k":"c2VjcmV0LXNlY3JldC1zZWNyZXQ"}]}`) },
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			c := testCell()
			f(&c)
			env, err := Sign(c, priv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(env, []ed25519.PublicKey{pub}); err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestVerifyRejectsJWKSThatIsNotAnObject(t *testing.T) {
	pub, priv := testKey(t)
	body := []byte(`{"name":"a","env":"dev","issuer":"i","jwks":"notjson"}`)
	env, _ := signPayload(body, priv)
	if _, err := Verify(env, []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("expected an error")
	}
}

func TestVerifyRejectsTrailingData(t *testing.T) {
	pub, priv := testKey(t)
	good, _ := json.Marshal(testCell())
	for _, tail := range []string{"}", "]", ` {"x":1}`, " x"} {
		env, _ := signPayload(append(append([]byte{}, good...), tail...), priv)
		if _, err := Verify(env, []ed25519.PublicKey{pub}); err == nil {
			t.Fatalf("expected an error for tail %q", tail)
		}
	}
}

func TestVerifyAcceptsTrailingWhitespace(t *testing.T) {
	pub, priv := testKey(t)
	good, _ := json.Marshal(testCell())
	env, _ := signPayload(append(good, '\n'), priv)
	if _, err := Verify(env, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("trailing whitespace must pass: %v", err)
	}
}

func TestVerifyMultiSignatureRule(t *testing.T) {
	pub, priv := testKey(t)
	env, _ := Sign(testCell(), priv)
	garbage := map[string]any{"sig": base64.StdEncoding.EncodeToString([]byte("garbage"))}
	withGarbage := func(m map[string]any) {
		m["signatures"] = append([]any{garbage}, m["signatures"].([]any)...)
	}
	if _, err := Verify(mutate(t, env, withGarbage), []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("one valid plus garbage must pass: %v", err)
	}
	onlyGarbage := func(m map[string]any) { m["signatures"] = []any{garbage, garbage} }
	if _, err := Verify(mutate(t, env, onlyGarbage), []ed25519.PublicKey{pub}); err == nil {
		t.Fatal("only invalid signatures must fail")
	}
}

const otherType = "application/vnd.poc.other+json"

func TestEnvelopeSentinels(t *testing.T) {
	pub, priv := testKey(t)
	keys := []ed25519.PublicKey{pub}
	body := []byte(`{"a":1}`)
	env, err := SignEnvelope(otherType, body, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyEnvelope(env, otherType, keys)
	if err != nil || string(got) != string(body) {
		t.Fatalf("round trip: %q %v", got, err)
	}

	foreignPub, _ := testKey(t)
	cases := []struct {
		name string
		env  []byte
		typ  string
		keys []ed25519.PublicKey
		want error
	}{
		{"other_type", env, PayloadType, keys, ErrPayloadType},
		{"no_signatures", mutate(t, env, func(m map[string]any) { m["signatures"] = []any{} }), otherType, keys, ErrSignature},
		{"foreign_key", env, otherType, []ed25519.PublicKey{foreignPub}, ErrSignature},
		{"no_keys", env, otherType, nil, ErrSignature},
		{"bad_json", []byte("{"), otherType, keys, ErrDecode},
		{"bad_payload_base64", mutate(t, env, func(m map[string]any) { m["payload"] = "!!" }), otherType, keys, ErrDecode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := VerifyEnvelope(tc.env, tc.typ, tc.keys)
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
			for _, other := range []error{ErrPayloadType, ErrSignature, ErrDecode} {
				if other != tc.want && errors.Is(err, other) {
					t.Fatalf("%v also matches %v", err, other)
				}
			}
		})
	}
}

func TestVerifyWrapsDecodeErrors(t *testing.T) {
	pub, priv := testKey(t)
	keys := []ed25519.PublicKey{pub}
	for name, body := range map[string]string{
		"unknown_field": `{"name":"a","bogus":1}`,
		"trailing":      `{"name":"a"} {}`,
		"not_json":      `nope`,
	} {
		t.Run(name, func(t *testing.T) {
			env, err := SignEnvelope(PayloadType, []byte(body), priv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(env, keys); !errors.Is(err, ErrDecode) {
				t.Fatalf("got %v, want ErrDecode", err)
			}
		})
	}
	env, _ := Sign(testCell(), priv)
	bad := mutate(t, env, func(m map[string]any) { m["payloadType"] = "text/plain" })
	if _, err := Verify(bad, keys); !errors.Is(err, ErrPayloadType) {
		t.Fatalf("got %v, want ErrPayloadType", err)
	}
}

func TestVerifyWithPayload(t *testing.T) {
	pub, priv := testKey(t)
	env, _ := Sign(testCell(), priv)
	c, raw, err := VerifyWithPayload(env, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(testCell())
	if c.Name != "dev-cell-1" || string(raw) != string(want) {
		t.Fatalf("got %+v %s", c, raw)
	}
}

func TestEnvelopeStrictDecode(t *testing.T) {
	pub, priv := testKey(t)
	keys := []ed25519.PublicKey{pub}
	env, err := Sign(testCell(), priv)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(env, &raw); err != nil {
		t.Fatal(err)
	}
	typ, payload, sigs := string(raw["payloadType"]), string(raw["payload"]), string(raw["signatures"])
	var list []struct{ Sig string }
	if err := json.Unmarshal(raw["signatures"], &list); err != nil || len(list) != 1 {
		t.Fatalf("setup: %v", err)
	}
	one := list[0]
	many := make([]map[string]string, MaxSignatures+1)
	for i := range many {
		many[i] = map[string]string{"sig": one.Sig}
	}
	manyJSON, _ := json.Marshal(many)
	atCap, _ := json.Marshal(many[:MaxSignatures])

	cases := []struct {
		name string
		body string
		want error
	}{
		{"canonical", `{"payloadType":` + typ + `,"payload":` + payload + `,"signatures":` + sigs + `}`, nil},
		{"at_signature_cap", `{"payloadType":` + typ + `,"payload":` + payload + `,"signatures":` + string(atCap) + `}`, nil},
		{"over_signature_cap", `{"payloadType":` + typ + `,"payload":` + payload + `,"signatures":` + string(manyJSON) + `}`, ErrDecode},
		{"unknown_member", `{"payloadType":` + typ + `,"payload":` + payload + `,"signatures":` + sigs + `,"extra":1}`, ErrDecode},
		{"duplicate_payload_type", `{"payloadType":"text/plain","payloadType":` + typ + `,"payload":` + payload + `,"signatures":` + sigs + `}`, ErrDecode},
		{"case_folded_member", `{"PAYLOADTYPE":` + typ + `,"payload":` + payload + `,"signatures":` + sigs + `}`, ErrDecode},
		{"trailing_data", `{"payloadType":` + typ + `,"payload":` + payload + `,"signatures":` + sigs + `} {}`, ErrDecode},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Verify([]byte(tc.body), keys)
			if tc.want == nil {
				if err != nil {
					t.Fatalf("control failed: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}

func TestRewrittenPayloadTypeFailsSignature(t *testing.T) {
	pub, priv := testKey(t)
	keys := []ed25519.PublicKey{pub}
	env, err := Sign(testCell(), priv)
	if err != nil {
		t.Fatal(err)
	}
	rewritten := mutate(t, env, func(m map[string]any) { m["payloadType"] = otherType })
	if _, err := VerifyEnvelope(rewritten, otherType, keys); !errors.Is(err, ErrSignature) {
		t.Fatalf("got %v, want ErrSignature", err)
	}
}

func TestVerifyErrorsMatchOneSentinel(t *testing.T) {
	pub, priv := testKey(t)
	keys := []ed25519.PublicKey{pub}
	noIssuer := testCell()
	noIssuer.Issuer = ""
	badJWKS := testCell()
	badJWKS.JWKS = json.RawMessage(`{"keys":[]}`)
	for name, body := range map[string]Cell{"no_issuer": noIssuer, "empty_jwks": badJWKS} {
		t.Run(name, func(t *testing.T) {
			raw, _ := json.Marshal(body)
			env, err := SignEnvelope(PayloadType, raw, priv)
			if err != nil {
				t.Fatal(err)
			}
			_, err = Verify(env, keys)
			n := 0
			for _, s := range []error{ErrPayloadType, ErrSignature, ErrDecode} {
				if errors.Is(err, s) {
					n++
				}
			}
			if n != 1 {
				t.Fatalf("%v matches %d sentinels, want 1", err, n)
			}
		})
	}
}

func sigKey(b byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{b}, ed25519.SeedSize))
}

func TestSignaturesKeepsKeyIDs(t *testing.T) {
	env, err := SignEnvelopeAs("t/x", "one", []byte("body"), sigKey(1))
	if err != nil {
		t.Fatal(err)
	}
	env, err = AddSignature(env, "t/x", "two", sigKey(2))
	if err != nil {
		t.Fatal(err)
	}
	body, sigs, err := Signatures(env, "t/x")
	if err != nil || string(body) != "body" || len(sigs) != 2 {
		t.Fatalf("body %q sigs %d err %v", body, len(sigs), err)
	}
	if sigs[0].KeyID != "one" || sigs[1].KeyID != "two" {
		t.Errorf("keyids %q %q", sigs[0].KeyID, sigs[1].KeyID)
	}
	pub := func(k ed25519.PrivateKey) ed25519.PublicKey { return k.Public().(ed25519.PublicKey) }
	if !VerifySignature("t/x", body, sigs[1], pub(sigKey(2))) || VerifySignature("t/x", body, sigs[1], pub(sigKey(1))) {
		t.Error("VerifySignature does not follow the key")
	}
	if VerifySignature("t/y", body, sigs[0], pub(sigKey(1))) || VerifySignature("t/x", []byte("other"), sigs[0], pub(sigKey(1))) {
		t.Error("VerifySignature ignores the payload type or body")
	}
	if _, _, err := Signatures(env, "t/y"); !errors.Is(err, ErrPayloadType) {
		t.Errorf("payload type: %v", err)
	}
	if _, _, err := Signatures([]byte(`{"payloadType":"t/x","payload":"","signatures":[],"x":1}`), "t/x"); !errors.Is(err, ErrDecode) {
		t.Errorf("unknown field: %v", err)
	}
	if _, _, err := Signatures([]byte(`{"payloadType":"t/x","payload":"","signatures":[]}`), "t/x"); !errors.Is(err, ErrSignature) {
		t.Errorf("no signatures: %v", err)
	}
}

func TestSignaturesRefuseBadBase64(t *testing.T) {
	env, _ := SignEnvelopeAs("t/x", "one", []byte("body"), sigKey(1))
	var e envelope
	_ = json.Unmarshal(env, &e)
	good := e.Signatures[0].Sig
	for name, text := range map[string]string{"junk_after": good + "!!!!", "raw": strings.TrimRight(good, "="), "url_alphabet": strings.NewReplacer("+", "-", "/", "_").Replace(good) + "x"} {
		e.Signatures[0].Sig = text
		bad, _ := json.Marshal(e)
		_, sigs, err := Signatures(bad, "t/x")
		if err != nil || len(sigs) != 1 || sigs[0].Sig != nil {
			t.Errorf("%s: sig %v err %v", name, sigs, err)
		}
	}
}

func TestAddSignatureKeepsPayload(t *testing.T) {
	env, _ := SignEnvelopeAs("t/x", "one", []byte("body"), sigKey(1))
	var before envelope
	_ = json.Unmarshal(env, &before)
	out, err := AddSignature(env, "t/x", "two", sigKey(2))
	if err != nil {
		t.Fatal(err)
	}
	var after envelope
	_ = json.Unmarshal(out, &after)
	if after.Payload != before.Payload || after.Signatures[0] != before.Signatures[0] || len(after.Signatures) != 2 {
		t.Error("AddSignature changes the payload or the first signature")
	}
	if _, err := AddSignature(env, "t/y", "two", sigKey(2)); !errors.Is(err, ErrPayloadType) {
		t.Errorf("payload type: %v", err)
	}
	if _, err := AddSignature(env, "t/x", "two", sigKey(2)[:3]); err == nil {
		t.Error("short key accepted")
	}
}

func TestSignaturesCap(t *testing.T) {
	env, _ := SignEnvelopeAs("t/x", "k0", []byte("b"), sigKey(0))
	var err error
	for i := 1; i < MaxSignatures; i++ {
		if env, err = AddSignature(env, "t/x", "k", sigKey(byte(i))); err != nil {
			t.Fatalf("signature %d: %v", i+1, err)
		}
	}
	if _, err = AddSignature(env, "t/x", "k", sigKey(9)); err == nil {
		t.Error("a fifth signature is accepted")
	}
	var e envelope
	_ = json.Unmarshal(env, &e)
	e.Signatures = append(e.Signatures, e.Signatures[0])
	five, _ := json.Marshal(e)
	if _, _, err := Signatures(five, "t/x"); !errors.Is(err, ErrDecode) {
		t.Errorf("Signatures reads five signatures: %v", err)
	}
	if _, err := AddSignature(five, "t/x", "k", sigKey(9)); err == nil {
		t.Error("AddSignature extends five signatures")
	}
}

func TestRecordApproversOmitted(t *testing.T) {
	raw, err := json.Marshal(testCell())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "approvers") {
		t.Errorf("a record with no directory has an approvers key: %s", raw)
	}
}

func TestRecordApproversNotArray(t *testing.T) {
	pub, priv := testKey(t)
	for name, raw := range map[string]string{"number": `5`, "string": `"x"`, "object": `{}`, "true": `true`} {
		t.Run(name, func(t *testing.T) {
			c := testCell()
			c.Approvers = json.RawMessage(raw)
			env, err := Sign(c, priv)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Verify(env, []ed25519.PublicKey{pub}); !errors.Is(err, ErrDecode) {
				t.Errorf("approvers %s: %v", raw, err)
			}
		})
	}
	c := testCell()
	c.Approvers = json.RawMessage(`[]`)
	env, err := Sign(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Verify(env, []ed25519.PublicKey{pub}); err != nil {
		t.Errorf("an empty chain: %v", err)
	}
	// A null field is an absent field.
	c.Approvers = json.RawMessage(`null`)
	if env, err = Sign(c, priv); err != nil {
		t.Fatal(err)
	}
	if got, err := Verify(env, []ed25519.PublicKey{pub}); err != nil || got.Approvers != nil {
		t.Errorf("null: %v, approvers %q, want an absent field", err, got.Approvers)
	}
}

func TestRecordApproversRoundTrip(t *testing.T) {
	pub, priv := testKey(t)
	c := testCell()
	c.Approvers = json.RawMessage(`[{"payloadType":"x","payload":"e30=","signatures":[]}]`)
	env, err := Sign(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(env, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	if string(got.Approvers) != string(c.Approvers) {
		t.Errorf("approvers = %s", got.Approvers)
	}
	old, _ := Sign(testCell(), priv)
	if got, err := Verify(old, []ed25519.PublicKey{pub}); err != nil || got.Approvers != nil {
		t.Errorf("a record without approvers: %v %s", err, got.Approvers)
	}
}

func TestAppendSignature(t *testing.T) {
	env, _ := SignEnvelopeAs("t/x", "one", []byte("body"), sigKey(1))
	other, _ := SignEnvelopeAs("t/x", "two", []byte("body"), sigKey(2))
	_, os, _ := Signatures(other, "t/x")
	out, err := AppendSignature(env, "t/x", os[0])
	if err != nil {
		t.Fatal(err)
	}
	body, sigs, err := Signatures(out, "t/x")
	if err != nil || string(body) != "body" || len(sigs) != 2 || sigs[1].KeyID != "two" || !bytes.Equal(sigs[1].Sig, os[0].Sig) {
		t.Fatalf("sigs %v err %v", sigs, err)
	}
	if _, err := AppendSignature(env, "t/y", os[0]); !errors.Is(err, ErrPayloadType) {
		t.Errorf("payload type: %v", err)
	}
	for len(sigs) < MaxSignatures {
		if out, err = AppendSignature(out, "t/x", os[0]); err != nil {
			t.Fatal(err)
		}
		_, sigs, _ = Signatures(out, "t/x")
	}
	if _, err := AppendSignature(out, "t/x", os[0]); err == nil {
		t.Error("a fifth signature is appended")
	}
}
