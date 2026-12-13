package record

import (
	"crypto/ed25519"
	"crypto/rand"
	"testing"
)

func TestAssemble(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const pt = "application/vnd.test+json"
	body := []byte(`{"a":1}`)
	one, err := SignEnvelopeAs(pt, "k1", body, priv)
	if err != nil {
		t.Fatal(err)
	}
	two, err := AddSignature(one, pt, "k2", priv)
	if err != nil {
		t.Fatal(err)
	}
	gotBody, sigs, err := Signatures(two, pt)
	if err != nil || len(sigs) != 2 {
		t.Fatalf("setup: %v", err)
	}
	// The second signature alone makes an envelope that verifies and holds that keyid.
	out, err := Assemble(pt, gotBody, sigs[1:])
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyEnvelope(out, pt, []ed25519.PublicKey{pub}); err != nil {
		t.Fatalf("assembled envelope: %v", err)
	}
	if _, s, _ := Signatures(out, pt); len(s) != 1 || s[0].KeyID != "k2" {
		t.Fatalf("signatures %+v", s)
	}
	if _, err := Assemble(pt, body, nil); err == nil {
		t.Fatal("an envelope with no signature was assembled")
	}
	five := make([]Signature, MaxSignatures+1)
	for i := range five {
		five[i] = sigs[0]
	}
	if _, err := Assemble(pt, body, five); err == nil {
		t.Fatal("an envelope with too many signatures was assembled")
	}
}
