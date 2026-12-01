package record

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
)

func TestRecordNoNewKeysWhenEmpty(t *testing.T) {
	raw, err := json.Marshal(testCell())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"keySets", "epochProof"} {
		if strings.Contains(string(raw), key) {
			t.Errorf("a record with no key sets has %s: %s", key, raw)
		}
	}
	var jwks bytes.Buffer
	if err := json.Compact(&jwks, testJWKS); err != nil {
		t.Fatal(err)
	}
	want := `{"name":"dev-cell-1","env":"dev","issuer":"https://10.0.0.1:6443","jwks":` + jwks.String() +
		`,"subjects":[{"namespace":"celld","serviceAccount":"celld"}],"revoked":false,"epoch":1,"counter":7}`
	if string(raw) != want {
		t.Errorf("record encoding\n got %s\nwant %s", raw, want)
	}
}

func TestRecordKeySetsRoundTrip(t *testing.T) {
	pub, priv := testKey(t)
	c := testCell()
	c.KeySets = []json.RawMessage{json.RawMessage(`{"a":1}`), json.RawMessage(`{"b":2}`)}
	c.EpochProof = json.RawMessage(`{"statement":true}`)
	env, err := Sign(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Verify(env, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.KeySets) != 2 || string(got.KeySets[1]) != `{"b":2}` || string(got.EpochProof) != `{"statement":true}` {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	c.EpochProof = json.RawMessage(`null`)
	c.KeySets = nil
	env, err = Sign(c, priv)
	if err != nil {
		t.Fatal(err)
	}
	got, err = Verify(env, []ed25519.PublicKey{pub})
	if err != nil {
		t.Fatal(err)
	}
	if got.EpochProof != nil || got.KeySets != nil {
		t.Fatalf("null fields stay set: %+v", got)
	}
}
