package record

import (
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
	// The M10 encoding lists the fields in this order and no other.
	want := `{"name":"dev-cell-1","env":"dev","issuer":`
	if !strings.HasPrefix(string(raw), want) {
		t.Errorf("record encoding starts %s", raw)
	}
	if !strings.HasSuffix(string(raw), `"revoked":false,"epoch":1,"counter":7}`) {
		t.Errorf("record encoding ends %s", raw)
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
