package approve

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

func attest(t *testing.T, body string, id string, k ed25519.PrivateKey) []byte {
	t.Helper()
	env, err := record.SignEnvelopeAs(bundle.PayloadType, id, []byte(body), k)
	if err != nil {
		t.Fatal(err)
	}
	return env
}

func addA(t *testing.T, env []byte, id string, k ed25519.PrivateKey) []byte {
	t.Helper()
	out, err := record.AddSignature(env, bundle.PayloadType, id, k)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestApprovalRules(t *testing.T) {
	dir := heldGenesis(t)
	const body = `{"s":1}`
	base := func() []byte { return attest(t, body, KeyIDMgmt, keyM) }
	other := attest(t, `{"s":2}`, "approver-a", keyA)
	_, otherSigs, _ := record.Signatures(other, bundle.PayloadType)
	// The same key signs the same body under another payload type. Each signature moves onto the attestation.
	asType := func(payloadType string) record.Signature {
		env, err := record.SignEnvelopeAs(payloadType, "approver-a", []byte(body), keyA)
		if err != nil {
			t.Fatal(err)
		}
		_, sigs, _ := record.Signatures(env, payloadType)
		return sigs[0]
	}
	forge := func(sig record.Signature) []byte { return replaceSig(t, base(), sig) }
	rows := []struct {
		name   string
		env    []byte
		author string
		need   string
		want   []string
		detail string
	}{
		{"none", base(), "x", "", nil, DetailNone},
		{"signature", forge(otherSigs[0]), "x", "", nil, DetailSignature},
		{"directory_payload_type", forge(asType(DirectoryPayloadType)), "x", "", nil, DetailSignature},
		{"operation_payload_type", forge(asType(op.PayloadType)), "x", "", nil, DetailSignature},
		{"same_payload_type_control", forge(asType(bundle.PayloadType)), "x", "", []string{"approver-a"}, ""},
		{"five_signatures", fiveSigs(t, addA(t, base(), "approver-b", keyB)), "x", "", nil, DetailSignature},
		{"bad_base64", badBase64(t, addA(t, base(), "approver-b", keyB)), "x", "", nil, DetailSignature},
		{"unknown_approver", addA(t, base(), "approver-z", key(50)), "x", "", nil, DetailUnknown},
		{"self", addA(t, base(), "approver-a", keyA), "approver-a", "", nil, DetailSelf},
		{"role", addA(t, base(), "approver-c", keyC), "x", RolePlatform, nil, DetailRole},
		{"duplicate_keyid", addA(t, addA(t, base(), "approver-a", keyA), "approver-a", keyA), "x", "", []string{"approver-a"}, ""},
		{"mgmtd_keyid", addA(t, base(), KeyIDMgmt, keyA), "x", "", nil, DetailNone},
		{"empty_keyid", addA(t, base(), "", keyA), "x", "", nil, DetailNone},
		{"wrong_key_for_id", addA(t, base(), "approver-a", keyB), "x", "", nil, DetailSignature},
		{"valid_platform", addA(t, base(), "approver-b", keyB), "approver-a", RolePlatform, []string{"approver-b"}, ""},
		{"valid_any_role", addA(t, base(), "approver-c", keyC), "approver-a", "", []string{"approver-c"}, ""},
		{"second_counts_after_self", addA(t, addA(t, base(), "approver-a", keyA), "approver-b", keyB), "approver-a", "", []string{"approver-b"}, ""},
	}
	for _, r := range rows {
		t.Run(r.name, func(t *testing.T) {
			got, detail := Check(r.env, r.author, dir, r.need)
			if !slices.Equal(got, r.want) || detail != r.detail {
				t.Errorf("got %v %q, want %v %q", got, detail, r.want, r.detail)
			}
		})
	}
	if _, d := Check(base(), "x", nil, ""); d != DetailNoDirectory {
		t.Errorf("no directory: %q", d)
	}
	if _, d := Check([]byte("{}"), "x", dir, ""); d == "" {
		t.Error("garbage envelope approves")
	}
}

func TestApprovalDetailPrecedence(t *testing.T) {
	dir := heldGenesis(t)
	mk := func(steps ...struct {
		id string
		k  ed25519.PrivateKey
	}) []byte {
		env := attest(t, `{"s":1}`, KeyIDMgmt, keyM)
		for _, s := range steps {
			env = addA(t, env, s.id, s.k)
		}
		return env
	}
	type st = struct {
		id string
		k  ed25519.PrivateKey
	}
	unknown, badSig, self, role := st{"approver-z", key(50)}, st{"approver-b", keyC}, st{"approver-a", keyA}, st{"approver-c", keyC}
	for _, r := range []struct {
		name  string
		steps []st
		want  string
	}{
		{"signature_over_all", []st{unknown, self, badSig}, DetailSignature},
		{"unknown_over_self_role", []st{role, self, unknown}, DetailUnknown},
		{"self_over_role", []st{role, self}, DetailSelf},
		{"role_alone", []st{role}, DetailRole},
	} {
		t.Run(r.name, func(t *testing.T) {
			if _, d := Check(mk(r.steps...), "approver-a", dir, RolePlatform); d != r.want {
				t.Errorf("detail %q, want %q", d, r.want)
			}
		})
	}
}

// replaceSig returns env with its signatures replaced by sig, keeping the payload.
func replaceSig(t *testing.T, env []byte, sig record.Signature) []byte {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(env, &m); err != nil {
		t.Fatal(err)
	}
	m["signatures"] = []map[string]string{
		{"keyid": KeyIDMgmt, "sig": "AAAA"},
		{"keyid": sig.KeyID, "sig": base64.StdEncoding.EncodeToString(sig.Sig)},
	}
	out, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// fiveSigs returns env with its last signature repeated until it holds five.
func fiveSigs(t *testing.T, env []byte) []byte {
	t.Helper()
	var m struct {
		PayloadType string              `json:"payloadType"`
		Payload     string              `json:"payload"`
		Signatures  []map[string]string `json:"signatures"`
	}
	if err := json.Unmarshal(env, &m); err != nil {
		t.Fatal(err)
	}
	for len(m.Signatures) < 5 {
		m.Signatures = append(m.Signatures, m.Signatures[len(m.Signatures)-1])
	}
	out, _ := json.Marshal(m)
	return out
}

// badBase64 returns env with junk after the base64 of its last signature.
func badBase64(t *testing.T, env []byte) []byte {
	t.Helper()
	var m struct {
		PayloadType string              `json:"payloadType"`
		Payload     string              `json:"payload"`
		Signatures  []map[string]string `json:"signatures"`
	}
	if err := json.Unmarshal(env, &m); err != nil {
		t.Fatal(err)
	}
	m.Signatures[len(m.Signatures)-1]["sig"] += "!!!!"
	out, _ := json.Marshal(m)
	return out
}
