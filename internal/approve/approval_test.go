package approve

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"slices"
	"testing"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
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
	base := func() []byte { return attest(t, `{"s":1}`, KeyIDMgmt, keyM) }
	other := attest(t, `{"s":2}`, "approver-a", keyA)
	_, otherSigs, _ := record.Signatures(other, bundle.PayloadType)
	// A signature that approver-a made over a directory payload, then moved onto an attestation.
	dirEnv := mustSign(t, genesisDir(), "approver-a", keyA)
	_, dirSigs, _ := record.Signatures(dirEnv, DirectoryPayloadType)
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
		{"other_payload_type", forge(dirSigs[0]), "x", "", nil, DetailSignature},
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
