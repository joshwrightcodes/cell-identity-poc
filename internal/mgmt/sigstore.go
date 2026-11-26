package mgmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

const sigstoreMediaType = "application/vnd.dev.sigstore.bundle.v0.3+json"

var keySHARE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// sigstoreBundle wraps a DSSE envelope in a Sigstore bundle that cosign verifies offline against a
// public key: the key hint is the SHA-256 of the raw public key, and the bundle holds no
// transparency log entry. The envelope bytes sit in the bundle unchanged, except that the
// signatures with a keyid, which are approvals, are left out, because cosign checks one key.
func sigstoreBundle(envelope []byte, keySHA string) ([]byte, error) {
	if !keySHARE.MatchString(keySHA) {
		return nil, errors.New("key digest is not 64 lowercase hex characters")
	}
	envelope, err := mgmtSignatureOnly(envelope)
	if err != nil {
		return nil, err
	}
	trimmed := bytes.TrimSpace(envelope)
	var probe map[string]json.RawMessage
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &probe) != nil {
		return nil, errors.New("envelope is not a JSON object")
	}
	var b bytes.Buffer
	b.WriteString(`{"mediaType":"` + sigstoreMediaType + `","verificationMaterial":{"publicKey":{"hint":"` + keySHA + `"}},"dsseEnvelope":`)
	b.Write(trimmed)
	b.WriteByte('}')
	return b.Bytes(), nil
}

type dsseSignature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// mgmtSignatureOnly returns the envelope without the signatures that carry a keyid. It returns the
// bytes unchanged when no signature carries one.
func mgmtSignatureOnly(envelope []byte) ([]byte, error) {
	var env struct {
		PayloadType string          `json:"payloadType"`
		Payload     string          `json:"payload"`
		Signatures  []dsseSignature `json:"signatures"`
	}
	hasKeyID := func(s dsseSignature) bool { return s.KeyID != "" }
	if json.Unmarshal(bytes.TrimSpace(envelope), &env) != nil || !slices.ContainsFunc(env.Signatures, hasKeyID) {
		return envelope, nil
	}
	env.Signatures = slices.DeleteFunc(env.Signatures, hasKeyID)
	return json.Marshal(env)
}
