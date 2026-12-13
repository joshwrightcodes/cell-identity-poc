package record

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
)

// The sentinels that VerifyEnvelope wraps. A caller tells the failure classes apart with errors.Is.
var (
	// ErrPayloadType means the payload type of the envelope differs from the expected type.
	ErrPayloadType = errors.New("unexpected payload type")
	// ErrSignature means no signature verifies under a trusted key, or the envelope has none.
	ErrSignature = errors.New("no signature verifies under a trusted key")
	// ErrDecode means the envelope, or the payload it carries, cannot be decoded.
	ErrDecode = errors.New("cannot decode")
)

// MaxSignatures is the most signatures that an envelope may carry. Each one costs a verification.
const MaxSignatures = 4

// DecodeStrict decodes one JSON value into v and refuses what the default decoder lets through:
// unknown members, duplicate members, members whose name differs only in case, invalid UTF-8 and
// trailing data. Every failure wraps ErrDecode.
func DecodeStrict(data []byte, v any) error {
	if err := jsonv2.Unmarshal(data, v, jsonv2.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("%w: %v", ErrDecode, err)
	}
	return nil
}

type envelope struct {
	PayloadType string      `json:"payloadType"`
	Payload     string      `json:"payload"`
	Signatures  []signature `json:"signatures"`
}

type signature struct {
	KeyID string `json:"keyid,omitempty"`
	Sig   string `json:"sig"`
}

// pae returns the DSSE v1 pre-authentication encoding of a payload type and body.
func pae(payloadType string, body []byte) []byte {
	return fmt.Appendf(nil, "DSSEv1 %d %s %d %s", len(payloadType), payloadType, len(body), body)
}

// signPayload signs body as a cell record.
func signPayload(body []byte, key ed25519.PrivateKey) ([]byte, error) {
	return SignEnvelope(PayloadType, body, key)
}

// SignEnvelope returns a DSSE envelope that carries body under payloadType, signed with key.
func SignEnvelope(payloadType string, body []byte, key ed25519.PrivateKey) ([]byte, error) {
	return SignEnvelopeAs(payloadType, "", body, key)
}

// SignEnvelopeAs is SignEnvelope with a keyid on the signature. An empty keyID writes none.
func SignEnvelopeAs(payloadType, keyID string, body []byte, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signing key is not an Ed25519 private key")
	}
	sig := ed25519.Sign(key, pae(payloadType, body))
	return json.Marshal(envelope{
		PayloadType: payloadType,
		Payload:     base64.StdEncoding.EncodeToString(body),
		Signatures:  []signature{{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)}},
	})
}

// Signature is one signature of an envelope with its keyid. Sig is empty when the envelope text is
// not valid base64.
type Signature struct {
	KeyID string
	Sig   []byte
}

// Signatures decodes an envelope without verifying a signature. It makes the checks of
// VerifyEnvelope that come before the signature loop. It returns the payload and every signature
// with its keyid. The error wraps ErrDecode, ErrPayloadType or ErrSignature.
func Signatures(data []byte, payloadType string) (body []byte, sigs []Signature, err error) {
	env, body, err := decodeEnvelope(data, payloadType)
	if err != nil {
		return nil, nil, err
	}
	for _, s := range env.Signatures {
		raw, err := base64.StdEncoding.Strict().DecodeString(s.Sig)
		if err != nil {
			raw = nil
		}
		sigs = append(sigs, Signature{KeyID: s.KeyID, Sig: raw})
	}
	return body, sigs, nil
}

// VerifySignature reports whether s verifies under key over the pre-authentication encoding of
// payloadType and body.
func VerifySignature(payloadType string, body []byte, s Signature, key ed25519.PublicKey) bool {
	return len(key) == ed25519.PublicKeySize && len(s.Sig) == ed25519.SignatureSize &&
		ed25519.Verify(key, pae(payloadType, body), s.Sig)
}

// AddSignature returns the envelope with one more signature of key, under keyID. It keeps the
// payload text and every signature. It refuses an envelope that holds MaxSignatures already.
func AddSignature(envelopeData []byte, payloadType, keyID string, key ed25519.PrivateKey) ([]byte, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("signing key is not an Ed25519 private key")
	}
	env, body, err := decodeEnvelope(envelopeData, payloadType)
	if err != nil {
		return nil, err
	}
	if len(env.Signatures) >= MaxSignatures {
		return nil, fmt.Errorf("%w envelope: already has %d signatures", ErrDecode, MaxSignatures)
	}
	sig := ed25519.Sign(key, pae(payloadType, body))
	env.Signatures = append(env.Signatures, signature{KeyID: keyID, Sig: base64.StdEncoding.EncodeToString(sig)})
	return json.Marshal(env)
}

// AppendSignature returns the envelope with the signature s added. It keeps the payload text and
// every signature, and it verifies nothing. It refuses an envelope that holds MaxSignatures already.
func AppendSignature(envelopeData []byte, payloadType string, s Signature) ([]byte, error) {
	env, _, err := decodeEnvelope(envelopeData, payloadType)
	if err != nil {
		return nil, err
	}
	if len(env.Signatures) >= MaxSignatures {
		return nil, fmt.Errorf("%w envelope: already has %d signatures", ErrDecode, MaxSignatures)
	}
	env.Signatures = append(env.Signatures, signature{KeyID: s.KeyID, Sig: base64.StdEncoding.EncodeToString(s.Sig)})
	return json.Marshal(env)
}

// Assemble returns an envelope that holds body under payloadType with the signatures sigs, in the
// given order. It verifies nothing. It refuses an empty list and more than MaxSignatures signatures.
func Assemble(payloadType string, body []byte, sigs []Signature) ([]byte, error) {
	if len(sigs) == 0 || len(sigs) > MaxSignatures {
		return nil, fmt.Errorf("%w envelope: %d signatures, want 1 to %d", ErrDecode, len(sigs), MaxSignatures)
	}
	env := envelope{PayloadType: payloadType, Payload: base64.StdEncoding.EncodeToString(body)}
	for _, s := range sigs {
		env.Signatures = append(env.Signatures, signature{KeyID: s.KeyID, Sig: base64.StdEncoding.EncodeToString(s.Sig)})
	}
	return json.Marshal(env)
}

// decodeEnvelope makes the checks that come before the signature loop of VerifyEnvelope.
func decodeEnvelope(data []byte, payloadType string) (envelope, []byte, error) {
	var env envelope
	if err := DecodeStrict(data, &env); err != nil {
		return env, nil, fmt.Errorf("envelope: %w", err)
	}
	if len(env.Signatures) > MaxSignatures {
		return env, nil, fmt.Errorf("%w envelope: more than %d signatures", ErrDecode, MaxSignatures)
	}
	if env.PayloadType != payloadType {
		return env, nil, fmt.Errorf("%w %q", ErrPayloadType, env.PayloadType)
	}
	if len(env.Signatures) == 0 {
		return env, nil, fmt.Errorf("%w: envelope has no signatures", ErrSignature)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return env, nil, fmt.Errorf("%w payload: %v", ErrDecode, err)
	}
	return env, body, nil
}

// VerifyEnvelope checks the payload type field against payloadType, then accepts the envelope when
// any signature verifies under any key. The pre-authentication encoding uses payloadType, never the
// envelope field. It returns the raw payload. The error wraps ErrDecode, ErrPayloadType or ErrSignature.
func VerifyEnvelope(data []byte, payloadType string, keys []ed25519.PublicKey) ([]byte, error) {
	var env envelope
	if err := DecodeStrict(data, &env); err != nil {
		return nil, fmt.Errorf("envelope: %w", err)
	}
	if len(env.Signatures) > MaxSignatures {
		return nil, fmt.Errorf("%w envelope: more than %d signatures", ErrDecode, MaxSignatures)
	}
	if env.PayloadType != payloadType {
		return nil, fmt.Errorf("%w %q", ErrPayloadType, env.PayloadType)
	}
	if len(env.Signatures) == 0 {
		return nil, fmt.Errorf("%w: envelope has no signatures", ErrSignature)
	}
	body, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w payload: %v", ErrDecode, err)
	}
	msg := pae(payloadType, body)
	for _, s := range env.Signatures {
		raw, err := base64.StdEncoding.DecodeString(s.Sig)
		if err != nil {
			continue
		}
		for _, k := range keys {
			if len(k) == ed25519.PublicKeySize && ed25519.Verify(k, msg, raw) {
				return body, nil
			}
		}
	}
	return nil, ErrSignature
}
