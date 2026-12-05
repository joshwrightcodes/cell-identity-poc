// Package keyset holds the signed key sets of an environment, the signer and chain rules that
// decide which change a holder takes, and the epoch statement. It checks signatures and rules
// only. Storage and transport live in the callers.
package keyset

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// Values shared with every reader and writer of a key set.
const (
	// PayloadType is the DSSE payload type of a key set envelope.
	PayloadType = "application/vnd.poc.keyset+json"
	// EpochPayloadType is the DSSE payload type of an epoch statement.
	EpochPayloadType = "application/vnd.poc.epoch+json"

	// ClassRecovery holds exactly five Ed25519 recovery keys.
	ClassRecovery = "recovery"
	// ClassMgmtKeys holds one or two Ed25519 signing keys of mgmtd.
	ClassMgmtKeys = "mgmt-keys"
	// ClassEnvRoots holds one or two root CA certificates.
	ClassEnvRoots = "env-roots"

	// KindEd25519 and KindX509 are the two key kinds.
	KindEd25519 = "ed25519"
	KindX509    = "x509"

	// MaxBytes is the most payload bytes of one key set.
	MaxBytes = 8 << 10
	// MaxEnvelopeBytes is the most bytes of one key set envelope, checked before any decode. It
	// holds a payload of MaxBytes as base64 and the overhead of MaxSignatures signatures.
	MaxEnvelopeBytes = 12 << 10
	// MaxStatementEnvelopeBytes is the most bytes of one epoch statement envelope, checked before
	// any decode.
	MaxStatementEnvelopeBytes = 4 << 10

	// MaxRootDER is the most DER bytes of one root at intake. A record carries up to four sets of
	// each class, so the bound keeps them under the record limit of the management plane.
	MaxRootDER = 2 << 10

	// rootSkew is the clock skew that intake allows on the NotBefore of a new root.
	rootSkew = 5 * time.Minute
	// MaxChain is the most envelopes of one class in a record.
	MaxChain = 4

	maxStatementBytes = 2 << 10
	maxEnvLen         = 64
	recoveryKeys      = 5
	maxSetKeys        = 2
	quorum            = 3
	idHexLen          = 16
)

// The details of a refusal. The first group refuses a key set, and the second refuses an epoch
// statement. A statement also refuses with decode.
const (
	DetailDecode   = "decode"
	DetailEnv      = "env"
	DetailClass    = "class"
	DetailShape    = "shape"
	DetailVersion  = "version"
	DetailPrevious = "previous"
	DetailSigners  = "signers"
	DetailConflict = "conflict"
	DetailEpoch    = "epoch"

	DetailMissing = "missing"
	DetailQuorum  = "quorum"
	DetailLower   = "lower"
)

// Version orders the key sets of one class. It is the version of a bundle set.
type Version = bundle.Version

// Key is one entry of a key set. Data is standard base64 text: a public key for kind ed25519, and a
// DER certificate for kind x509.
type Key struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	Data string `json:"data"`
}

// Set is the payload of a key set envelope.
type Set struct {
	Class          string  `json:"class"`
	Env            string  `json:"env"`
	Version        Version `json:"version"`
	PreviousSHA256 string  `json:"previousSHA256"`
	Keys           []Key   `json:"keys"`
}

// Held is a key set that a holder trusts, with its envelope and the SHA-256 of its payload.
type Held struct {
	Set           Set
	Envelope      []byte
	PayloadSHA256 string
}

// refusal is an error with the detail of a refusal.
type refusal struct {
	detail string
	err    error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

func refuse(detail, format string, args ...any) error {
	return &refusal{detail: detail, err: fmt.Errorf(format, args...)}
}

// Detail returns the detail of a refusal. An error of another kind gives decode, and nil gives the
// empty string.
func Detail(err error) string {
	if err == nil {
		return ""
	}
	var r *refusal
	if errors.As(err, &r) {
		return r.detail
	}
	return DetailDecode
}

var (
	hex64 = regexp.MustCompile(`^[0-9a-f]{64}$`)
	envRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
)

// trustDomain is the SPIFFE trust domain of an environment.
func trustDomain(env string) string { return env + ".env.poc.internal" }

// validate checks the shape rules of a set.
func (s Set) validate() error {
	switch s.Class {
	case ClassRecovery, ClassMgmtKeys, ClassEnvRoots:
	default:
		return refuse(DetailClass, "key set: unknown class %q", s.Class)
	}
	if !envRE.MatchString(s.Env) || len(s.Env) > maxEnvLen {
		return refuse(DetailDecode, "key set: env is not a DNS label")
	}
	if s.Version.Epoch == 0 || s.Version.Counter == 0 {
		return refuse(DetailDecode, "key set: epoch and counter start at 1")
	}
	if s.PreviousSHA256 != "" && !hex64.MatchString(s.PreviousSHA256) {
		return refuse(DetailDecode, "key set: previousSHA256 is not 64 lowercase hex digits")
	}
	if err := s.checkCount(); err != nil {
		return err
	}
	for i, k := range s.Keys {
		if i > 0 {
			switch prev := s.Keys[i-1]; {
			case prev.ID == k.ID:
				return refuse(DetailShape, "key set: ID %q twice", k.ID)
			case prev.ID > k.ID:
				return refuse(DetailShape, "key set: IDs are not ascending at %q", k.ID)
			}
		}
		for _, o := range s.Keys[:i] {
			if o.Data == k.Data {
				return refuse(DetailShape, "key set: keys %q and %q share data", o.ID, k.ID)
			}
		}
		if err := s.checkKey(i, k); err != nil {
			return err
		}
	}
	return nil
}

func (s Set) checkCount() error {
	n := len(s.Keys)
	switch s.Class {
	case ClassRecovery:
		if n != recoveryKeys {
			return refuse(DetailShape, "recovery set: %d keys, want %d", n, recoveryKeys)
		}
	case ClassMgmtKeys:
		if n < 1 || n > maxSetKeys {
			return refuse(DetailShape, "mgmt-keys set: %d keys, want 1 or %d", n, maxSetKeys)
		}
	case ClassEnvRoots:
		if n < 1 || n > maxSetKeys {
			return refuse(DetailShape, "env-roots set: %d roots, want 1 or %d", n, maxSetKeys)
		}
	}
	return nil
}

func (s Set) checkKey(i int, k Key) error {
	if s.Class == ClassEnvRoots {
		if k.Kind != KindX509 {
			return refuse(DetailShape, "env-roots set: key %q is not x509", k.ID)
		}
		cert, err := parseRoot(s.Env, k.Data)
		if err != nil {
			return refuse(DetailShape, "env-roots set: root %q: %v", k.ID, err)
		}
		if k.ID != rootID(cert) {
			return refuse(DetailShape, "env-roots set: root %q has the wrong ID", k.ID)
		}
		return nil
	}
	if k.Kind != KindEd25519 {
		return refuse(DetailShape, "%s set: key %q is not ed25519", s.Class, k.ID)
	}
	pub, err := decodeKey(k.Data)
	if err != nil {
		return refuse(DetailShape, "%s set: key %q: %v", s.Class, k.ID, err)
	}
	want := approve.KeyIDRecoveryPrefix + strconv.Itoa(i+1)
	if s.Class == ClassMgmtKeys {
		want = MgmtKeyID(pub)
	}
	if k.ID != want {
		return refuse(DetailShape, "%s set: key %q, want ID %q", s.Class, k.ID, want)
	}
	return nil
}

func decodeKey(data string) (ed25519.PublicKey, error) {
	raw, err := base64.StdEncoding.Strict().DecodeString(data)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("data is not a base64 Ed25519 public key")
	}
	return raw, nil
}

// MgmtKeyID returns the key ID of a mgmtd key: sha256: and the first 16 hex digits of the SHA-256
// of the public key.
func MgmtKeyID(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	return "sha256:" + hex.EncodeToString(sum[:])[:idHexLen]
}

// rootID returns the key ID of a root: the first 16 hex digits of the SHA-256 of its DER.
func rootID(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])[:idHexLen]
}

// parseRoot decodes a root and checks that it is a CA of the trust domain of env. It checks no
// validity time, because a root that has expired since its intake stays in a held set.
func parseRoot(env, data string) (*x509.Certificate, error) {
	der, err := base64.StdEncoding.Strict().DecodeString(data)
	if err != nil {
		return nil, errors.New("data is not base64")
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	if !cert.IsCA {
		return nil, errors.New("certificate is not a CA")
	}
	want := "spiffe://" + trustDomain(env)
	found := false
	for _, u := range cert.URIs {
		found = found || u.String() == want
	}
	if !found {
		return nil, fmt.Errorf("certificate has no URI SAN %s", want)
	}
	return cert, nil
}

// checkNewRoots checks that each root of s that held does not hold is an ECDSA P-256 certificate of
// at most MaxRootDER bytes and is valid now. It allows rootSkew of clock skew on NotBefore. A nil
// held means that every root is new.
func checkNewRoots(held *Held, s Set) error {
	if s.Class != ClassEnvRoots {
		return nil
	}
	now := time.Now()
	for _, k := range s.Keys {
		if held != nil && slices.ContainsFunc(held.Set.Keys, func(o Key) bool { return o.ID == k.ID }) {
			continue
		}
		cert, err := parseRoot(s.Env, k.Data)
		if err != nil {
			return refuse(DetailShape, "env-roots set: root %q: %v", k.ID, err)
		}
		if pub, ok := cert.PublicKey.(*ecdsa.PublicKey); !ok || pub.Curve != elliptic.P256() {
			return refuse(DetailShape, "env-roots set: root %q is not an ECDSA P-256 certificate", k.ID)
		}
		if len(cert.Raw) > MaxRootDER {
			return refuse(DetailShape, "env-roots set: root %q is %d bytes, at most %d", k.ID, len(cert.Raw), MaxRootDER)
		}
		if now.Add(rootSkew).Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return refuse(DetailShape, "env-roots set: root %q is not valid now", k.ID)
		}
	}
	return nil
}

// Parse decodes and checks the shape of a key set envelope. It checks no signature. It returns the
// signatures with their keyids.
func Parse(envelope []byte) (Held, []record.Signature, error) {
	if len(envelope) > MaxEnvelopeBytes {
		return Held{}, nil, refuse(DetailDecode, "key set: envelope of %d bytes is above %d", len(envelope), MaxEnvelopeBytes)
	}
	body, sigs, err := record.Signatures(envelope, PayloadType)
	if err != nil {
		return Held{}, nil, &refusal{detail: DetailDecode, err: fmt.Errorf("key set: %w", err)}
	}
	if len(body) > MaxBytes {
		return Held{}, nil, refuse(DetailDecode, "key set: payload of %d bytes is above %d", len(body), MaxBytes)
	}
	var s Set
	if err := record.DecodeStrict(body, &s); err != nil {
		return Held{}, nil, &refusal{detail: DetailDecode, err: fmt.Errorf("key set: %w", err)}
	}
	if err := s.validate(); err != nil {
		return Held{}, nil, err
	}
	sum := sha256.Sum256(body)
	return Held{Set: s, Envelope: bytes.Clone(envelope), PayloadSHA256: hex.EncodeToString(sum[:])}, sigs, nil
}

// Sign returns an envelope that holds s, signed with key under keyID. It refuses a set that Parse
// would refuse. Every root of s counts as new.
func Sign(s Set, keyID string, key ed25519.PrivateKey) ([]byte, error) {
	return SignOnto(nil, s, keyID, key)
}

// SignOnto is Sign for a successor of held. A root that held keeps is not checked again, as in Adopt.
func SignOnto(held *Held, s Set, keyID string, key ed25519.PrivateKey) ([]byte, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if err := checkNewRoots(held, s); err != nil {
		return nil, err
	}
	body, err := json.Marshal(s)
	if err != nil {
		return nil, fmt.Errorf("encode key set: %w", err)
	}
	if len(body) > MaxBytes {
		return nil, fmt.Errorf("key set of %d bytes is above %d", len(body), MaxBytes)
	}
	return record.SignEnvelopeAs(PayloadType, keyID, body, key)
}

// payload returns the payload bytes of an envelope that Parse accepted.
func payload(envelope []byte) []byte {
	body, _, _ := record.Signatures(envelope, PayloadType)
	return body
}

// Roots returns the root certificates of an env-roots set. A set of another class gives none.
func Roots(h Held) ([]*x509.Certificate, error) {
	if h.Set.Class != ClassEnvRoots {
		return nil, nil
	}
	var out []*x509.Certificate
	for _, k := range h.Set.Keys {
		cert, err := parseRoot(h.Set.Env, k.Data)
		if err != nil {
			return nil, fmt.Errorf("root %q: %w", k.ID, err)
		}
		out = append(out, cert)
	}
	return out, nil
}

// MgmtKeys returns the public keys of a mgmt-keys set. A set of another class gives none.
func MgmtKeys(h Held) []ed25519.PublicKey {
	if h.Set.Class != ClassMgmtKeys {
		return nil
	}
	var out []ed25519.PublicKey
	for _, k := range h.Set.Keys {
		if pub, err := decodeKey(k.Data); err == nil {
			out = append(out, pub)
		}
	}
	return out
}

// RecoveryKeys returns the public keys of a recovery set by key ID, recovery-1 to recovery-5. A set
// of another class gives none. The result is the form that approve.Signers takes.
func RecoveryKeys(h Held) map[string]ed25519.PublicKey {
	if h.Set.Class != ClassRecovery {
		return nil
	}
	out := map[string]ed25519.PublicKey{}
	for _, k := range h.Set.Keys {
		if pub, err := decodeKey(k.Data); err == nil {
			out[k.ID] = pub
		}
	}
	return out
}
