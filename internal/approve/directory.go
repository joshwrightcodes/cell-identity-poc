// Package approve holds the approver directory, the approvals on a bundle attestation, the approval
// policy and the floor check. It checks signatures and rules only. Storage and transport live in
// the callers.
package approve

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// Values shared with every reader and writer of a directory.
const (
	// DirectoryPayloadType is the DSSE payload type of a directory envelope.
	DirectoryPayloadType = "application/vnd.poc.approver-directory+json"
	// KeyIDMgmt is the keyid of the signature of mgmtd. No approver may use it as an ID.
	KeyIDMgmt = "mgmtd"
	// KeyIDRecoveryPrefix starts the keyid of a recovery key. No approver ID may start with it.
	KeyIDRecoveryPrefix = "recovery-"
	// RolePlatform and RoleApp are the only roles.
	RolePlatform = "platform"
	RoleApp      = "app"
	// MaxApprovers is the most approvers of one directory.
	MaxApprovers = 16
	// MaxDirectoryBytes is the most payload bytes of one directory.
	MaxDirectoryBytes = 8 << 10
	// SeedPrefix starts the one line that holds an approver seed.
	SeedPrefix = "APPROVER-ED25519-SEED:"

	maxGenesisApprovers = record.MaxSignatures - 1
	maxIDLen            = 32
	minApprovers        = 2
	needChangeApprovers = 2
	needRecovery        = 3
)

// The details of a directory refusal.
const (
	DetailDecode   = "decode"
	DetailEnv      = "env"
	DetailSigners  = "signers"
	DetailVersion  = "version"
	DetailPrevious = "previous"
	DetailConflict = "conflict"
	DetailUnpinned = "unpinned"
)

// Version orders the directories of one environment. It is the version of a bundle set.
type Version = bundle.Version

// Approver is one person who may approve. ID is a DNS label.
type Approver struct {
	ID        string            `json:"id"`
	Roles     []string          `json:"roles"`
	PublicKey ed25519.PublicKey `json:"publicKey"`
}

// Directory is the signed list of approvers of one environment.
type Directory struct {
	Env            string     `json:"env"`
	Version        Version    `json:"version"`
	PreviousSHA256 string     `json:"previousSHA256"`
	Approvers      []Approver `json:"approvers"`
}

// Held is a directory that a holder trusts, with its envelope and the SHA-256 of its payload.
type Held struct {
	Directory     Directory
	Envelope      []byte
	PayloadSHA256 string
}

// refusal is an error with the detail of a directory refusal.
type refusal struct {
	detail string
	err    error
}

func (r *refusal) Error() string { return r.err.Error() }
func (r *refusal) Unwrap() error { return r.err }

func refuse(detail, format string, args ...any) error {
	return &refusal{detail: detail, err: fmt.Errorf(format, args...)}
}

// RefusalDetail returns the detail of a directory refusal: decode, env, signers, version, previous
// or conflict. An error of another kind gives decode, and nil gives the empty string.
func RefusalDetail(err error) string {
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
	idRE   = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`)
	hex64  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	envRE  = idRE
	roleOK = []string{RolePlatform, RoleApp}
)

// validate checks the shape rules of a directory.
func (d Directory) validate() error {
	if !envRE.MatchString(d.Env) || len(d.Env) > maxIDLen*2 {
		return refuse(DetailDecode, "directory: env is not a DNS label")
	}
	if d.Version.Epoch == 0 || d.Version.Counter == 0 {
		return refuse(DetailDecode, "directory: epoch and counter start at 1")
	}
	if d.PreviousSHA256 != "" && !hex64.MatchString(d.PreviousSHA256) {
		return refuse(DetailDecode, "directory: previousSHA256 is not 64 lowercase hex digits")
	}
	if len(d.Approvers) < minApprovers {
		return refuse(DetailDecode, "directory: %d approvers, at least %d", len(d.Approvers), minApprovers)
	}
	if len(d.Approvers) > MaxApprovers {
		return refuse(DetailDecode, "directory: %d approvers, at most %d", len(d.Approvers), MaxApprovers)
	}
	platform := false
	for i, a := range d.Approvers {
		platform = platform || slices.Contains(a.Roles, RolePlatform)
		if !idRE.MatchString(a.ID) || len(a.ID) > maxIDLen || a.ID == KeyIDMgmt || strings.HasPrefix(a.ID, KeyIDRecoveryPrefix) {
			return refuse(DetailDecode, "directory: approver %d has an invalid ID", i)
		}
		if i > 0 {
			switch prev := d.Approvers[i-1].ID; {
			case prev == a.ID:
				return refuse(DetailDecode, "directory: approver ID %q twice", a.ID)
			case prev > a.ID:
				return refuse(DetailDecode, "directory: approver IDs are not ascending at %q", a.ID)
			}
		}
		if len(a.PublicKey) != ed25519.PublicKeySize {
			return refuse(DetailDecode, "directory: approver %q key is not 32 bytes", a.ID)
		}
		for _, o := range d.Approvers[:i] {
			if o.PublicKey.Equal(a.PublicKey) {
				return refuse(DetailDecode, "directory: approvers %q and %q share a key", o.ID, a.ID)
			}
		}
		if len(a.Roles) == 0 {
			return refuse(DetailDecode, "directory: approver %q has no role", a.ID)
		}
		for j, r := range a.Roles {
			if !slices.Contains(roleOK, r) || slices.Contains(a.Roles[:j], r) {
				return refuse(DetailDecode, "directory: approver %q has an unknown or repeated role", a.ID)
			}
		}
	}
	if !platform {
		return refuse(DetailDecode, "directory: no approver has role %s", RolePlatform)
	}
	return nil
}

func (d Directory) find(id string) (Approver, bool) {
	for _, a := range d.Approvers {
		if a.ID == id {
			return a, true
		}
	}
	return Approver{}, false
}

// ParseDirectory decodes and checks the shape of a directory envelope. It checks no signature. It
// returns the signatures with their keyids.
func ParseDirectory(envelope []byte) (Held, []record.Signature, error) {
	body, sigs, err := record.Signatures(envelope, DirectoryPayloadType)
	if err != nil {
		return Held{}, nil, &refusal{detail: DetailDecode, err: fmt.Errorf("directory: %w", err)}
	}
	if len(body) > MaxDirectoryBytes {
		return Held{}, nil, refuse(DetailDecode, "directory: payload of %d bytes is above %d", len(body), MaxDirectoryBytes)
	}
	var d Directory
	if err := record.DecodeStrict(body, &d); err != nil {
		return Held{}, nil, &refusal{detail: DetailDecode, err: fmt.Errorf("directory: %w", err)}
	}
	if err := d.validate(); err != nil {
		return Held{}, nil, err
	}
	sum := sha256.Sum256(body)
	return Held{Directory: d, Envelope: bytes.Clone(envelope), PayloadSHA256: hex.EncodeToString(sum[:])}, sigs, nil
}

// SignDirectory returns an envelope that holds d, signed with key under keyID. It refuses a
// directory that ParseDirectory would refuse.
func SignDirectory(d Directory, keyID string, key ed25519.PrivateKey) ([]byte, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	body, err := json.Marshal(d)
	if err != nil {
		return nil, fmt.Errorf("encode directory: %w", err)
	}
	if len(body) > MaxDirectoryBytes {
		return nil, fmt.Errorf("directory of %d bytes is above %d", len(body), MaxDirectoryBytes)
	}
	return record.SignEnvelopeAs(DirectoryPayloadType, keyID, body, key)
}

// payload returns the payload bytes of an envelope that ParseDirectory accepted.
func payload(envelope []byte) []byte {
	body, _, _ := record.Signatures(envelope, DirectoryPayloadType)
	return body
}

// signedBy returns the IDs of the approvers of dir whose keyid and signature are valid over body.
// An ID counts once.
func signedBy(dir Directory, body []byte, sigs []record.Signature) []string {
	var ids []string
	for _, s := range sigs {
		if s.KeyID == KeyIDMgmt || slices.Contains(ids, s.KeyID) {
			continue
		}
		a, ok := dir.find(s.KeyID)
		if ok && record.VerifySignature(DirectoryPayloadType, body, s, a.PublicKey) {
			ids = append(ids, a.ID)
		}
	}
	return ids
}

// platformSet is the set of "id key" entries of the approvers that hold the platform role.
type platformSet map[string]bool

func platformKeys(d Directory) platformSet {
	set := platformSet{}
	for _, a := range d.Approvers {
		if slices.Contains(a.Roles, RolePlatform) {
			set[a.ID+" "+string(a.PublicKey)] = true
		}
	}
	return set
}

// differs reports whether the two sets hold different entries.
func (p platformSet) differs(q platformSet) bool {
	if len(p) != len(q) {
		return true
	}
	for k := range p {
		if !q[k] {
			return true
		}
	}
	return false
}

func isGenesis(d Directory) bool {
	return d.Version == (Version{Epoch: 1, Counter: 1}) && d.PreviousSHA256 == ""
}

// VerifyGenesis checks a genesis directory for env: version 1.1, no previous digest, at most 3
// approvers, and a valid signature of each listed approver. It does not check the signature of
// mgmtd.
func VerifyGenesis(envelope []byte, env string) (Held, error) {
	h, sigs, err := ParseDirectory(envelope)
	if err != nil {
		return Held{}, err
	}
	d := h.Directory
	if d.Env != env {
		return Held{}, refuse(DetailEnv, "directory: env %q, want %q", d.Env, env)
	}
	if !isGenesis(d) {
		return Held{}, refuse(DetailVersion, "directory: not a genesis")
	}
	if len(d.Approvers) > maxGenesisApprovers {
		return Held{}, refuse(DetailSigners, "genesis: %d approvers, at most %d", len(d.Approvers), maxGenesisApprovers)
	}
	if got := signedBy(d, payload(envelope), sigs); len(got) != len(d.Approvers) {
		return Held{}, refuse(DetailSigners, "genesis: %d of %d approvers signed", len(got), len(d.Approvers))
	}
	return h, nil
}

// TrustPin takes a well-formed directory of any version for env on trust. Only the render pin
// calls it, because the pin writer is trusted for the first directory. It checks no signature.
func TrustPin(envelope []byte, env string) (Held, error) {
	h, _, err := ParseDirectory(envelope)
	if err != nil {
		return Held{}, err
	}
	if h.Directory.Env != env {
		return Held{}, refuse(DetailEnv, "directory: env %q, want %q", h.Directory.Env, env)
	}
	return h, nil
}

// Signers holds the keys that sign a directory change. MgmtKeys are the held keys of mgmtd.
// Recovery holds the held recovery keys by keyid, for example recovery-1. Epoch is the highest epoch
// that the caller holds a verified statement for.
type Signers struct {
	MgmtKeys []ed25519.PublicKey
	Recovery map[string]ed25519.PublicKey
	Epoch    uint64
}

// recoverySigners returns how many distinct recovery keys signed body. A keyid counts once, only
// with the prefix of a recovery keyid, and a key counts once under any keyid.
func (s Signers) recoverySigners(body []byte, sigs []record.Signature) int {
	var ids []string
	var keys []ed25519.PublicKey
	for _, g := range sigs {
		k, ok := s.Recovery[g.KeyID]
		if !ok || !strings.HasPrefix(g.KeyID, KeyIDRecoveryPrefix) || slices.Contains(ids, g.KeyID) {
			continue
		}
		if slices.ContainsFunc(keys, func(o ed25519.PublicKey) bool { return o.Equal(k) }) || !record.VerifySignature(DirectoryPayloadType, body, g, k) {
			continue
		}
		ids, keys = append(ids, g.KeyID), append(keys, k)
	}
	return len(ids)
}

// mgmtSigned reports whether a valid signature of mgmtd under one of the held keys covers body.
func (s Signers) mgmtSigned(body []byte, sigs []record.Signature) bool {
	for _, g := range sigs {
		if g.KeyID != KeyIDMgmt {
			continue
		}
		for _, k := range s.MgmtKeys {
			if record.VerifySignature(DirectoryPayloadType, body, g, k) {
				return true
			}
		}
	}
	return false
}

// onlyRemoves reports whether next holds fewer approvers than cur, and each of them is an
// unchanged approver of cur.
func onlyRemoves(cur, next Directory) bool {
	if len(next.Approvers) >= len(cur.Approvers) {
		return false
	}
	for _, a := range next.Approvers {
		o, ok := cur.find(a.ID)
		if !ok || !o.PublicKey.Equal(a.PublicKey) || !slices.Equal(o.Roles, a.Roles) {
			return false
		}
	}
	return true
}

// Adopt applies a directory envelope to held. The version is the same epoch with counter plus one,
// or a higher epoch at counter 1 that s.Epoch covers. The previous digest is the held digest. One
// of three signer groups passes the change. The first is a signature of mgmtd under s.MgmtKeys and
// two distinct approvers of the held directory. The second is three distinct recovery keys of
// s.Recovery. The third is two approvers alone, for a change that only removes approvers. No
// approver key may be a key of mgmtd. The rule that a platform approver of the held directory must
// sign a change of platform approvers binds the first and third groups, and not the second. It returns the new directory and true when it changed. The
// same payload as the held one returns held and false with no error. A nil held refuses with detail
// unpinned. The error carries a RefusalDetail.
func Adopt(held *Held, envelope []byte, env string, s Signers) (Held, bool, error) {
	h, sigs, err := ParseDirectory(envelope)
	if err != nil {
		return Held{}, false, err
	}
	d := h.Directory
	if d.Env != env {
		return Held{}, false, refuse(DetailEnv, "directory: env %q, want %q", d.Env, env)
	}
	if held == nil {
		return Held{}, false, refuse(DetailUnpinned, "directory: no held directory")
	}
	cur := held.Directory
	if cur.Env != env {
		return Held{}, false, refuse(DetailEnv, "held directory: env %q, want %q", cur.Env, env)
	}
	next := d.Version.Epoch == cur.Version.Epoch && d.Version.Counter == cur.Version.Counter+1
	raise := d.Version.Epoch > cur.Version.Epoch && d.Version.Counter == 1 && d.Version.Epoch <= s.Epoch
	switch c := d.Version.Compare(cur.Version); {
	case c == 0 && h.PayloadSHA256 == held.PayloadSHA256:
		return *held, false, nil
	case c == 0:
		return Held{}, false, refuse(DetailConflict, "directory: version %d.%d with another payload", d.Version.Epoch, d.Version.Counter)
	case !next && !raise:
		return Held{}, false, refuse(DetailVersion, "directory: version %d.%d after %d.%d", d.Version.Epoch, d.Version.Counter, cur.Version.Epoch, cur.Version.Counter)
	}
	if d.PreviousSHA256 != held.PayloadSHA256 {
		return Held{}, false, refuse(DetailPrevious, "directory: previousSHA256 is not the held digest")
	}
	body := payload(envelope)
	for _, a := range d.Approvers {
		if slices.ContainsFunc(s.MgmtKeys, func(k ed25519.PublicKey) bool { return k.Equal(a.PublicKey) }) {
			return Held{}, false, refuse(DetailSigners, "directory: approver %q has a key of %s", a.ID, KeyIDMgmt)
		}
	}
	if s.recoverySigners(body, sigs) >= needRecovery {
		return h, true, nil
	}
	got := signedBy(cur, body, sigs)
	if len(got) < needChangeApprovers {
		return Held{}, false, refuse(DetailSigners, "directory: %d approvers of the held directory signed, need %d", len(got), needChangeApprovers)
	}
	if !s.mgmtSigned(body, sigs) && !onlyRemoves(cur, d) {
		return Held{}, false, refuse(DetailSigners, "directory: no valid signature of %s, and the change does more than remove approvers", KeyIDMgmt)
	}
	if platformKeys(cur).differs(platformKeys(d)) && !slices.ContainsFunc(got, func(id string) bool {
		a, _ := cur.find(id)
		return slices.Contains(a.Roles, RolePlatform)
	}) {
		return Held{}, false, refuse(DetailSigners, "directory: the change adds, removes or re-keys a platform approver, and no platform approver of the held directory signed")
	}
	return h, true, nil
}

// MaxChain is the most links that a record carries after the genesis.
const MaxChain = 8

// AdoptChain applies the links of a chain to held in order. It checks each link against the
// directory that it holds at that step. A link below the held version is skipped, so a cell that is
// ahead of part of the chain still takes the rest. A chain of more than MaxChain links is refused
// with detail decode. A refused link refuses the whole chain and changes nothing. It returns the
// directory reached and true when any link changed it.
func AdoptChain(held *Held, chain [][]byte, env string, s Signers) (Held, bool, error) {
	if held == nil {
		return Held{}, false, refuse(DetailUnpinned, "directory: no held directory")
	}
	if len(chain) > MaxChain {
		return Held{}, false, refuse(DetailDecode, "directory chain: %d links, at most %d", len(chain), MaxChain)
	}
	cur, changed := *held, false
	for _, link := range chain {
		h, _, err := ParseDirectory(link)
		if err != nil {
			return Held{}, false, err
		}
		if h.Directory.Version.Compare(cur.Directory.Version) < 0 && h.Directory.Env == env {
			continue
		}
		next, ch, err := Adopt(&cur, link, env, s)
		if err != nil {
			return Held{}, false, err
		}
		cur, changed = next, changed || ch
	}
	return cur, changed, nil
}
