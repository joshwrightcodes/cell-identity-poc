package approve

import (
	"crypto/ed25519"
	"encoding/json"

	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// KeyChangePayloadType is the payload type of the signature over a key-change statement.
const KeyChangePayloadType = "application/vnd.poc.key-change+json"

// KeyChangeRecord is the revision of the cell record that a key-change statement names.
type KeyChangeRecord struct {
	Epoch   uint64 `json:"epoch"`
	Counter uint64 `json:"counter"`
}

// KeyChange is the statement that a platform approver signs to approve more new cluster keys than
// one key check accepts. It binds the environment, the cell, the record that the new keys replace,
// the digest of the full key set, the key IDs that the change adds and the time of the hold, so that
// a signature cannot release a later hold of the same set.
type KeyChange struct {
	Env        string          `json:"env"`
	Cell       string          `json:"cell"`
	Record     KeyChangeRecord `json:"record"`
	JWKSSHA256 string          `json:"jwksSHA256"`
	Added      []string        `json:"added"`
	HeldAt     string          `json:"heldAt"`
}

// Marshal returns the payload bytes that the approver signs. A nil Added becomes an empty list.
func (k KeyChange) Marshal() ([]byte, error) {
	if k.Added == nil {
		k.Added = []string{}
	}
	return json.Marshal(k)
}

// Sign returns the signature of key over the statement, as an approver tool writes it.
func (k KeyChange) Sign(key ed25519.PrivateKey) ([]byte, error) {
	body, err := k.Marshal()
	if err != nil {
		return nil, err
	}
	env, err := record.SignEnvelope(KeyChangePayloadType, body, key)
	if err != nil {
		return nil, err
	}
	_, sigs, err := record.Signatures(env, KeyChangePayloadType)
	if err != nil || len(sigs) != 1 {
		return nil, record.ErrSignature
	}
	return sigs[0].Sig, nil
}
