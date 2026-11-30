package mgmtapi

import (
	"encoding/json"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
)

// ApproverView is one approver of the held directory. PublicKey is the Ed25519 key.
type ApproverView struct {
	ID        string   `json:"id"`
	Roles     []string `json:"roles"`
	PublicKey []byte   `json:"publicKey"`
}

// ApproversView is the directory that mgmtd holds, with the envelope and the envelope of the proposed
// directory, if one waits.
type ApproversView struct {
	Version   bundle.Version  `json:"version"`
	Envelope  json.RawMessage `json:"envelope"`
	Approvers []ApproverView  `json:"approvers"`
	Pending   json.RawMessage `json:"pending,omitempty"`
}

// PendingBundle is a signed set that waits for approvals. Changed lists the components that differ
// from the class base.
type PendingBundle struct {
	Target    string          `json:"target"`
	Version   bundle.Version  `json:"version"`
	Author    string          `json:"author,omitempty"`
	Floor     bundle.Version  `json:"floor,omitzero"`
	Envelope  json.RawMessage `json:"envelope"`
	Approvals []string        `json:"approvals"`
	Changed   []string        `json:"changed"`
	// Served and OpID are set when the answer to an approval served the set.
	Served bool   `json:"served,omitempty"`
	OpID   string `json:"opId,omitempty"`
	// Waiting names why a checked approval did not serve the set: bundle_open, or the detail of
	// the approval policy.
	Waiting string `json:"waiting,omitempty"`
}

// ApprovalRequest adds one approval to a pending set. Signature is one DSSE signature over the
// attestation, made by the approver ID. NoCheck skips the check of the policy copy of mgmtd.
type ApprovalRequest struct {
	ID        string `json:"id"`
	Signature []byte `json:"signature"`
	NoCheck   bool   `json:"noCheck,omitempty"`
}

// ServeRequest serves the set of a target. Envelope carries an attestation that holds the approvals.
type ServeRequest struct {
	Force    bool            `json:"force,omitempty"`
	Envelope json.RawMessage `json:"envelope,omitempty"`
}
