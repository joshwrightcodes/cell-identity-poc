// Package mgmtapi holds the wire types, paths and reason strings that the management plane, envd
// and celld share.
package mgmtapi

import (
	"encoding/json"
	"net/url"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// SpecBundle is the answer to a spec pull: the signed spec envelope and one signed record envelope
// for each cell name in the spec.
type SpecBundle struct {
	Spec    json.RawMessage            `json:"spec"`
	Records map[string]json.RawMessage `json:"records"`
	// Steps holds one signed step envelope for each cell that the spec indexes a step for.
	Steps map[string]json.RawMessage `json:"steps,omitempty"`
}

// NonceResponse is the answer to a nonce request. Bound tells whether the cell has a record.
type NonceResponse struct {
	Nonce     string    `json:"nonce"`
	Audience  string    `json:"audience"`
	ExpiresAt time.Time `json:"expiresAt"`
	Bound     bool      `json:"bound"`
}

// BindRequest carries a nonce and the pod-bound token whose audience is BindAudience of that nonce.
type BindRequest struct {
	Nonce string `json:"nonce"`
	Token string `json:"token"`
}

// The values of BindResponse.Status.
const (
	StatusBound        = "bound"
	StatusAlreadyBound = "already_bound"
	StatusKeysUpdated  = "keys_updated"
)

// BindResponse reports what a bind did and the revision of the record after it.
type BindResponse struct {
	Status string        `json:"status"`
	Record spec.Revision `json:"record"`
}

// StatusReport is what envd tells the management plane after each round.
type StatusReport struct {
	Applied     spec.Revision  `json:"applied"`
	LastRefusal *Refusal       `json:"lastRefusal,omitempty"`
	StoreError  string         `json:"storeError,omitempty"`
	KeyHints    []KeyHint      `json:"keyHints,omitempty"`
	Gateway     *GatewayStatus `json:"gateway,omitempty"`
	// Steps is the status of the provisioning steps, as the cell controller wrote it at StepsAt.
	Steps   []StepStatus `json:"steps,omitempty"`
	StepsAt time.Time    `json:"stepsAt,omitzero"`
	// PlaneBundle is the final result of the bundle.apply operation for the control plane that envd
	// applied, until the management plane closes the operation.
	PlaneBundle *op.Result `json:"planeBundle,omitempty"`
	// PlaneBundleStatus is the bundle state of the control plane.
	PlaneBundleStatus *op.BundleStatus `json:"planeBundleStatus,omitempty"`
	// LocalRevocations holds the envelope of each local revocation entry that envd holds, sorted by
	// cell.
	LocalRevocations []json.RawMessage `json:"localRevocations,omitempty"`
	// KeySets is the version of the recovery key set that envd holds, and is absent while it holds none.
	KeySets bundle.Version `json:"keySets,omitzero"`
	// Epoch is the epoch of the statement that envd holds, and is absent while it is zero.
	Epoch uint64 `json:"epoch,omitzero"`
	// Revoked lists the cells that the held records of envd mark revoked.
	Revoked []string `json:"revoked,omitempty"`
}

// The values of RevocationEvent.Kind.
const (
	RevocationRevoke   = "revoke"
	RevocationUnrevoke = "unrevoke"
)

// The values of RevocationEvent.Source.
const (
	RevocationSourceAdmin    = "admin"
	RevocationSourceOperator = "operator"
)

// RevocationEvent records one revoke or un-revoke of a cell that the management plane signed.
// Revision is the revision of the signed cell record. EntryID and OperatorKeySHA256 name the
// local revocation entry and the operator key of an event with source operator.
type RevocationEvent struct {
	Cell              string        `json:"cell"`
	Revision          spec.Revision `json:"revision"`
	Kind              string        `json:"kind"`
	Source            string        `json:"source"`
	EntryID           string        `json:"entryId,omitempty"`
	OperatorKeySHA256 string        `json:"operatorKeySHA256,omitempty"`
	At                time.Time     `json:"at"`
}

// EntryUnrevoked reports whether events hold a revoke of cell that adopted the local revocation
// entry id, and an un-revoke of cell at a higher revision than that revoke. The order of events
// does not matter. A reader that adopts entries refuses such an entry, so a replay of an old entry
// does not revoke the cell again after an un-revoke.
func EntryUnrevoked(events []RevocationEvent, cell, id string) bool {
	if id == "" {
		return false
	}
	var first spec.Revision
	found := false
	for _, ev := range events {
		if ev.Kind == RevocationRevoke && ev.Cell == cell && ev.EntryID == id && (!found || ev.Revision.Compare(first) < 0) {
			first, found = ev.Revision, true
		}
	}
	if !found {
		return false
	}
	for _, ev := range events {
		if ev.Kind == RevocationUnrevoke && ev.Cell == cell && ev.Revision.Compare(first) > 0 {
			return true
		}
	}
	return false
}

// Refusal records the last spec that envd refused.
type Refusal struct {
	Reason   string        `json:"reason"`
	Revision spec.Revision `json:"revision"`
	At       time.Time     `json:"at"`
}

// DeniedError is the value of Denied.Error.
const DeniedError = "denied"

// Denied is the body of every HTTP 403 from the management plane.
type Denied struct {
	Error     string `json:"error"`
	RequestID string `json:"request_id"`
}

// ClusterKeys is the answer of the host service: the issuer and the public keys of one cluster.
type ClusterKeys struct {
	Name   string          `json:"name"`
	Issuer string          `json:"issuer"`
	JWKS   json.RawMessage `json:"jwks"`
}

// BindAudience returns the one audience of a bind token for cell and nonce.
func BindAudience(cell, nonce string) string {
	return "mgmt-bind/" + cell + "/" + nonce
}

// Route patterns for http.ServeMux, one for each path helper. A server registers a pattern and
// reads the wildcard with Request.PathValue.
const (
	SpecPattern    = "/v1/envs/{env}/spec"
	StatusPattern  = "/v1/envs/{env}/status"
	KeysPattern    = "/v1/clusters/{cluster}/keys"
	OpsPattern     = "/v1/envs/{env}/ops"
	ReportsPattern = "/v1/envs/{env}/reports"
	StepPattern    = "/v1/steps/{id}"
)

// SpecPath is the path of the signed spec bundle of an environment.
func SpecPath(env string) string { return "/v1/envs/" + url.PathEscape(env) + "/spec" }

// StatusPath is the path where envd reports the status of an environment.
func StatusPath(env string) string { return "/v1/envs/" + url.PathEscape(env) + "/status" }

// KeysPath is the path of the host service route that returns the keys of a cluster.
func KeysPath(cluster string) string { return "/v1/clusters/" + url.PathEscape(cluster) + "/keys" }

// OpsPath is the path where envd pulls the open operations and the cell nonces of an environment.
func OpsPath(env string) string { return "/v1/envs/" + url.PathEscape(env) + "/ops" }

// ReportsPath is the path where envd sends the report items of an environment.
func ReportsPath(env string) string { return "/v1/envs/" + url.PathEscape(env) + "/reports" }

// StepPath is the path of one step on the host service.
func StepPath(id string) string { return "/v1/steps/" + url.PathEscape(id) }

// KeysetView is the held set of one key set class. Keys lists the member keys, Acked the names that
// acknowledged the version, and Unacked the names of the ack set that did not. Forced is an envelope
// that the plane serves in every record with no check, and it is absent for a plane that serves none.
type KeysetView struct {
	Version  bundle.Version  `json:"version"`
	Envelope json.RawMessage `json:"envelope"`
	Keys     []string        `json:"keys"`
	Acked    []string        `json:"acked"`
	Unacked  []string        `json:"unacked"`
	Forced   json.RawMessage `json:"forced,omitempty"`
}

// KeysetsView is the answer of the key set admin calls. Pending holds, for each class, the envelope
// that waits for signatures, and Statement is the envelope of the current epoch statement.
type KeysetsView struct {
	Classes   map[string]KeysetView      `json:"classes"`
	Epoch     uint64                     `json:"epoch"`
	Statement json.RawMessage            `json:"statement,omitempty"`
	Pending   map[string]json.RawMessage `json:"pending,omitempty"`
	// QuorumOnly is true for a pending class that adopts only through three recovery signatures: an emergency proposal, a mgmt-keys
	// proposal in the quorum mode, and every env-roots change. An approver signature counts for nothing on such a set.
	QuorumOnly map[string]bool `json:"quorumOnly,omitempty"`
}

// EpochView is the answer of the epoch admin calls. Pending holds the proposed statement while it
// waits for signatures, and Signed counts the valid signatures that it holds.
type EpochView struct {
	Epoch     uint64          `json:"epoch"`
	Statement json.RawMessage `json:"statement,omitempty"`
	Pending   json.RawMessage `json:"pending,omitempty"`
	Signed    int             `json:"signed,omitempty"`
}

// Mark is one revision mark that the management plane keeps from a component. Held is the value
// that the plane holds and Reported the value that the component reported.
type Mark struct {
	Name     string `json:"name"`
	Held     string `json:"held"`
	Reported string `json:"reported"`
}

// MarksView is the answer of the behind check. Behind is true while any mark is above the state of
// the plane.
type MarksView struct {
	Behind bool   `json:"behind"`
	Marks  []Mark `json:"marks"`
}

// HeldKeysView is the cluster keys that the management plane holds for one cell. Statement is the
// key-change statement that a platform approver signs to release them.
type HeldKeysView struct {
	Cell       string          `json:"cell"`
	JWKSSHA256 string          `json:"jwksSHA256"`
	Added      time.Time       `json:"added"`
	FetchedAt  time.Time       `json:"fetchedAt"`
	Statement  json.RawMessage `json:"statement,omitempty"`
}

// KeysApprove is the body of the held keys approve call: one signature over the statement.
type KeysApprove struct {
	Signature []byte `json:"signature"`
}

// BackupResult names the state backup that the management plane wrote and gives its size.
type BackupResult struct {
	Name  string `json:"name"`
	Bytes int64  `json:"bytes"`
}
