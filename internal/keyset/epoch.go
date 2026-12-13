package keyset

import (
	"fmt"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// Statement is the payload of an epoch statement: the epoch that the recovery quorum declares for
// an environment.
type Statement struct {
	Env      string    `json:"env"`
	Epoch    uint64    `json:"epoch"`
	IssuedAt time.Time `json:"issuedAt"`
}

// ParseStatement decodes an epoch statement and checks that three distinct keys of the recovery
// set signed it. The statement must name env and an epoch at or above the epoch of the recovery
// set. The error carries a Detail: missing, decode, env, lower or quorum.
func ParseStatement(envelope []byte, env string, recovery Held) (Statement, error) {
	if len(envelope) == 0 {
		return Statement{}, refuse(DetailMissing, "epoch statement: none")
	}
	if len(envelope) > MaxStatementEnvelopeBytes {
		return Statement{}, refuse(DetailDecode, "epoch statement: envelope of %d bytes is above %d", len(envelope), MaxStatementEnvelopeBytes)
	}
	body, sigs, err := record.Signatures(envelope, EpochPayloadType)
	if err != nil {
		return Statement{}, &refusal{detail: DetailDecode, err: fmt.Errorf("epoch statement: %w", err)}
	}
	if len(body) > maxStatementBytes {
		return Statement{}, refuse(DetailDecode, "epoch statement: payload of %d bytes is above %d", len(body), maxStatementBytes)
	}
	var st Statement
	if err := record.DecodeStrict(body, &st); err != nil {
		return Statement{}, &refusal{detail: DetailDecode, err: fmt.Errorf("epoch statement: %w", err)}
	}
	if st.Epoch == 0 || st.IssuedAt.IsZero() {
		return Statement{}, refuse(DetailDecode, "epoch statement: epoch and issuedAt are required")
	}
	if st.Env != env {
		return Statement{}, refuse(DetailEnv, "epoch statement: env %q, want %q", st.Env, env)
	}
	if st.Epoch < recovery.Set.Version.Epoch {
		return Statement{}, refuse(DetailLower, "epoch statement: epoch %d below the recovery set epoch %d", st.Epoch, recovery.Set.Version.Epoch)
	}
	if n := verifiedIDs(EpochPayloadType, body, sigs, RecoveryKeys(recovery)); n < quorum {
		return Statement{}, refuse(DetailQuorum, "epoch statement: %d recovery keys signed, need %d", n, quorum)
	}
	return st, nil
}
