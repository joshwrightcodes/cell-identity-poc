package approve

import (
	"slices"
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// The details of an approval refusal and of a floor refusal.
const (
	DetailNoDirectory = "no_directory"
	DetailSignature   = "signature"
	DetailUnknown     = "unknown_approver"
	DetailSelf        = "self"
	DetailRole        = "role"
	DetailNone        = "none"
	DetailFloor       = "floor"
)

// faultOrder ranks the faults of an approval that does not count. The earliest one wins.
var faultOrder = []string{DetailSignature, DetailUnknown, DetailSelf, DetailRole}

// IsApproverKeyID reports whether a signature with this keyid can be an approval. A signature with
// the keyid of mgmtd, with the prefix of a recovery keyid or with no keyid never is one.
func IsApproverKeyID(keyID string) bool {
	return keyID != "" && keyID != KeyIDMgmt && !strings.HasPrefix(keyID, KeyIDRecoveryPrefix)
}

// Check applies the approval policy to an attestation envelope whose signature of mgmtd passed
// elsewhere. An approval counts when its keyid names an approver of dir, its signature verifies
// under that key, its ID differs from author, and its roles meet need. A signature with the keyid of
// mgmtd or with no keyid is not an approval. A keyid counts once. It returns the IDs that count.
// An empty detail means approved. Otherwise detail is no_directory, or the most specific fault among
// the approvals that do not count, in the order signature, unknown_approver, self and role, or none.
func Check(attestation []byte, author string, dir *Held, need string) (approvers []string, detail string) {
	if dir == nil {
		return nil, DetailNoDirectory
	}
	body, sigs, err := record.Signatures(attestation, bundle.PayloadType)
	if err != nil {
		return nil, DetailSignature
	}
	worst := len(faultOrder)
	for _, s := range sigs {
		if !IsApproverKeyID(s.KeyID) || slices.Contains(approvers, s.KeyID) {
			continue
		}
		fault := ""
		a, ok := dir.Directory.find(s.KeyID)
		switch {
		case !ok:
			fault = DetailUnknown
		case !record.VerifySignature(bundle.PayloadType, body, s, a.PublicKey):
			fault = DetailSignature
		case s.KeyID == author:
			fault = DetailSelf
		case need != "" && !slices.Contains(a.Roles, need):
			fault = DetailRole
		}
		if fault == "" {
			approvers = append(approvers, s.KeyID)
			continue
		}
		worst = min(worst, slices.Index(faultOrder, fault))
	}
	if len(approvers) > 0 {
		return approvers, ""
	}
	if worst < len(faultOrder) {
		return nil, faultOrder[worst]
	}
	return nil, DetailNone
}
