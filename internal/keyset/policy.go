package keyset

import (
	"bytes"
	"crypto/ed25519"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// verifiedIDs counts the distinct key IDs among sigs that verify over body under the key of the
// same ID in keys.
func verifiedIDs(payloadType string, body []byte, sigs []record.Signature, keys map[string]ed25519.PublicKey) int {
	seen := map[string]bool{}
	for _, s := range sigs {
		if k, ok := keys[s.KeyID]; ok && record.VerifySignature(payloadType, body, s, k) {
			seen[s.KeyID] = true
		}
	}
	return len(seen)
}

// Mode picks the signer rule for a change of the mgmt-keys class.
type Mode int

// The modes of Adopt. Planned needs one held mgmtd key and two platform approvers. Quorum needs
// three recovery keys.
const (
	Planned Mode = iota
	Quorum
)

// Trust is what a holder knows when it checks the signers of a change.
type Trust struct {
	// Recovery is the held recovery set.
	Recovery *Held
	// Directory is the held approver directory.
	Directory *approve.Held
	// Epoch is the highest epoch with a held statement, and Statement is that envelope.
	Epoch     uint64
	Statement []byte
}

// Adopt applies a key set envelope to the held set of its class. The change rule holds: the same
// class and env, the digest of the held payload as previous, and the next counter of the held
// epoch, or counter 1 of a higher epoch that t holds a statement for. The signers follow the signer
// rule of the class and mode. It returns the new set and true when it changed. The same payload as
// the held one returns held and false with no error. The error carries a Detail.
func Adopt(held *Held, envelope []byte, env string, t Trust, mode Mode) (Held, bool, error) {
	h, sigs, err := Parse(envelope)
	if err != nil {
		return Held{}, false, err
	}
	d := h.Set
	if d.Env != env {
		return Held{}, false, refuse(DetailEnv, "key set: env %q, want %q", d.Env, env)
	}
	if held == nil {
		return Held{}, false, refuse(DetailVersion, "key set: no held %s set, a genesis comes only from the pin", d.Class)
	}
	cur := held.Set
	if cur.Env != env {
		return Held{}, false, refuse(DetailEnv, "held key set: env %q, want %q", cur.Env, env)
	}
	if cur.Class != d.Class {
		return Held{}, false, refuse(DetailClass, "key set: class %q, held class %q", d.Class, cur.Class)
	}
	switch c := d.Version.Compare(cur.Version); {
	case c == 0 && h.PayloadSHA256 == held.PayloadSHA256:
		return *held, false, nil
	case c == 0:
		return Held{}, false, refuse(DetailConflict, "key set: version %d.%d with another payload", d.Version.Epoch, d.Version.Counter)
	case c < 0:
		return Held{}, false, refuse(DetailVersion, "key set: version %d.%d below %d.%d", d.Version.Epoch, d.Version.Counter, cur.Version.Epoch, cur.Version.Counter)
	}
	if d.PreviousSHA256 != held.PayloadSHA256 {
		return Held{}, false, refuse(DetailPrevious, "key set: previousSHA256 is not the held digest")
	}
	if d.Version.Epoch == cur.Version.Epoch {
		if d.Version.Counter != cur.Version.Counter+1 {
			return Held{}, false, refuse(DetailVersion, "key set: version %d.%d after %d.%d", d.Version.Epoch, d.Version.Counter, cur.Version.Epoch, cur.Version.Counter)
		}
	} else if err := checkEpochUp(d, held, t); err != nil {
		return Held{}, false, err
	}
	if err := checkNewRoots(held, d); err != nil {
		return Held{}, false, err
	}
	if err := checkSigners(held, h, sigs, t, mode); err != nil {
		return Held{}, false, err
	}
	return h, true, nil
}

// checkEpochUp checks a change into a higher epoch: counter 1, and a held statement for it.
func checkEpochUp(d Set, held *Held, t Trust) error {
	if d.Version.Counter != 1 {
		return refuse(DetailVersion, "key set: version %d.%d starts a higher epoch at counter 1", d.Version.Epoch, d.Version.Counter)
	}
	if t.Recovery == nil || len(t.Statement) == 0 || t.Epoch < d.Version.Epoch {
		return refuse(DetailEpoch, "key set: no held statement for epoch %d", d.Version.Epoch)
	}
	st, err := ParseStatement(t.Statement, d.Env, *t.Recovery)
	if err != nil {
		return refuse(DetailEpoch, "key set: held statement: %v", err)
	}
	if st.Epoch != t.Epoch {
		return refuse(DetailEpoch, "key set: held statement is for epoch %d, not %d", st.Epoch, t.Epoch)
	}
	return nil
}

// checkSigners applies the signer rule of the class of next.
func checkSigners(held *Held, next Held, sigs []record.Signature, t Trust, mode Mode) error {
	body := payload(next.Envelope)
	switch next.Set.Class {
	case ClassRecovery:
		return checkRecoverySigners(held, next, body, sigs)
	case ClassMgmtKeys:
		if mode == Planned {
			return checkPlanned(held, body, sigs, t)
		}
	case ClassEnvRoots:
		if mode == Planned {
			return refuse(DetailSigners, "env-roots set: a root change needs the quorum")
		}
	}
	return checkQuorum(body, sigs, t.Recovery)
}

// checkQuorum needs three distinct recovery keys of the held recovery set.
func checkQuorum(body []byte, sigs []record.Signature, recovery *Held) error {
	if recovery == nil {
		return refuse(DetailSigners, "key set: no held recovery set")
	}
	if n := verifiedIDs(PayloadType, body, sigs, RecoveryKeys(*recovery)); n < quorum {
		return refuse(DetailSigners, "key set: %d recovery keys signed, need %d", n, quorum)
	}
	return nil
}

// OwnQuorum reports whether three distinct keys of the recovery set h signed its own payload. It
// proves that the signers hold keys of the set, not that the set is trusted: a caller anchors the
// keys elsewhere, for example in a file of the owner.
func OwnQuorum(h Held) bool {
	body, sigs, err := record.Signatures(h.Envelope, PayloadType)
	if err != nil {
		return false
	}
	return verifiedIDs(PayloadType, body, sigs, RecoveryKeys(h)) >= quorum
}

// checkRecoverySigners needs three distinct held keys other than the replaced one, and the new key
// itself. A change replaces exactly one key.
func checkRecoverySigners(held *Held, next Held, body []byte, sigs []record.Signature) error {
	if len(held.Set.Keys) != len(next.Set.Keys) {
		return refuse(DetailShape, "recovery set: %d keys, held set has %d", len(next.Set.Keys), len(held.Set.Keys))
	}
	slot := -1
	for i, k := range next.Set.Keys {
		if k.Data == held.Set.Keys[i].Data {
			continue
		}
		if slot >= 0 {
			return refuse(DetailShape, "recovery set: a change replaces exactly one key")
		}
		slot = i
	}
	if slot < 0 {
		return refuse(DetailShape, "recovery set: a change replaces exactly one key")
	}
	others := RecoveryKeys(*held)
	delete(others, next.Set.Keys[slot].ID)
	if n := verifiedIDs(PayloadType, body, sigs, others); n < quorum {
		return refuse(DetailSigners, "recovery set: %d other held keys signed, need %d", n, quorum)
	}
	newKey, err := decodeKey(next.Set.Keys[slot].Data)
	if err != nil {
		return refuse(DetailShape, "recovery set: %v", err)
	}
	for _, s := range sigs {
		if s.KeyID == next.Set.Keys[slot].ID && record.VerifySignature(PayloadType, body, s, newKey) {
			return nil
		}
	}
	return refuse(DetailSigners, "recovery set: the new key %q did not sign", next.Set.Keys[slot].ID)
}

// checkPlanned needs one held mgmtd key and two distinct platform approvers of the held directory.
func checkPlanned(held *Held, body []byte, sigs []record.Signature, t Trust) error {
	mgmt := false
	for _, s := range sigs {
		if s.KeyID != approve.KeyIDMgmt {
			continue
		}
		for _, k := range MgmtKeys(*held) {
			mgmt = mgmt || record.VerifySignature(PayloadType, body, s, k)
		}
	}
	if !mgmt {
		return refuse(DetailSigners, "mgmt-keys set: no valid signature of %s", approve.KeyIDMgmt)
	}
	if t.Directory == nil {
		return refuse(DetailSigners, "mgmt-keys set: no held approver directory")
	}
	seen := map[string]bool{}
	for _, s := range sigs {
		if !approve.IsApproverKeyID(s.KeyID) || seen[s.KeyID] {
			continue
		}
		for _, a := range t.Directory.Directory.Approvers {
			if a.ID == s.KeyID && hasRole(a, approve.RolePlatform) && record.VerifySignature(PayloadType, body, s, a.PublicKey) {
				seen[a.ID] = true
			}
		}
	}
	if len(seen) < 2 {
		return refuse(DetailSigners, "mgmt-keys set: %d platform approvers signed, need 2", len(seen))
	}
	return nil
}

func hasRole(a approve.Approver, role string) bool {
	for _, r := range a.Roles {
		if r == role {
			return true
		}
	}
	return false
}

func isGenesis(s Set) bool {
	return s.Version == (Version{Epoch: 1, Counter: 1}) && s.PreviousSHA256 == ""
}

// Genesis checks a recovery genesis for env: version 1.1, no previous digest, and one proof of
// possession from each recovery key. A proof is a single-signature envelope of the same payload,
// signed by the key under its own ID. The genesis envelope may carry any signatures.
func Genesis(envelope []byte, env string, pop [][]byte) (Held, error) {
	h, _, err := Parse(envelope)
	if err != nil {
		return Held{}, err
	}
	if err := checkGenesis(h, env); err != nil {
		return Held{}, err
	}
	if len(pop) > recoveryKeys {
		return Held{}, refuse(DetailSigners, "genesis: %d proofs, at most %d", len(pop), recoveryKeys)
	}
	if h.Set.Class != ClassRecovery {
		return Held{}, refuse(DetailClass, "genesis: class %q takes its signers through GenesisSigned", h.Set.Class)
	}
	body := payload(envelope)
	keys := RecoveryKeys(h)
	proved := map[string]bool{}
	for _, p := range pop {
		pb, ps, err := record.Signatures(p, PayloadType)
		if err != nil || len(ps) != 1 || !bytes.Equal(pb, body) {
			return Held{}, refuse(DetailSigners, "genesis: a proof is not a single signature of the genesis payload")
		}
		if k, ok := keys[ps[0].KeyID]; ok && record.VerifySignature(PayloadType, pb, ps[0], k) {
			proved[ps[0].KeyID] = true
		}
	}
	if len(proved) != recoveryKeys {
		return Held{}, refuse(DetailSigners, "genesis: %d of %d recovery keys proved possession", len(proved), recoveryKeys)
	}
	return h, nil
}

// GenesisSigned checks a genesis of the mgmt-keys or env-roots class for env. It needs the quorum
// of the recovery set in t.
func GenesisSigned(envelope []byte, env string, t Trust) (Held, error) {
	h, sigs, err := Parse(envelope)
	if err != nil {
		return Held{}, err
	}
	if err := checkGenesis(h, env); err != nil {
		return Held{}, err
	}
	if h.Set.Class == ClassRecovery {
		return Held{}, refuse(DetailClass, "genesis: the recovery class takes proofs of possession")
	}
	if err := checkNewRoots(nil, h.Set); err != nil {
		return Held{}, err
	}
	if err := checkQuorum(payload(envelope), sigs, t.Recovery); err != nil {
		return Held{}, err
	}
	return h, nil
}

func checkGenesis(h Held, env string) error {
	if h.Set.Env != env {
		return refuse(DetailEnv, "genesis: env %q, want %q", h.Set.Env, env)
	}
	if !isGenesis(h.Set) {
		return refuse(DetailVersion, "genesis: version 1.1 with no previous digest")
	}
	return nil
}
