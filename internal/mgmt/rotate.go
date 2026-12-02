package mgmt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"slices"
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
)

// detailNotAdopted is the detail of a commit while the set with the staged key is still pending.
const detailNotAdopted = "not_adopted"

// detailKeysetHeld is the detail of an automatic rotation on a plane that holds a mgmt-keys set.
const detailKeysetHeld = "keyset_held"

// keyEntryOf returns the entry of a mgmtd key in a mgmt-keys set.
func keyEntryOf(pub ed25519.PublicKey) keyset.Key {
	return keyset.Key{ID: keyset.MgmtKeyID(pub), Kind: keyset.KindEd25519, Data: base64.StdEncoding.EncodeToString(pub)}
}

// setHasKey reports whether a mgmt-keys set holds pub.
func setHasKey(h keyset.Held, pub ed25519.PublicKey) bool {
	return slices.ContainsFunc(keyset.MgmtKeys(h), func(k ed25519.PublicKey) bool { return k.Equal(pub) })
}

// versionLabel writes a key set version as epoch.counter.
func versionLabel(v keyset.Version) string {
	return fmt.Sprintf("%d.%d", v.Epoch, v.Counter)
}

// keysetLabel names the mgmt-keys set that a rotation concerns for the log: the pending set while
// one waits, else the held set, and none for a plane that holds no set.
func (p *Plane) keysetLabel() string {
	st := p.snap.Load().st
	if ks := st.KeySets[keyset.ClassMgmtKeys]; ks != nil && len(ks.Pending) > 0 {
		if h, _, err := keyset.Parse(ks.Pending); err == nil {
			return versionLabel(h.Set.Version)
		}
	}
	if h, ok := st.heldKeyset(keyset.ClassMgmtKeys); ok {
		return versionLabel(h.Set.Version)
	}
	return "none"
}

// stageIn returns the staged signing key, and makes and stores a new one when none is staged.
func (p *Plane) stageIn(t *txn) (ed25519.PrivateKey, error) {
	if key, ok := p.stagedKey(t.st); ok {
		return key, nil
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("make signing key: %w", err)
	}
	if err := WriteKey(p.nextKeyPath(), key); err != nil {
		return nil, err
	}
	t.onFail = append(t.onFail, func() { _ = os.Remove(p.nextKeyPath()) })
	t.st.StagedKeySHA256 = fingerprint(key.Public().(ed25519.PublicKey))
	t.dirty = true
	return key, nil
}

// nextMgmtSet returns the successor of the held mgmt-keys set with the given keys.
func nextMgmtSet(cur keyset.Held, pubs ...ed25519.PublicKey) keyset.Set {
	next := keyset.Set{
		Class:          keyset.ClassMgmtKeys,
		Env:            cur.Set.Env,
		Version:        keyset.Version{Epoch: cur.Set.Version.Epoch, Counter: cur.Set.Version.Counter + 1},
		PreviousSHA256: cur.PayloadSHA256,
	}
	for _, pub := range pubs {
		next.Keys = append(next.Keys, keyEntryOf(pub))
	}
	slices.SortFunc(next.Keys, func(a, b keyset.Key) int { return strings.Compare(a.ID, b.ID) })
	return next
}

// proposeStaged proposes the planned set that holds the key of the plane and the staged key. A
// held set or a pending planned set with the staged key makes it a no-op, so a second stage
// returns the same proposal.
func (p *Plane) proposeStaged(t *txn, staged ed25519.PublicKey) error {
	cur, _ := t.st.heldKeyset(keyset.ClassMgmtKeys)
	if setHasKey(cur, staged) {
		return nil
	}
	if ks := t.st.KeySets[keyset.ClassMgmtKeys]; len(ks.Pending) > 0 && ks.Mode == keyset.Planned && !ks.Emergency {
		if pend, _, err := keyset.Parse(ks.Pending); err == nil && setHasKey(pend, staged) && pend.Set.PreviousSHA256 == cur.PayloadSHA256 {
			return nil
		}
	}
	return p.proposeIn(t, nextMgmtSet(cur, t.key.Public().(ed25519.PublicKey), staged), keyset.Planned, false)
}

// rotateBySet is the key rotation of a plane that holds a mgmt-keys set. A commit needs the
// adopted set with the staged key and the acknowledgement of each cell. It then switches the key
// and proposes the retire set with the new key alone, signed by the new key. An emergency
// rotation stages a new key and proposes the quorum set with that key alone. The signing key
// changes when the quorum set is adopted.
func (p *Plane) rotateBySet(t *txn, mode int) error {
	cur, _ := t.st.heldKeyset(keyset.ClassMgmtKeys)
	if mode == rotateFresh {
		key, err := p.stageIn(t)
		if err != nil {
			return err
		}
		return p.proposeIn(t, nextMgmtSet(cur, key.Public().(ed25519.PublicKey)), keyset.Quorum, true)
	}
	next, staged := p.stagedKey(t.st)
	if !staged {
		return ErrNotStaged
	}
	nextPub := next.Public().(ed25519.PublicKey)
	if !setHasKey(cur, nextPub) {
		return refuse(mgmtapi.ReasonKeysetInvalid, detailNotAdopted)
	}
	if names := unackedNames(p.ackSet(t.st, keyset.ClassMgmtKeys), cur.Set.Version); len(names) > 0 {
		return refuse(mgmtapi.ReasonNotAcknowledged, strings.Join(names, ","))
	}
	if err := p.switchKey(t, next, true); err != nil {
		return err
	}
	return p.holdProposal(t, cur, nextMgmtSet(cur, nextPub), keyset.Planned, false)
}

// stagedKeyOf returns the staged key when the adopted mgmt-keys set h drops the signing key of
// the transaction and holds the staged key: the plane then signs with the staged key.
func (p *Plane) stagedKeyOf(t *txn, h keyset.Held) (ed25519.PrivateKey, bool) {
	if h.Set.Class != keyset.ClassMgmtKeys {
		return nil, false
	}
	next, ok := p.stagedKey(t.st)
	if !ok || setHasKey(h, t.key.Public().(ed25519.PublicKey)) || !setHasKey(h, next.Public().(ed25519.PublicKey)) {
		return nil, false
	}
	return next, true
}
