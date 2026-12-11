package mgmt

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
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

// detailDropsSigningKey is the detail of a mgmt-keys proposal that holds neither the signing key
// nor the staged key. detailEmergencyPending is the detail of a stage while a quorum proposal waits.
const (
	detailDropsSigningKey  = "drops_signing_key"
	detailEmergencyPending = "emergency_pending"
)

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

// keysetLabel names the adopted mgmt-keys set for the log, and none for a plane that holds no set.
func (p *Plane) keysetLabel() string {
	if h, ok := p.snap.Load().st.heldKeyset(keyset.ClassMgmtKeys); ok {
		return versionLabel(h.Set.Version)
	}
	return "none"
}

// pendingLabel names the pending mgmt-keys set for the log.
func (p *Plane) pendingLabel() string {
	if ks := p.snap.Load().st.KeySets[keyset.ClassMgmtKeys]; ks != nil && len(ks.Pending) > 0 {
		if h, _, err := keyset.Parse(ks.Pending); err == nil {
			return versionLabel(h.Set.Version)
		}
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
		return p.retireAgain(t, cur)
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

// retireAgain proposes the retire set after a commit that crashed between the key change and the
// save of the retire proposal: the plane signs with a key of the held set, the set holds that key
// and one other, and no proposal waits. Any other plane answers ErrNotStaged.
func (p *Plane) retireAgain(t *txn, cur keyset.Held) error {
	own := t.key.Public().(ed25519.PublicKey)
	if ks := t.st.KeySets[keyset.ClassMgmtKeys]; len(cur.Set.Keys) != 2 || !setHasKey(cur, own) || len(ks.Pending) > 0 {
		return ErrNotStaged
	}
	if names := unackedNames(p.ackSet(t.st, keyset.ClassMgmtKeys), cur.Set.Version); len(names) > 0 {
		return refuse(mgmtapi.ReasonNotAcknowledged, strings.Join(names, ","))
	}
	if err := t.guard(); err != nil {
		return err
	}
	return p.holdProposal(t, cur, nextMgmtSet(cur, own), keyset.Planned, false)
}

// prevKeyPath is the name of the old key file while an emergency switch replaces it.
func (p *Plane) prevKeyPath() string { return p.cfg.KeyPath + ".prev" }

// switchKeyDeferred makes next the signing key in the state and re-signs everything, and leaves
// the key file for after the save. The old key file stays as a .prev file until the new key file is
// in place. A crash between the save and the move is repaired at start by pickSigningKey.
func (p *Plane) switchKeyDeferred(t *txn, next ed25519.PrivateKey) error {
	old := t.key
	if err := WriteKey(p.prevKeyPath(), old); err != nil {
		return err
	}
	t.onFail = append(t.onFail, func() { _ = os.Remove(p.prevKeyPath()) })
	t.key = next
	if err := p.resignAll(fingerprint(next.Public().(ed25519.PublicKey)))(t); err != nil {
		return err
	}
	t.st.StagedKeySHA256 = ""
	t.after = append(t.after, func() {
		if err := WriteKey(p.cfg.KeyPath, next); err != nil {
			p.cfg.Log.Error("signing_key_write_failed", "error", err.Error())
			return
		}
		for _, path := range []string{p.nextKeyPath(), p.prevKeyPath()} {
			if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
				p.cfg.Log.Error("key_file_remove_failed", "error", err.Error())
			}
		}
	})
	return nil
}

// pickSigningKey chooses the signing key at start. A plane with no mgmt-keys set keeps the key
// file. Otherwise it takes the first of the key file, the staged key and the .prev file whose
// public key the held set contains, and prefers the one that the state names as current. It
// reports false when none matches. When it takes a key that is not in the key file, it puts that
// key in the key file and removes the staged and .prev files.
func (p *Plane) pickSigningKey(st *State, file ed25519.PrivateKey) (ed25519.PrivateKey, bool, error) {
	held, ok := st.heldKeyset(keyset.ClassMgmtKeys)
	if !ok {
		return file, true, nil
	}
	cands := []ed25519.PrivateKey{file}
	for _, path := range []string{p.nextKeyPath(), p.prevKeyPath()} {
		if k, err := loadKey(path); err == nil {
			cands = append(cands, k)
		}
	}
	var chosen ed25519.PrivateKey
	for _, k := range cands {
		pub := k.Public().(ed25519.PublicKey)
		if !setHasKey(held, pub) {
			continue
		}
		if fingerprint(pub) == st.KeySHA256 {
			chosen = k
			break
		}
		if chosen == nil {
			chosen = k
		}
	}
	if chosen == nil {
		return nil, false, nil
	}
	if !chosen.Equal(file) {
		if err := WriteKey(p.cfg.KeyPath, chosen); err != nil {
			return nil, false, err
		}
		p.cfg.Log.Warn("signing_key_file_repaired")
	}
	if st.StagedKeySHA256 != fingerprint(chosen.Public().(ed25519.PublicKey)) {
		if k, err := loadKey(p.nextKeyPath()); err == nil && k.Equal(chosen) {
			_ = os.Remove(p.nextKeyPath())
		}
	}
	_ = os.Remove(p.prevKeyPath())
	return chosen, true, nil
}
