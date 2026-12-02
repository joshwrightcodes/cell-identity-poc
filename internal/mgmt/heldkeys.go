package mgmt

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// heldKeysTTL is how long a held key set waits for an approver. After it the entry is gone, and the
// next key check fetches the keys again and holds them again when they still differ.
const heldKeysTTL = time.Hour

// Details of a refusal of ApproveKeys.
const (
	detailNotHeld       = "not_held"
	detailDigestChanged = "digest_changed"
	detailNoChange      = "no_change"
	detailIssuerChanged = "issuer_changed"
	detailKeysInvalid   = "keys_invalid"
)

// HeldKeysState is the cluster key set that a key check held for one cell. JWKSSHA256 is the digest
// of the full fresh set, Added the time of the hold, FetchedAt the time of the fetch, and Kids the
// key IDs that the set adds to the record.
type HeldKeysState struct {
	JWKSSHA256 string    `json:"jwksSHA256"`
	Added      time.Time `json:"added"`
	FetchedAt  time.Time `json:"fetchedAt"`
	Kids       []string  `json:"kids"`
}

func (h *HeldKeysState) expired(now time.Time) bool { return now.Sub(h.FetchedAt) >= heldKeysTTL }

func jwksDigest(jwks json.RawMessage) string {
	sum := sha256.Sum256(jwks)
	return hex.EncodeToString(sum[:])
}

// addedKids returns the key IDs of the keys in fresh that old does not hold, in key order.
func addedKids(old, fresh []keyInfo) []string {
	have := map[string]bool{}
	for _, k := range old {
		have[k.id] = true
	}
	kids := []string{}
	for _, k := range fresh {
		if !have[k.id] {
			kids = append(kids, k.kid)
		}
	}
	return kids
}

// holdKeys keeps the fresh set of a cell for an approver. An entry with the same digest that has not
// expired stays as it is, so a repeated check does not extend the hold.
func (t *txn) holdKeys(cell string, old, fresh []keyInfo, jwks json.RawMessage, fetchedAt time.Time) {
	sum := jwksDigest(jwks)
	if cur := t.st.HeldKeys[cell]; cur != nil && cur.JWKSSHA256 == sum && !cur.expired(t.now) {
		return
	}
	if t.st.HeldKeys == nil {
		t.st.HeldKeys = map[string]*HeldKeysState{}
	}
	t.st.HeldKeys[cell] = &HeldKeysState{JWKSSHA256: sum, Added: t.now, FetchedAt: fetchedAt, Kids: addedKids(old, fresh)}
	t.dirty = true
}

// dropHeld removes the held keys of a cell.
func (t *txn) dropHeld(cell string) {
	if _, ok := t.st.HeldKeys[cell]; ok {
		delete(t.st.HeldKeys, cell)
		if len(t.st.HeldKeys) == 0 {
			t.st.HeldKeys = nil
		}
		t.dirty = true
	}
}

// keyChange returns the statement that an approver signs for a cell.
func (p *Plane) keyChange(cell string, cs *CellState, h *HeldKeysState) approve.KeyChange {
	return approve.KeyChange{
		Env: p.cfg.Intent.Env, Cell: cell, Record: approve.KeyChangeRecord{Epoch: cs.Record.Epoch, Counter: cs.Record.Counter},
		JWKSSHA256: h.JWKSSHA256, Added: h.Kids, HeldAt: h.Added.UTC().Format(time.RFC3339Nano),
	}
}

// checkApproval checks, in this order, the hold, the held directory, the role of the approver and
// the signature over the statement of the hold. It reads st and changes nothing.
func (p *Plane) checkApproval(st *State, cell, id string, sig []byte, now time.Time) error {
	cs, h := st.Cells[cell], st.HeldKeys[cell]
	if cs == nil {
		return refuse(mgmtapi.ReasonNotBound, "")
	}
	if h == nil || h.expired(now) {
		return refuse(mgmtapi.ReasonConflict, detailNotHeld)
	}
	if st.Approvers == nil {
		return refuse(mgmtapi.ReasonApproversInvalid, detailNoDirectory)
	}
	dir, _, err := approve.ParseDirectory(st.Approvers.Envelope)
	if err != nil {
		return invalidDirectory(err)
	}
	i := slices.IndexFunc(dir.Directory.Approvers, func(a approve.Approver) bool { return a.ID == id })
	if i < 0 {
		return refuse(mgmtapi.ReasonApprovalMissing, approve.DetailUnknown)
	}
	a := dir.Directory.Approvers[i]
	if !slices.Contains(a.Roles, approve.RolePlatform) {
		return refuse(mgmtapi.ReasonApprovalMissing, approve.DetailRole)
	}
	body, err := p.keyChange(cell, cs, h).Marshal()
	if err != nil {
		return err
	}
	if !record.VerifySignature(approve.KeyChangePayloadType, body, record.Signature{KeyID: id, Sig: sig}, a.PublicKey) {
		return refuse(mgmtapi.ReasonApprovalMissing, approve.DetailSignature)
	}
	return nil
}

// HeldKeys lists the cluster keys that wait for an approver, by cell. A held set older than one hour
// is not listed.
func (p *Plane) HeldKeys() []mgmtapi.HeldKeysView {
	st := p.snap.Load().st
	now := p.cfg.Now()
	out := []mgmtapi.HeldKeysView{}
	for _, cell := range sortedKeys(st.HeldKeys) {
		h, cs := st.HeldKeys[cell], st.Cells[cell]
		if cs == nil || h.expired(now) {
			continue
		}
		stmt, err := p.keyChange(cell, cs, h).Marshal()
		if err != nil {
			continue
		}
		out = append(out, mgmtapi.HeldKeysView{Cell: cell, JWKSSHA256: h.JWKSSHA256, Added: h.Added, FetchedAt: h.FetchedAt, Statement: stmt})
	}
	return out
}

// ApproveKeys releases the held cluster keys of a cell. sig is the signature of the approver id over
// the key-change statement of HeldKeys. The approver must hold the role platform in the held
// directory. The plane fetches the keys again and refuses unless the fresh set still has the held
// digest. It then updates the record as a key check does.
func (p *Plane) ApproveKeys(ctx context.Context, cell, id string, sig []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !approve.IsApproverKeyID(id) || len(id) > 64 {
		return refuse(mgmtapi.ReasonApprovalMissing, approve.DetailUnknown)
	}
	if len(sig) != ed25519.SignatureSize {
		return refuse(mgmtapi.ReasonPayloadInvalid, "signature")
	}
	if _, ok := p.cellIn(p.snap.Load().st, cell); !ok {
		return refuse(mgmtapi.ReasonCellUnknown, "")
	}
	if err := p.guardNow(); err != nil {
		return err
	}
	if err := p.checkApproval(p.snap.Load().st, cell, id, sig, p.cfg.Now()); err != nil {
		return err
	}
	keys, at, _, ferr := p.cachedKeys(ctx, cell, fetchFresh)
	if ferr != nil {
		return ferr
	}
	err := p.commit(func(t *txn) error {
		if err := t.guard(); err != nil {
			return err
		}
		if _, ok := p.cellIn(t.st, cell); !ok {
			return refuse(mgmtapi.ReasonCellUnknown, "")
		}
		if err := p.checkApproval(t.st, cell, id, sig, t.now); err != nil {
			return err
		}
		cs, h := t.st.Cells[cell], t.st.HeldKeys[cell]
		if keys.Issuer != cs.Issuer {
			return refuse(mgmtapi.ReasonIssuerUntrusted, detailIssuerChanged)
		}
		old, fresh := parseKeys(cs.JWKS), parseKeys(keys.JWKS)
		d := diffKeys(old, fresh)
		jwks, err := encodeKeys(fresh)
		switch {
		case err != nil || len(fresh) == 0 || len(fresh) > maxKeys || d.common == 0:
			return refuse(mgmtapi.ReasonKeysUntrusted, detailKeysInvalid)
		case jwksDigest(jwks) != h.JWKSSHA256:
			return refuse(mgmtapi.ReasonConflict, detailDigestChanged)
		case d.added == 0 && d.removed == 0:
			return refuse(mgmtapi.ReasonConflict, detailNoChange)
		}
		if err := t.revise(); err != nil {
			return err
		}
		cs.JWKS, cs.KeysUpdatedAt = jwks, t.now
		cs.CheckedAt, cs.LastCheck = at, string(CheckKeysUpdated)
		if err := t.signCell(cell); err != nil {
			return err
		}
		t.dropHeld(cell)
		return nil
	})
	if err != nil {
		return err
	}
	p.checkResults.Add(ctx, 1, metric.WithAttributes(attribute.String("result", string(CheckKeysUpdated)), attribute.String("via", "approve")))
	p.cfg.Log.InfoContext(ctx, "keys_approved", "cell", cell, "approver", id)
	return nil
}
