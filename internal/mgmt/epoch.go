package mgmt

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// epochQuorum is the count of distinct recovery signatures that an epoch statement needs.
const epochQuorum = 3

// Epoch returns the held epoch statement and the proposal that waits for signatures.
func (p *Plane) Epoch() mgmtapi.EpochView { return epochViewOf(p.snap.Load().st) }

func epochViewOf(st *State) mgmtapi.EpochView {
	tr := st.trust()
	v := mgmtapi.EpochView{Epoch: tr.Epoch}
	if len(tr.Statement) > 0 {
		v.Statement = slices.Clone(json.RawMessage(tr.Statement))
	}
	if len(st.EpochPending) > 0 {
		v.Pending = slices.Clone(st.EpochPending)
		if body, sigs, err := record.Signatures(st.EpochPending, keyset.EpochPayloadType); err == nil && tr.Recovery != nil {
			v.Signed = countEpochSigners(*tr.Recovery, body, sigs)
		}
	}
	return v
}

// countEpochSigners counts the distinct held recovery keys with a valid signature over body.
func countEpochSigners(rec keyset.Held, body []byte, sigs []record.Signature) int {
	keys := keyset.RecoveryKeys(rec)
	seen := map[string]bool{}
	for _, s := range sigs {
		if k, ok := keys[s.KeyID]; ok && record.VerifySignature(keyset.EpochPayloadType, body, s, k) {
			seen[s.KeyID] = true
		}
	}
	return len(seen)
}

// epochFloor returns the highest epoch that the plane or a report names: the signed revision, the
// held statement, and each epoch that envd, the gateway and the cells reported in a revision, a
// version or a statement. A new statement must be above it.
func (p *Plane) epochFloor(st *State) uint64 {
	floor := max(st.Last.Epoch, st.trust().Epoch)
	p.rmu.Lock()
	defer p.rmu.Unlock()
	floor = max(floor, p.rep.applied.Epoch, p.rep.epoch, p.rep.keySets.Epoch)
	if b := p.rep.planeBundle; b != nil {
		floor = max(floor, b.Version.Epoch)
	}
	for name, c := range p.rt.cells {
		if p.cellCutOff(st, name) {
			continue
		}
		floor = max(floor, c.epoch, c.approvers.Epoch)
		if c.bundle != nil {
			floor = max(floor, c.bundle.Version.Epoch)
		}
		for _, v := range c.keysets {
			floor = max(floor, v.Epoch)
		}
	}
	return floor
}

// ProposeEpoch signs a statement for epoch n as mgmtd and holds it as the pending statement, in
// place of an earlier proposal. The epoch must be above every epoch that the plane holds or that
// a report names, else the refusal is epoch_unproven with detail lower. The proposal does not
// raise the epoch: three recovery keys sign it through SignEpoch. It runs while the plane is
// behind, because a quorum statement is the way out of that state.
func (p *Plane) ProposeEpoch(ctx context.Context, n uint64) (mgmtapi.EpochView, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.EpochView{}, err
	}
	if n == 0 {
		return mgmtapi.EpochView{}, refuse(mgmtapi.ReasonPayloadInvalid, "epoch")
	}
	err := p.commit(func(t *txn) error {
		t.exempt = true
		if err := p.reportsSeen(t.st); err != nil {
			return err
		}
		if _, ok := t.st.heldKeyset(keyset.ClassRecovery); !ok {
			return refuse(mgmtapi.ReasonKeysetInvalid, detailNoSet)
		}
		if n <= p.epochFloor(t.st) {
			return refuse(mgmtapi.ReasonEpochUnproven, keyset.DetailLower)
		}
		body, err := json.Marshal(keyset.Statement{Env: p.cfg.Intent.Env, Epoch: n, IssuedAt: t.now.UTC().Truncate(time.Second)})
		if err != nil {
			return err
		}
		env, err := record.SignEnvelopeAs(keyset.EpochPayloadType, approve.KeyIDMgmt, body, t.key)
		if err != nil {
			return err
		}
		t.st.EpochPending, t.dirty = env, true
		return nil
	})
	if err != nil {
		return mgmtapi.EpochView{}, err
	}
	return p.Epoch(), nil
}

// SignEpoch merges the signature sig of the recovery key id over the pending statement. The
// signature of mgmtd leaves with the first recovery signature, so that three recovery signatures
// fit in the four slots of an envelope. At three valid signatures the plane adopts the statement,
// signs every record, operation and step at the first revision of the new epoch, and merges the
// revocations that envd holds. With fewer the plane keeps the signature and answers the view
// together with the refusal quorum. A signature that no held recovery key verifies is refused.
func (p *Plane) SignEpoch(ctx context.Context, id string, sig []byte) (mgmtapi.EpochView, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.EpochView{}, err
	}
	if len(sig) != ed25519.SignatureSize {
		return mgmtapi.EpochView{}, refuse(mgmtapi.ReasonPayloadInvalid, "signature")
	}
	var adopted *keyset.Statement
	var merged []string
	signed := 0
	err := p.commit(func(t *txn) error {
		t.exempt = true
		adopted, merged = nil, nil
		rec, ok := t.st.heldKeyset(keyset.ClassRecovery)
		if !ok {
			return refuse(mgmtapi.ReasonKeysetInvalid, detailNoSet)
		}
		if len(t.st.EpochPending) == 0 {
			return refuse(mgmtapi.ReasonKeysetInvalid, detailNoPendingSet)
		}
		body, sigs, err := record.Signatures(t.st.EpochPending, keyset.EpochPayloadType)
		if err != nil {
			return refuse(mgmtapi.ReasonEpochUnproven, keyset.DetailDecode)
		}
		s := record.Signature{KeyID: id, Sig: sig}
		key, ok := keyset.RecoveryKeys(rec)[id]
		if !ok || !record.VerifySignature(keyset.EpochPayloadType, body, s, key) {
			return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
		}
		env, err := mergeEpochSignature(body, sigs, s)
		if err != nil {
			return refuse(mgmtapi.ReasonTooManyApprovals, "")
		}
		st, err := keyset.ParseStatement(env, p.cfg.Intent.Env, rec)
		switch {
		case err == nil:
			if err := p.reportsSeen(t.st); err != nil {
				return err
			}
			if st.Epoch <= p.epochFloor(t.st) {
				return refuse(mgmtapi.ReasonEpochUnproven, keyset.DetailLower)
			}
		case keyset.Detail(err) == keyset.DetailQuorum:
			signed = countEpochSigners(rec, body, mergedSignatures(env))
			if !slices.Equal(env, t.st.EpochPending) {
				t.st.EpochPending, t.dirty = env, true
			}
			return nil
		default:
			return refuse(mgmtapi.ReasonEpochUnproven, keyset.Detail(err))
		}
		t.st.Epoch, t.st.EpochPending, t.st.Served = env, nil, 0
		t.ksReady = false
		if err := t.revise(); err != nil {
			return err
		}
		merged = t.mergeRevoked()
		adopted = &st
		return t.signEverything()
	})
	if err != nil {
		return mgmtapi.EpochView{}, err
	}
	view := p.Epoch()
	if adopted != nil {
		p.cfg.Log.Warn("epoch_adopted", "epoch", adopted.Epoch)
		for _, cell := range merged {
			p.cfg.Log.Warn("revocation_merged", "cell", cell, "epoch", adopted.Epoch)
		}
		return view, nil
	}
	if signed < epochQuorum {
		return view, refuse(mgmtapi.ReasonQuorum, "")
	}
	return view, nil
}

// mergedSignatures returns the signatures of an epoch envelope that the plane built itself.
func mergedSignatures(env []byte) []record.Signature {
	_, sigs, _ := record.Signatures(env, keyset.EpochPayloadType)
	return sigs
}

// mergeEpochSignature adds s to the signatures of a pending statement and drops the signature of
// mgmtd. A repeated key ID changes nothing.
func mergeEpochSignature(body []byte, sigs []record.Signature, s record.Signature) ([]byte, error) {
	var out []record.Signature
	for _, g := range sigs {
		if g.KeyID != approve.KeyIDMgmt {
			out = append(out, g)
		}
	}
	if !slices.ContainsFunc(out, func(g record.Signature) bool { return g.KeyID == s.KeyID }) {
		out = append(out, s)
	}
	return record.Assemble(keyset.EpochPayloadType, body, out)
}

// mergeRevoked revokes each cell of the intent that the last report of envd holds revoked and that
// the plane holds unrevoked, in the revision of the transaction. A cell that the state does not
// hold gets the event only: its next bind comes back revoked. It returns the cells. The caller
// signs every record afterwards.
func (t *txn) mergeRevoked() []string {
	t.p.rmu.Lock()
	revoked := slices.Clone(t.p.rep.revoked)
	t.p.rmu.Unlock()
	var out []string
	for _, name := range slices.Sorted(slices.Values(revoked)) {
		cs := t.st.Cells[name]
		_, listed := t.p.catalog[name]
		if slices.Contains(out, name) || cs != nil && cs.Revoked || cs == nil && !listed {
			continue
		}
		if cs != nil {
			cs.Revoked = true
		}
		t.st.LastRevocation = t.rev
		t.st.Revocations = append(t.st.Revocations, mgmtapi.RevocationEvent{
			Cell: name, Revision: t.rev, Kind: mgmtapi.RevocationRevoke, Source: mgmtapi.RevocationSourceAdmin, At: t.now,
		})
		out = append(out, name)
	}
	return out
}

// ServeEpoch signs every record and the spec at the first revision of the epoch of statement, and
// carries the statement as the proof. It checks no signature. The plane serves that bundle in
// place of the newest revision and holds nothing of it: the signed revision, the records, the
// operations, the steps, the statement and every mark stay as they were, and the next signed
// revision ends the served bundle. It models a compromised plane, and a reader must refuse it. The epoch must
// be above the signed epoch, else the refusal is epoch_unproven with detail lower. It runs while
// the plane is behind.
func (p *Plane) ServeEpoch(ctx context.Context, statement []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if len(statement) > keyset.MaxStatementEnvelopeBytes {
		return refuse(mgmtapi.ReasonPayloadInvalid, "statement")
	}
	body, _, err := record.Signatures(statement, keyset.EpochPayloadType)
	if err != nil {
		return refuse(mgmtapi.ReasonPayloadInvalid, "statement")
	}
	var st keyset.Statement
	if err := record.DecodeStrict(body, &st); err != nil || st.Epoch == 0 {
		return refuse(mgmtapi.ReasonPayloadInvalid, "statement")
	}
	err = p.commit(func(t *txn) error {
		t.exempt = true
		if st.Epoch <= t.st.Last.Epoch {
			return refuse(mgmtapi.ReasonEpochUnproven, keyset.DetailLower)
		}
		orig := t.st.clone()
		t.st.Served, t.forceEpoch = 0, st.Epoch
		t.proof, t.ksReady = slices.Clone(statement), false
		if err := t.revise(); err != nil {
			return err
		}
		if err := t.signEverything(); err != nil {
			return err
		}
		// The bundle that the seal signs is served, and the held state stays as it was.
		t.divert = func() {
			forced := *t.st.latest()
			orig.EpochForced = &forced
			t.st = orig
		}
		return nil
	})
	if err != nil {
		return err
	}
	p.cfg.Log.Warn("epoch_served", "epoch", st.Epoch)
	return nil
}
