package mgmt

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"

	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// needApprovals is the count of distinct approvers of the held directory that adopt a proposal.
// needRecovery is the count of distinct held recovery keys that adopt it alone.
const (
	needApprovals = 2
	needRecovery  = 3
)

// Details of an approvers_invalid refusal that no directory rule produces.
const (
	detailNoDirectory = "no_directory"
	detailNoPending   = "no_pending"
	detailUnknown     = "unknown_approver"
	detailPayload     = "payload"
	detailForced      = "forced"
	detailSignature   = "signature"
)

// directoryChainLen is the most directory envelopes that a record carries. A cell that is further
// behind takes a new pin from a render.
const directoryChainLen = approve.MaxChain

// chainField returns the value of the record field approvers for a chain: a JSON array of directory
// envelopes, oldest first. An empty chain gives nil, so that the field is absent.
func chainField(chain []json.RawMessage) json.RawMessage {
	if len(chain) == 0 {
		return nil
	}
	b, err := json.Marshal(chain)
	if err != nil {
		return nil
	}
	return b
}

// nextChain returns the chain after the adoption of h. The genesis starts an empty chain. A
// directory extends the chain of the held directory only when it is the next version and its
// previousSHA256 is the digest of the held payload, and only while no forced change stands. Any
// other directory starts a chain of its own. The chain keeps the newest directoryChainLen envelopes.
func nextChain(prev *ApproverState, h approve.Held) []json.RawMessage {
	v := h.Directory.Version
	if v == (approve.Version{Epoch: 1, Counter: 1}) {
		return nil
	}
	var chain []json.RawMessage
	if prev != nil && prev.Prior == nil && prev.Version.Epoch == v.Epoch && prev.Version.Counter+1 == v.Counter {
		if ph, _, err := approve.ParseDirectory(prev.Envelope); err == nil && ph.PayloadSHA256 == h.Directory.PreviousSHA256 {
			chain = slices.Clone(prev.Chain)
		}
	}
	chain = append(chain, slices.Clone(h.Envelope))
	if n := len(chain); n > directoryChainLen {
		chain = chain[n-directoryChainLen:]
	}
	return chain
}

// resignDirectory replaces the signature of mgmtd on a directory envelope with one of key and keeps
// every signature that has another keyid. An envelope with no signature of mgmtd stays as it is.
func resignDirectory(envelope json.RawMessage, key ed25519.PrivateKey) (json.RawMessage, error) {
	body, sigs, err := record.Signatures(envelope, approve.DirectoryPayloadType)
	if err != nil {
		return nil, err
	}
	if !slices.ContainsFunc(sigs, func(s record.Signature) bool { return s.KeyID == approve.KeyIDMgmt }) {
		return envelope, nil
	}
	out, err := record.SignEnvelopeAs(approve.DirectoryPayloadType, approve.KeyIDMgmt, body, key)
	if err != nil {
		return nil, err
	}
	for _, s := range sigs {
		if s.KeyID == approve.KeyIDMgmt {
			continue
		}
		if out, err = record.AppendSignature(out, approve.DirectoryPayloadType, s); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// resignState returns a copy of a with the signature of key on the envelope, every chain link and
// the prior directory, and with no pending proposal.
func resignState(a *ApproverState, key ed25519.PrivateKey) (*ApproverState, error) {
	c := *a
	c.Pending = nil
	var err error
	if c.Envelope, err = resignDirectory(a.Envelope, key); err != nil {
		return nil, err
	}
	c.Chain = make([]json.RawMessage, len(a.Chain))
	for i, l := range a.Chain {
		if c.Chain[i], err = resignDirectory(l, key); err != nil {
			return nil, err
		}
	}
	if len(c.Chain) == 0 {
		c.Chain = nil
	}
	if a.Prior != nil {
		if c.Prior, err = resignState(a.Prior, key); err != nil {
			return nil, err
		}
	}
	return &c, nil
}

// operationKey refuses a directory that lists the signing key of the plane or the staged key as
// an approver key, because the plane alone could then sign as that approver.
func (t *txn) operationKey(d approve.Directory) error {
	for _, a := range d.Approvers {
		if fp := fingerprint(a.PublicKey); fp == t.st.KeySHA256 || t.st.StagedKeySHA256 != "" && fp == t.st.StagedKeySHA256 {
			return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailSigners)
		}
	}
	return nil
}

// chain returns the chain of the held directory, or nil when the plane holds none.
func (t *txn) chain() []json.RawMessage {
	if a := t.st.Approvers; a != nil {
		return a.Chain
	}
	return nil
}

func invalidDirectory(err error) error {
	return refuse(mgmtapi.ReasonApproversInvalid, approve.RefusalDetail(err))
}

// adoptDirectory makes h the held directory and signs every record in one new revision. A forced
// directory keeps the chain of the held one and saves the held directory, so that a restore can
// put it back.
func (t *txn) adoptDirectory(h approve.Held, forced bool) error {
	if err := t.revise(); err != nil {
		return err
	}
	if env, err := t.withMgmtSignature(h.Envelope); err == nil {
		h.Envelope = env
	} else {
		return err
	}
	st := &ApproverState{Envelope: slices.Clone(h.Envelope), Version: h.Directory.Version, AdoptedAt: t.now}
	switch prev := t.st.Approvers; {
	case forced && prev != nil:
		st.Prior = prev.Prior
		if st.Prior == nil {
			saved := *prev
			saved.Pending = nil
			st.Prior = &saved
		}
		// While a force stands, records carry the chain of the prior directory and the forced
		// envelope, so that each cell sees the forced directory and refuses it.
		st.Chain = append(slices.Clone(st.Prior.Chain), slices.Clone(h.Envelope))
		if n := len(st.Chain); n > directoryChainLen {
			st.Chain = st.Chain[n-directoryChainLen:]
		}
	case forced:
		st.Chain = nextChain(nil, h)
	default:
		st.Chain = nextChain(prev, h)
	}
	t.st.Approvers = st
	return t.signAllCells()
}

// detailNoSlot is the detail of a refusal when a directory has no free signature slot for mgmtd.
const detailNoSlot = "no_signature_slot"

// withMgmtSignature makes sure that a directory envelope carries one signature of mgmtd that
// verifies under the signing key or the staged key. It drops a signature of mgmtd that verifies
// under neither, for example one of a key that a reset replaced, and signs again with the signing
// key. It keeps every other signature. It refuses when the approver signatures leave no slot.
func (t *txn) withMgmtSignature(envelope []byte) ([]byte, error) {
	body, sigs, err := record.Signatures(envelope, approve.DirectoryPayloadType)
	if err != nil {
		return nil, invalidDirectory(err)
	}
	pubs := []ed25519.PublicKey{t.key.Public().(ed25519.PublicKey)}
	if staged, ok := t.p.stagedKey(t.st); ok {
		pubs = append(pubs, staged.Public().(ed25519.PublicKey))
	}
	var others []record.Signature
	valid, dropped := false, false
	for _, s := range sigs {
		switch {
		case s.KeyID != approve.KeyIDMgmt:
			others = append(others, s)
		case !valid && slices.ContainsFunc(pubs, func(k ed25519.PublicKey) bool {
			return record.VerifySignature(approve.DirectoryPayloadType, body, s, k)
		}):
			valid = true
		default:
			dropped = true
		}
	}
	if valid && !dropped {
		return envelope, nil
	}
	if len(others) >= record.MaxSignatures {
		return nil, refuse(mgmtapi.ReasonApproversInvalid, detailNoSlot)
	}
	out, err := record.SignEnvelopeAs(approve.DirectoryPayloadType, approve.KeyIDMgmt, body, t.key)
	if err != nil {
		return nil, err
	}
	for _, s := range others {
		if out, err = record.AppendSignature(out, approve.DirectoryPayloadType, s); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// undoForce puts the directory before the forced change back, with its chain.
func (t *txn) undoForce() error {
	if err := t.revise(); err != nil {
		return err
	}
	prior := *t.st.Approvers.Prior
	prior.Pending, prior.Prior, prior.AdoptedAt = nil, nil, t.now
	t.st.Approvers = &prior
	return t.signAllCells()
}

func (t *txn) signAllCells() error {
	for _, name := range sortedKeys(t.st.Cells) {
		if err := t.signCell(name); err != nil {
			return err
		}
	}
	return nil
}

// held parses the held directory of the transaction. It refuses with no_directory when none exists.
func (t *txn) held() (approve.Held, error) {
	if t.st.Approvers == nil {
		return approve.Held{}, refuse(mgmtapi.ReasonApproversInvalid, detailNoDirectory)
	}
	h, _, err := approve.ParseDirectory(t.st.Approvers.Envelope)
	if err != nil {
		return approve.Held{}, invalidDirectory(err)
	}
	return h, nil
}

// The ways that the plane adopts a directory, for the log.
const (
	viaApproval = "approved"
	viaForce    = "forced"
	viaRestore  = "restored"
)

func (p *Plane) adopted(h approve.Held, via string) {
	p.cfg.Log.Info("approvers_adopted", "epoch", h.Directory.Version.Epoch, "counter", h.Directory.Version.Counter,
		"forced", via == viaForce, "restored", via == viaRestore)
	p.notifyApprovers()
}

// notifyApprovers hands the held directory envelope to Config.OnApprovers. It reads the current
// snapshot, so a callback that runs late still publishes the newest directory. It runs outside
// the commit mutex, and never for a plane that holds no directory.
func (p *Plane) notifyApprovers() {
	if p.cfg.OnApprovers == nil || !p.ready.Load() {
		return
	}
	p.cbmu.Lock()
	defer p.cbmu.Unlock()
	if a := p.snap.Load().st.Approvers; a != nil {
		p.cfg.OnApprovers(slices.Clone(pinEnvelope(a)))
	}
}

// pinEnvelope returns the directory that the render pins for new cells: the last approved
// directory, which is the one before the forced change while a force stands.
func pinEnvelope(a *ApproverState) json.RawMessage {
	if a.Prior != nil {
		return a.Prior.Envelope
	}
	return a.Envelope
}

// Approvers returns the held directory, and false while the plane holds none.
func (p *Plane) Approvers() (mgmtapi.ApproversView, bool) {
	a := p.snap.Load().st.Approvers
	if a == nil {
		return mgmtapi.ApproversView{}, false
	}
	h, _, err := approve.ParseDirectory(a.Envelope)
	if err != nil {
		return mgmtapi.ApproversView{}, false
	}
	view := mgmtapi.ApproversView{Version: a.Version, Envelope: slices.Clone(a.Envelope), Approvers: []mgmtapi.ApproverView{}}
	for _, ap := range h.Directory.Approvers {
		view.Approvers = append(view.Approvers, mgmtapi.ApproverView{ID: ap.ID, Roles: slices.Clone(ap.Roles), PublicKey: slices.Clone(ap.PublicKey)})
	}
	if len(a.Pending) > 0 {
		view.Pending = slices.Clone(a.Pending)
	}
	return view, true
}

// InitApprovers adopts a genesis directory that every listed approver signed. It refuses with
// approvers_exist while the plane holds a directory.
func (p *Plane) InitApprovers(ctx context.Context, envelope []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p.snap.Load().st.Approvers != nil {
		return refuse(mgmtapi.ReasonApproversExist, "")
	}
	h, err := approve.VerifyGenesis(envelope, p.cfg.Intent.Env)
	if err != nil {
		return invalidDirectory(err)
	}
	if err := p.commit(func(t *txn) error {
		if t.st.Approvers != nil {
			return refuse(mgmtapi.ReasonApproversExist, "")
		}
		if err := t.operationKey(h.Directory); err != nil {
			return err
		}
		return t.adoptDirectory(h, false)
	}); err != nil {
		return err
	}
	p.adopted(h, viaApproval)
	return nil
}

// ProposeApprovers signs next with the key of the plane as mgmtd and holds it as the pending
// directory, in place of an earlier proposal. Approvals then arrive through ApproveDirectory. With
// force the plane adopts next at once, with no approval and no check of the version chain, which
// models a compromised plane: a cell refuses such a directory.
func (p *Plane) ProposeApprovers(ctx context.Context, next approve.Directory, force bool) (mgmtapi.ApproversView, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.ApproversView{}, err
	}
	var adopted *approve.Held
	via := viaApproval
	err := p.commit(func(t *txn) error {
		if err := t.guard(); err != nil {
			return err
		}
		cur, err := t.held()
		if err != nil {
			return err
		}
		if t.st.Approvers.Prior != nil {
			return refuse(mgmtapi.ReasonApproversInvalid, detailForced)
		}
		if next.Env != p.cfg.Intent.Env {
			return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailEnv)
		}
		env, err := approve.SignDirectory(next, approve.KeyIDMgmt, t.key)
		if err != nil {
			return invalidDirectory(err)
		}
		h, _, err := approve.ParseDirectory(env)
		if err != nil {
			return invalidDirectory(err)
		}
		if err := t.operationKey(next); err != nil {
			return err
		}
		if force {
			adopted, via = &h, viaForce
			return t.adoptDirectory(h, true)
		}
		cv := cur.Directory.Version
		if next.Version.Epoch != cv.Epoch || next.Version.Counter != cv.Counter+1 {
			return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailVersion)
		}
		if next.PreviousSHA256 != cur.PayloadSHA256 {
			return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailPrevious)
		}
		a := *t.st.Approvers
		a.Pending = env
		t.st.Approvers = &a
		t.dirty = true
		return nil
	})
	if err != nil {
		return mgmtapi.ApproversView{}, err
	}
	if adopted != nil {
		p.adopted(*adopted, via)
	}
	view, _ := p.Approvers()
	return view, nil
}

// ApproveDirectory merges the signature that approver id made over the pending directory. The
// envelope carries the pending payload with that signature. The plane adopts the directory once
// two distinct approvers of the held directory signed it and approve.Adopt passes with the key of
// the plane. A repeated approval changes nothing.
func (p *Plane) ApproveDirectory(ctx context.Context, id string, envelope []byte) (mgmtapi.ApproversView, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.ApproversView{}, err
	}
	body, sigs, err := record.Signatures(envelope, approve.DirectoryPayloadType)
	if err != nil {
		return mgmtapi.ApproversView{}, refuse(mgmtapi.ReasonApproversInvalid, approve.DetailDecode)
	}
	var adopted *approve.Held
	err = p.commit(func(t *txn) error {
		cur, err := t.held()
		if err != nil {
			return err
		}
		tr := t.st.trust()
		pub, ok := directorySigner(cur.Directory, tr, id)
		if !ok {
			return refuse(mgmtapi.ReasonApproversInvalid, detailUnknown)
		}
		pending := t.st.Approvers.Pending
		if len(pending) == 0 {
			return refuse(mgmtapi.ReasonApproversInvalid, detailNoPending)
		}
		pbody, psigs, err := record.Signatures(pending, approve.DirectoryPayloadType)
		if err != nil {
			return invalidDirectory(err)
		}
		if !bytes.Equal(body, pbody) {
			return refuse(mgmtapi.ReasonApproversInvalid, detailPayload)
		}
		i := slices.IndexFunc(sigs, func(s record.Signature) bool { return s.KeyID == id })
		if i < 0 || !record.VerifySignature(approve.DirectoryPayloadType, body, sigs[i], pub) {
			return refuse(mgmtapi.ReasonApproversInvalid, detailSignature)
		}
		merged := pending
		if !slices.ContainsFunc(psigs, func(s record.Signature) bool { return s.KeyID == id }) {
			if merged, err = record.AppendSignature(pending, approve.DirectoryPayloadType, sigs[i]); err != nil {
				return refuse(mgmtapi.ReasonTooManyApprovals, "")
			}
		}
		_, msigs, err := record.Signatures(merged, approve.DirectoryPayloadType)
		if err != nil {
			return invalidDirectory(err)
		}
		if countApprovers(cur.Directory, body, msigs) < needApprovals && countRecovery(tr, body, msigs) < needRecovery {
			if !bytes.Equal(merged, pending) {
				a := *t.st.Approvers
				a.Pending = merged
				t.st.Approvers = &a
				t.dirty = true
			}
			return nil
		}
		h, changed, err := approve.Adopt(&cur, merged, p.cfg.Intent.Env, t.st.signers(t.key))
		if err != nil {
			return invalidDirectory(err)
		}
		if !changed {
			return nil
		}
		adopted = &h
		return t.adoptDirectory(h, false)
	})
	if err != nil {
		return mgmtapi.ApproversView{}, err
	}
	if adopted != nil {
		p.adopted(*adopted, viaApproval)
	}
	view, _ := p.Approvers()
	return view, nil
}

// directorySigner returns the key that may sign a directory change under id: an approver of the
// held directory, or a key of the held recovery set under its recovery-<n> ID.
func directorySigner(dir approve.Directory, tr keyset.Trust, id string) (ed25519.PublicKey, bool) {
	if !approve.IsApproverKeyID(id) {
		if tr.Recovery == nil || !strings.HasPrefix(id, approve.KeyIDRecoveryPrefix) {
			return nil, false
		}
		k, ok := keyset.RecoveryKeys(*tr.Recovery)[id]
		return k, ok
	}
	i := slices.IndexFunc(dir.Approvers, func(a approve.Approver) bool { return a.ID == id })
	if i < 0 {
		return nil, false
	}
	return dir.Approvers[i].PublicKey, true
}

// countRecovery counts the distinct held recovery keys with a valid signature over body.
func countRecovery(tr keyset.Trust, body []byte, sigs []record.Signature) int {
	if tr.Recovery == nil {
		return 0
	}
	keys := keyset.RecoveryKeys(*tr.Recovery)
	seen := map[string]bool{}
	for _, s := range sigs {
		if k, ok := keys[s.KeyID]; ok && record.VerifySignature(approve.DirectoryPayloadType, body, s, k) {
			seen[s.KeyID] = true
		}
	}
	return len(seen)
}

// countApprovers counts the distinct approvers of dir with a valid signature over body.
func countApprovers(dir approve.Directory, body []byte, sigs []record.Signature) int {
	var seen []string
	for _, s := range sigs {
		if s.KeyID == approve.KeyIDMgmt || slices.Contains(seen, s.KeyID) {
			continue
		}
		i := slices.IndexFunc(dir.Approvers, func(a approve.Approver) bool { return a.ID == s.KeyID })
		if i >= 0 && record.VerifySignature(approve.DirectoryPayloadType, body, s, dir.Approvers[i].PublicKey) {
			seen = append(seen, s.KeyID)
		}
	}
	return len(seen)
}

// RestoreApprovers adopts a well-formed directory at or above the held version, or any well-formed
// directory while the plane holds none. It checks no signature, because the admin socket is the
// authority here, and cells check the directory themselves. The same payload as the held one
// changes nothing, except that it drops a pending proposal.
func (p *Plane) RestoreApprovers(ctx context.Context, envelope []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	h, _, err := approve.ParseDirectory(envelope)
	if err != nil {
		return invalidDirectory(err)
	}
	if h.Directory.Env != p.cfg.Intent.Env {
		return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailEnv)
	}
	changed := false
	err = p.commit(func(t *txn) error {
		t.exempt = true
		if err := t.operationKey(h.Directory); err != nil {
			return err
		}
		if a := t.st.Approvers; a != nil {
			cur, err := t.held()
			if err != nil {
				return err
			}
			if a.Prior != nil {
				if ph, _, err := approve.ParseDirectory(a.Prior.Envelope); err == nil && ph.PayloadSHA256 == h.PayloadSHA256 {
					changed = true
					return t.undoForce()
				}
			}
			switch c := h.Directory.Version.Compare(cur.Directory.Version); {
			case c < 0:
				return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailVersion)
			case c == 0 && h.PayloadSHA256 != cur.PayloadSHA256:
				return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailConflict)
			case c == 0:
				// The same directory again drops a pending proposal, which an interrupted change leaves behind.
				if a.Pending != nil {
					dropped := *a
					dropped.Pending = nil
					t.st.Approvers = &dropped
					t.dirty = true
				}
				return nil
			}
		}
		changed = true
		return t.adoptDirectory(h, false)
	})
	if err != nil {
		return err
	}
	if changed {
		p.adopted(h, viaRestore)
	}
	return nil
}

// observeApprovers reports the counter of the held directory, and 0 while the plane holds none.
func (p *Plane) observeApprovers(_ context.Context, o metric.Int64Observer) error {
	var n int64
	if a := p.snap.Load().st.Approvers; a != nil {
		n = int64(a.Version.Counter)
	}
	o.Observe(n)
	return nil
}
