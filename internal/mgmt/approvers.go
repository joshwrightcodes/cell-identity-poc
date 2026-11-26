package mgmt

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"

	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// needApprovals is the count of distinct approvers of the held directory that adopt a proposal.
const needApprovals = 2

// Details of an approvers_invalid refusal that no directory rule produces.
const (
	detailNoDirectory = "no_directory"
	detailNoPending   = "no_pending"
	detailUnknown     = "unknown_approver"
	detailPayload     = "payload"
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

// nextChain returns the chain after the adoption of h. The genesis starts an empty chain, a
// directory that follows the held one extends its chain, and any other directory starts a chain of
// its own. The chain keeps the newest directoryChainLen envelopes.
func nextChain(prev *ApproverState, h approve.Held) []json.RawMessage {
	v := h.Directory.Version
	if v == (approve.Version{Epoch: 1, Counter: 1}) {
		return nil
	}
	var chain []json.RawMessage
	if prev != nil && prev.Version.Epoch == v.Epoch && prev.Version.Counter+1 == v.Counter {
		chain = slices.Clone(prev.Chain)
	}
	chain = append(chain, slices.Clone(h.Envelope))
	if n := len(chain); n > directoryChainLen {
		chain = chain[n-directoryChainLen:]
	}
	return chain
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

// adoptDirectory makes h the held directory and signs every record in one new revision.
func (t *txn) adoptDirectory(h approve.Held) error {
	if err := t.revise(); err != nil {
		return err
	}
	t.st.Approvers = &ApproverState{Envelope: slices.Clone(h.Envelope), Version: h.Directory.Version, Chain: nextChain(t.st.Approvers, h)}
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

func (p *Plane) adopted(h approve.Held) {
	p.cfg.Log.Info("approvers_adopted", "epoch", h.Directory.Version.Epoch, "counter", h.Directory.Version.Counter)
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
		p.cfg.OnApprovers(slices.Clone(a.Envelope))
	}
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
		return t.adoptDirectory(h)
	}); err != nil {
		return err
	}
	p.adopted(h)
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
	err := p.commit(func(t *txn) error {
		cur, err := t.held()
		if err != nil {
			return err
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
		if force {
			adopted = &h
			return t.adoptDirectory(h)
		}
		cv := cur.Directory.Version
		if next.Version.Epoch != cv.Epoch || next.Version.Counter != cv.Counter+1 {
			return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailVersion)
		}
		if next.PreviousSHA256 != cur.PayloadSHA256 {
			return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailPrevious)
		}
		a := t.st.Approvers
		t.st.Approvers = &ApproverState{Envelope: a.Envelope, Version: cv, Chain: a.Chain, Pending: env}
		t.dirty = true
		return nil
	})
	if err != nil {
		return mgmtapi.ApproversView{}, err
	}
	if adopted != nil {
		p.adopted(*adopted)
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
		idx := slices.IndexFunc(cur.Directory.Approvers, func(a approve.Approver) bool { return a.ID == id })
		if idx < 0 {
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
		if i < 0 || !record.VerifySignature(approve.DirectoryPayloadType, body, sigs[i], cur.Directory.Approvers[idx].PublicKey) {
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
		if countApprovers(cur.Directory, body, msigs) < needApprovals {
			if !bytes.Equal(merged, pending) {
				a := t.st.Approvers
				t.st.Approvers = &ApproverState{Envelope: a.Envelope, Version: a.Version, Chain: a.Chain, Pending: merged}
				t.dirty = true
			}
			return nil
		}
		h, changed, err := approve.Adopt(&cur, merged, p.cfg.Intent.Env, []ed25519.PublicKey{t.key.Public().(ed25519.PublicKey)})
		if err != nil {
			return invalidDirectory(err)
		}
		if !changed {
			return nil
		}
		adopted = &h
		return t.adoptDirectory(h)
	})
	if err != nil {
		return mgmtapi.ApproversView{}, err
	}
	if adopted != nil {
		p.adopted(*adopted)
	}
	view, _ := p.Approvers()
	return view, nil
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
// changes nothing.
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
		if t.st.Approvers != nil {
			cur, err := t.held()
			if err != nil {
				return err
			}
			switch c := h.Directory.Version.Compare(cur.Directory.Version); {
			case c < 0:
				return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailVersion)
			case c == 0 && h.PayloadSHA256 != cur.PayloadSHA256:
				return refuse(mgmtapi.ReasonApproversInvalid, approve.DetailConflict)
			case c == 0:
				return nil
			}
		}
		changed = true
		return t.adoptDirectory(h)
	})
	if err != nil {
		return err
	}
	if changed {
		p.adopted(h)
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
