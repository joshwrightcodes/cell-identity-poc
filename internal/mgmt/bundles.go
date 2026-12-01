package mgmt

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"slices"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/op"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// DefaultBundleTTL is the lifetime of a bundle.apply operation when the caller gives none.
const DefaultBundleTTL = 30 * time.Minute

// The roles of the bundle policy: a cell and the environment control plane.
const (
	roleCell = "cell"
	roleCP   = "cp"
)

// ErrBundleUnknown means the target is unknown, or has no signed set.
var ErrBundleUnknown = errors.New("bundle_unknown")

// ErrBundleRetired means the attestation of the set is signed with a key that is no longer the
// signing key, so no cosign bundle exists for the current key.
var ErrBundleRetired = errors.New("bundle_key_retired")

// authorRE matches the label of an author: a DNS label of at most 59 characters.
var authorRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,57}[a-z0-9])?$`)

// BundleState is what the plane keeps for one target: the counter of the last signed set, the last
// set that was served, and the last set that was signed and not served. Last holds the final result
// of its operation once the plane has it. A set that is not served never replaces Last, so the
// outcome of the last served set stays visible. Pending is a set that waits for approvals and has
// no operation. Base holds the components of the last set that a cell applied, and it gives the
// class base of the next set.
type BundleState struct {
	Counter  uint64                `json:"counter"`
	Last     mgmtapi.TargetBundle  `json:"last"`
	Unserved *mgmtapi.TargetBundle `json:"unserved,omitempty"`
	Pending  *PendingSet           `json:"pending,omitempty"`
	Base     []bundle.Component    `json:"base,omitempty"`
}

// PendingSet is a signed set that waits for approvals. Envelope is the attestation with the
// signature of the plane and each approval that arrived. The plane replaces the value on a change
// and never mutates it in place.
type PendingSet struct {
	Version       bundle.Version     `json:"version"`
	Author        string             `json:"author,omitempty"`
	Floor         bundle.Version     `json:"floor,omitzero"`
	Envelope      json.RawMessage    `json:"envelope"`
	Components    []bundle.Component `json:"components"`
	ContentSHA256 string             `json:"contentSHA256"`
	RootDigest    string             `json:"rootDigest"`
	TTL           time.Duration      `json:"ttl"`
}

// shown returns the set that status and bundle get show: the last served set, or the last set that
// was not served when the target has no served set.
func (b *BundleState) shown() (mgmtapi.TargetBundle, bool) {
	switch {
	case b == nil:
		return mgmtapi.TargetBundle{}, false
	case b.Last.OpID != "":
		return b.Last, true
	case b.Unserved != nil:
		return *b.Unserved, true
	}
	return mgmtapi.TargetBundle{}, false
}

func (p *Plane) policy() bundle.Policy {
	if len(p.cfg.bundlePolicy.Roles) > 0 {
		return p.cfg.bundlePolicy
	}
	return bundle.DefaultPolicy()
}

// bundleRole returns the policy role of a target in st: cp for the control plane and cell for an
// intent cell. Any other name is not a target.
func (p *Plane) bundleRole(st *State, target string) (string, error) {
	if target == p.cfg.Intent.ControlPlaneName() {
		return roleCP, nil
	}
	if _, ok := p.cellIn(st, target); ok {
		return roleCell, nil
	}
	return "", refuse(mgmtapi.ReasonPayloadInvalid, "target")
}

// opKind returns the kind of the operation, or an empty string when its envelope does not decode.
func opKind(o *OpState) string {
	cur, err := decodeOpUnverified(o.Envelope)
	if err != nil {
		return ""
	}
	return cur.Kind
}

// bundleOpen reports whether a served bundle.apply operation of the target has no final result and
// is not past its grace time. A set that is not served never counts.
func (t *txn) bundleOpen(target string) bool {
	return slices.ContainsFunc(t.st.OpOrder, func(id string) bool {
		o := t.st.Ops[id]
		return o.Cell == target && o.Served && o.open(t.now) && opKind(o) == op.KindBundleApply
	})
}

// SignBundle signs the bundle set comps for target, wraps the attestation in one bundle.apply
// operation and builds the cosign bundle. The plane sets the version: the key epoch of the state
// and a counter that rises by one for each set of the target. It composes the root with the role of
// the target. A zero ttl takes DefaultBundleTTL. With serve false the operation is recorded and never
// offered, and it never blocks a later set.
//
// While the plane holds an approver directory, a set for a cell needs an author, and the statement
// carries the author and, with raiseFloor, a floor equal to the set version. With serve true such a
// set stays pending, with no operation, until ApproveBundle or ServeBundle serves it. A new set
// replaces a pending one. A control plane target, and a plane with no directory, sign and serve as
// before, and the statement carries neither field, because an older celld refuses them.
func (p *Plane) SignBundle(ctx context.Context, target string, comps []bundle.Component, ttl time.Duration, serve bool, author string, raiseFloor bool) (mgmtapi.BundleSignResult, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	if ttl == 0 {
		ttl = DefaultBundleTTL
	}
	if ttl < op.MinTTL || ttl > op.MaxTTL {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonPayloadInvalid, "ttl")
	}
	if _, err := p.bundleRole(p.snap.Load().st, target); err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	raw, err := json.Marshal(comps)
	if err != nil {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonPayloadInvalid, "set")
	}
	checked, err := bundle.ParseComponents(raw)
	if err != nil {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonPayloadInvalid, "set")
	}
	var res mgmtapi.BundleSignResult
	err = p.commit(func(t *txn) error {
		if err := t.guard(); err != nil {
			return err
		}
		role, err := p.bundleRole(t.st, target)
		if err != nil {
			return err
		}
		if role == roleCell && t.st.Cells[target] == nil {
			return refuse(mgmtapi.ReasonNotBound, "")
		}
		approvals := role == roleCell && t.st.Approvers != nil
		if approvals && !authorRE.MatchString(author) {
			return refuse(mgmtapi.ReasonPayloadInvalid, "author")
		}
		if serve && t.bundleOpen(target) {
			return refuse(mgmtapi.ReasonBundleOpen, "")
		}
		if t.st.Bundles == nil {
			t.st.Bundles = map[string]*BundleState{}
		}
		bs := t.st.Bundles[target]
		if bs == nil {
			bs = &BundleState{}
			t.st.Bundles[target] = bs
		}
		bs.Counter++
		set := bundle.Set{Version: bundle.Version{Epoch: t.st.Last.Epoch, Counter: bs.Counter}, Components: checked}
		art, err := bundle.ComposeRoot(role, set, p.policy())
		if err != nil {
			return refuse(mgmtapi.ReasonPayloadInvalid, "set")
		}
		stmt := bundle.NewStatement(p.cfg.Intent.Env, target, set, art.Digest)
		if approvals {
			stmt.Predicate.Author = author
			if raiseFloor {
				stmt.Predicate.Floor = set.Version
			}
		}
		if body, err := json.Marshal(stmt); err != nil || len(body) > bundle.MaxStatementBytes {
			return refuse(mgmtapi.ReasonPayloadInvalid, "too_large")
		}
		envelope, err := bundle.SignAttestation(stmt, t.key)
		if err != nil {
			return refuse(mgmtapi.ReasonPayloadInvalid, "set")
		}
		if len(envelope) > op.MaxBundleArgsBytes {
			return refuse(mgmtapi.ReasonPayloadInvalid, "too_large")
		}
		sig, err := sigstoreBundle(envelope, fingerprint(t.key.Public().(ed25519.PublicKey)))
		if err != nil {
			return err
		}
		content := bundle.ContentSHA256(set)
		if approvals && serve {
			bs.Pending = &PendingSet{
				Version: set.Version, Author: stmt.Predicate.Author, Floor: stmt.Predicate.Floor, Envelope: slices.Clone(envelope),
				Components: slices.Clone(checked), ContentSHA256: content, RootDigest: art.Digest, TTL: ttl,
			}
			res = mgmtapi.BundleSignResult{
				Pending: true, Version: set.Version, ContentSHA256: content, RootDigest: art.Digest,
				Envelope: slices.Clone(envelope), SigstoreBundle: sig,
			}
			t.dirty = true
			return nil
		}
		o, _, err := t.addOp(target, op.KindBundleApply, envelope, ttl, serve)
		if err != nil {
			return err
		}
		tb := mgmtapi.TargetBundle{
			OpID: o.ID, Version: set.Version, ContentSHA256: content, RootDigest: art.Digest,
			Components: slices.Clone(checked), IssuedAt: o.IssuedAt, ExpiresAt: o.ExpiresAt, Served: serve,
		}
		if serve {
			bs.Last = tb
			bs.Pending = nil
		} else {
			bs.Unserved = &tb
		}
		res = mgmtapi.BundleSignResult{
			OpID: o.ID, Version: set.Version, ContentSHA256: content, RootDigest: art.Digest,
			Envelope: slices.Clone(envelope), SigstoreBundle: sig,
		}
		t.dirty = true
		return nil
	})
	if err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	return res, nil
}

// BundleView returns the last signed set of the target. The error is ErrBundleUnknown for a name
// that is no target and for a target with no set.
func (p *Plane) BundleView(target string) (mgmtapi.TargetBundle, error) {
	st := p.snap.Load().st
	if _, err := p.bundleRole(st, target); err != nil {
		return mgmtapi.TargetBundle{}, ErrBundleUnknown
	}
	tb, ok := st.Bundles[target].shown()
	if !ok {
		return mgmtapi.TargetBundle{}, ErrBundleUnknown
	}
	return tb, nil
}

// BundleCosign returns the attestation and the cosign bundle that the plane holds now for the set
// that BundleView shows. After a rotation of the signing key, a set that is served and open holds
// an attestation under the new key, and the cosign bundle names that key. A set whose attestation
// the current key does not verify gives ErrBundleRetired.
func (p *Plane) BundleCosign(target string) (mgmtapi.BundleSignResult, error) {
	snap := p.snap.Load()
	if _, err := p.bundleRole(snap.st, target); err != nil {
		return mgmtapi.BundleSignResult{}, ErrBundleUnknown
	}
	tb, ok := snap.st.Bundles[target].shown()
	if !ok || snap.st.Ops[tb.OpID] == nil {
		return mgmtapi.BundleSignResult{}, ErrBundleUnknown
	}
	cur, err := decodeOpUnverified(snap.st.Ops[tb.OpID].Envelope)
	if err != nil {
		return mgmtapi.BundleSignResult{}, ErrBundleUnknown
	}
	if _, _, err := bundle.ParseAttestation(cur.Args, []crypto.PublicKey{snap.pub}); err != nil {
		return mgmtapi.BundleSignResult{}, ErrBundleRetired
	}
	sig, err := sigstoreBundle(cur.Args, fingerprint(snap.pub))
	if err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	return mgmtapi.BundleSignResult{
		OpID: tb.OpID, Version: tb.Version, ContentSHA256: tb.ContentSHA256, RootDigest: tb.RootDigest,
		Envelope: slices.Clone(cur.Args), SigstoreBundle: sig,
	}, nil
}

// finishOp records a final result on an operation, and on the last set of its target when that set
// belongs to the operation.
func (t *txn) finishOp(id string, x *OpState, res op.Result) {
	x.Result, x.ResultAt, x.Final = &res, t.now, res.Outcome
	if b := t.st.Bundles[x.Cell]; b != nil {
		switch {
		case b.Last.OpID == id:
			b.Last.Result = &res
			if res.Outcome == op.OutcomeApplied || res.Outcome == op.OutcomeAlreadyApplied {
				b.Base = slices.Clone(b.Last.Components)
			}
		case b.Unserved != nil && b.Unserved.OpID == id:
			u := *b.Unserved
			u.Result = &res
			b.Unserved = &u
		}
	}
	t.dirty = true
}

// planeResult closes the bundle.apply operation for the control plane that envd reports. Only a
// final result that carries the ID of an open operation of the control plane, the control plane as
// its cell, a well formed reason and detail, and the digest of one of the envelopes of the
// operation closes it. Any other result changes nothing and leaves one warning, except a repeat
// for an operation that is already closed.
func (p *Plane) planeResult(res *op.Result) {
	if res == nil {
		return
	}
	cp := p.cfg.Intent.ControlPlaneName()
	clean := func(id string) string {
		if opIDRE.MatchString(id) {
			return id
		}
		return ""
	}
	drop := func(class string) {
		p.logLimited(context.Background(), slog.LevelWarn, "plane_result_ignored/"+class+"/"+clean(res.OpID)+clean(res.PeekedID), "plane_result_ignored",
			"op_id", clean(res.OpID), "peeked_id", clean(res.PeekedID), "reason", class)
	}
	if res.OpID == "" || !opIDRE.MatchString(res.OpID) {
		drop("no_id")
		return
	}
	x := p.snap.Load().st.Ops[res.OpID]
	switch {
	case x != nil && x.Final != "":
		return
	case !op.IsFinal(res.Outcome):
		drop("not_final")
		return
	case res.Reason != "" && !op.ValidDetail(res.Reason), res.Detail != "" && !op.ValidDetail(res.Detail):
		drop("detail")
		return
	case x == nil:
		drop("unknown_op")
		return
	case x.Cell != cp || res.Cell != cp || opKind(x) != op.KindBundleApply:
		drop("other_target")
		return
	case !slices.Contains(x.Envelopes, res.EnvelopeSHA256):
		drop("envelope")
		return
	}
	err := p.commit(func(t *txn) error {
		if x := t.st.Ops[res.OpID]; x != nil && x.Cell == cp && x.Final == "" {
			t.finishOp(res.OpID, x, *res)
		}
		return nil
	})
	if err != nil {
		p.logLimited(context.Background(), slog.LevelError, "plane_result_failed", "plane_result_failed", "error", err.Error())
	}
}

// resignAttestation signs the payload of the attestation envelope again with key. The payload bytes
// stay exactly as they are, so the new envelope approves the same statement, and it keeps every
// signature that has a keyid, which are the approvals. The result must verify under key as an
// attestation.
func resignAttestation(envelope json.RawMessage, key ed25519.PrivateKey) (json.RawMessage, error) {
	body, sigs, err := record.Signatures(envelope, bundle.PayloadType)
	if err != nil {
		return nil, err
	}
	out, err := record.SignEnvelope(bundle.PayloadType, body, key)
	if err != nil {
		return nil, err
	}
	for _, s := range sigs {
		if s.KeyID == "" {
			continue
		}
		if out, err = record.AppendSignature(out, bundle.PayloadType, s); err != nil {
			return nil, err
		}
	}
	if _, _, err := bundle.ParseAttestation(out, []crypto.PublicKey{key.Public()}); err != nil {
		return nil, err
	}
	return out, nil
}

// approvalIDs returns the keyids of the approvals in an attestation envelope: every signature that
// has a keyid.
func approvalIDs(envelope []byte) []string {
	_, sigs, err := record.Signatures(envelope, bundle.PayloadType)
	if err != nil {
		return []string{}
	}
	ids := []string{}
	for _, s := range sigs {
		if s.KeyID != "" && s.KeyID != approve.KeyIDMgmt {
			ids = append(ids, s.KeyID)
		}
	}
	return ids
}

// classBase maps the component names of the class base of bs to their spec digests. A target that no
// cell applied has an empty base, which needs a platform approver.
func classBase(bs *BundleState) map[string]string {
	if bs == nil {
		return map[string]string{}
	}
	return approve.SpecDigests(bs.Base)
}

// classOf returns the class name of a component of a cell, or the empty string for an unknown one.
func (p *Plane) classOf(name string) string {
	return p.policy().Roles[roleCell].Components[name]
}

// changedNames lists the components of set whose spec digest differs from base, and the components of
// base that left the set.
func changedNames(set []bundle.Component, base map[string]string) []string {
	changed := []string{}
	seen := map[string]bool{}
	for _, c := range set {
		seen[c.Name] = true
		if d, ok := base[c.Name]; !ok || d != approve.SpecDigest(c) {
			changed = append(changed, c.Name)
		}
	}
	for name := range base {
		if !seen[name] {
			changed = append(changed, name)
		}
	}
	slices.Sort(changed)
	return changed
}

func (p *Plane) pendingView(target string, bs *BundleState) mgmtapi.PendingBundle {
	ps := bs.Pending
	return mgmtapi.PendingBundle{
		Target: target, Version: ps.Version, Author: ps.Author, Floor: ps.Floor, Envelope: slices.Clone(ps.Envelope),
		Approvals: approvalIDs(ps.Envelope), Changed: changedNames(ps.Components, classBase(bs)),
	}
}

// PendingBundle returns the set of the target that waits for approvals. The error is
// ErrBundleUnknown for a name that is no target and for a target with no pending set.
func (p *Plane) PendingBundle(target string) (mgmtapi.PendingBundle, error) {
	st := p.snap.Load().st
	if _, err := p.bundleRole(st, target); err != nil {
		return mgmtapi.PendingBundle{}, ErrBundleUnknown
	}
	bs := st.Bundles[target]
	if bs == nil || bs.Pending == nil {
		return mgmtapi.PendingBundle{}, ErrBundleUnknown
	}
	return p.pendingView(target, bs), nil
}

// checkPending applies the approval policy of the plane to the pending set of bs, with the class
// base of the last applied set. An empty detail means that the set passes.
func (t *txn) checkPending(bs *BundleState) (string, error) {
	h, err := t.held()
	if err != nil {
		return approve.DetailNoDirectory, nil
	}
	ps := bs.Pending
	set := bundle.Set{Version: ps.Version, Components: ps.Components}
	need := approve.ClassNeed(set, classBase(bs), t.p.classOf)
	_, detail := approve.Check(ps.Envelope, ps.Author, &h, need)
	return detail, nil
}

// serveSet wraps the attestation of the pending set of target in a bundle.apply operation and makes
// it the last set. It refuses a set whose attestation the current key does not verify, which is the
// case for a set that was signed before a key rotation.
func (t *txn) serveSet(target string, bs *BundleState, envelope []byte) (mgmtapi.BundleSignResult, error) {
	ps := bs.Pending
	if ps.Version.Epoch != t.st.Last.Epoch {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonPayloadInvalid, "stale")
	}
	if t.bundleOpen(target) {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonBundleOpen, "")
	}
	return t.wrapSet(target, bs, envelope, ps.Version, ps.Components, ps.ContentSHA256, ps.RootDigest, ps.TTL)
}

// wrapSet checks the attestation under the current key, adds the operation, and records the set as
// the last set of the target.
func (t *txn) wrapSet(target string, bs *BundleState, envelope []byte, version bundle.Version, comps []bundle.Component, content, root string, ttl time.Duration) (mgmtapi.BundleSignResult, error) {
	pub := t.key.Public().(ed25519.PublicKey)
	if _, _, err := bundle.ParseAttestation(envelope, []crypto.PublicKey{pub}); err != nil {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonPayloadInvalid, "stale")
	}
	if len(envelope) > op.MaxBundleArgsBytes {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonPayloadInvalid, "too_large")
	}
	sig, err := sigstoreBundle(envelope, fingerprint(pub))
	if err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	o, _, err := t.addOp(target, op.KindBundleApply, envelope, ttl, true)
	if err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	bs.Last = mgmtapi.TargetBundle{
		OpID: o.ID, Version: version, ContentSHA256: content, RootDigest: root,
		Components: slices.Clone(comps), IssuedAt: o.IssuedAt, ExpiresAt: o.ExpiresAt, Served: true,
	}
	bs.Pending = nil
	t.dirty = true
	return mgmtapi.BundleSignResult{
		OpID: o.ID, Version: version, ContentSHA256: content, RootDigest: root,
		Envelope: slices.Clone(envelope), SigstoreBundle: sig,
	}, nil
}

// pendingOf returns the state and the pending set of a cell target in t. The refusal is
// payload_invalid with detail target or no_pending.
func (t *txn) pendingOf(p *Plane, target string) (*BundleState, error) {
	role, err := p.bundleRole(t.st, target)
	if err != nil {
		return nil, err
	}
	bs := t.st.Bundles[target]
	if role != roleCell || bs == nil || bs.Pending == nil {
		return nil, refuse(mgmtapi.ReasonPayloadInvalid, detailNoPending)
	}
	return bs, nil
}

// ApproveBundle adds the approval of approver id to the pending set of target. sig is the DSSE
// signature of the approver over the attestation. Unless noCheck is set, the plane checks the
// approver against the held directory and refuses a signature that does not verify and the author
// as approver. A fourth approval is refused. A repeated approval of the same ID adds nothing. The
// plane serves the set once approve.Check passes with the class base of the last applied set, and
// then the result carries the operation ID. A set that does not pass, and a set whose target has an
// open operation, stays pending. With noCheck the plane attaches the signature as it is and never
// serves, which models a compromised plane.
func (p *Plane) ApproveBundle(ctx context.Context, target, id string, sig []byte, noCheck bool) (mgmtapi.PendingBundle, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.PendingBundle{}, err
	}
	if id == "" || len(id) > 64 || id == approve.KeyIDMgmt {
		return mgmtapi.PendingBundle{}, refuse(mgmtapi.ReasonPayloadInvalid, "id")
	}
	if len(sig) != ed25519.SignatureSize {
		return mgmtapi.PendingBundle{}, refuse(mgmtapi.ReasonPayloadInvalid, "signature")
	}
	var view mgmtapi.PendingBundle
	err := p.commit(func(t *txn) error {
		bs, err := t.pendingOf(p, target)
		if err != nil {
			return err
		}
		if t.st.Cells[target] == nil {
			return refuse(mgmtapi.ReasonNotBound, "")
		}
		ps := bs.Pending
		body, sigs, err := record.Signatures(ps.Envelope, bundle.PayloadType)
		if err != nil {
			return refuse(mgmtapi.ReasonPayloadInvalid, "set")
		}
		s := record.Signature{KeyID: id, Sig: sig}
		var h approve.Held
		var pub ed25519.PublicKey
		if !noCheck {
			if ps.Version.Epoch != t.st.Last.Epoch {
				return refuse(mgmtapi.ReasonPayloadInvalid, "stale")
			}
			if h, err = t.held(); err != nil {
				return err
			}
			i := slices.IndexFunc(h.Directory.Approvers, func(a approve.Approver) bool { return a.ID == id })
			switch {
			case i < 0:
				return refuse(mgmtapi.ReasonApprovalMissing, approve.DetailUnknown)
			case !record.VerifySignature(bundle.PayloadType, body, s, h.Directory.Approvers[i].PublicKey):
				return refuse(mgmtapi.ReasonApprovalMissing, approve.DetailSignature)
			case id == ps.Author:
				return refuse(mgmtapi.ReasonApprovalMissing, approve.DetailSelf)
			}
			pub = h.Directory.Approvers[i].PublicKey
		}
		merged := ps.Envelope
		have := slices.IndexFunc(sigs, func(x record.Signature) bool { return x.KeyID == id })
		switch {
		case have < 0:
			if merged, err = record.AppendSignature(ps.Envelope, bundle.PayloadType, s); err != nil {
				return refuse(mgmtapi.ReasonTooManyApprovals, "")
			}
		case pub != nil && !record.VerifySignature(bundle.PayloadType, body, sigs[have], pub):
			// A checked approval replaces an earlier signature of the same ID that does not verify.
			if merged, err = replaceSignature(ps.Envelope, s); err != nil {
				return refuse(mgmtapi.ReasonPayloadInvalid, "set")
			}
		}
		next := *ps
		next.Envelope = merged
		bs.Pending = &next
		t.dirty = true
		view = p.pendingView(target, bs)
		if noCheck {
			return nil
		}
		if detail, _ := t.checkPending(bs); detail != "" {
			view.Waiting = detail
			return nil
		}
		if t.bundleOpen(target) {
			view.Waiting = mgmtapi.ReasonBundleOpen
			return nil
		}
		res, err := t.wrapSet(target, bs, merged, next.Version, next.Components, next.ContentSHA256, next.RootDigest, next.TTL)
		if err != nil {
			return err
		}
		view.Served, view.OpID = true, res.OpID
		return nil
	})
	if err != nil {
		return mgmtapi.PendingBundle{}, err
	}
	return view, nil
}

// ServeBundle serves a set of target and returns the operation. With neither force nor envelope it
// serves the pending set once the approval policy passes, and it refuses with approval_missing and
// the detail of the fault otherwise. With force it serves the pending set as it is, which models a
// compromised plane. With envelope it wraps that attestation in a new operation, which models a
// replay. The attestation must verify under the plane key and name target. A target whose
// operation is open refuses all three.
func (p *Plane) ServeBundle(ctx context.Context, target string, force bool, envelope []byte) (mgmtapi.BundleSignResult, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	if force && len(envelope) > 0 {
		return mgmtapi.BundleSignResult{}, refuse(mgmtapi.ReasonPayloadInvalid, "serve")
	}
	var res mgmtapi.BundleSignResult
	err := p.commit(func(t *txn) error {
		role, err := p.bundleRole(t.st, target)
		if err != nil {
			return err
		}
		if role == roleCell && t.st.Cells[target] == nil {
			return refuse(mgmtapi.ReasonNotBound, "")
		}
		if len(envelope) > 0 {
			if role != roleCell {
				return refuse(mgmtapi.ReasonPayloadInvalid, "target")
			}
			return t.serveEnvelope(target, role, envelope, &res)
		}
		bs, err := t.pendingOf(p, target)
		if err != nil {
			return err
		}
		if !force {
			if detail, _ := t.checkPending(bs); detail != "" {
				return refuse(mgmtapi.ReasonApprovalMissing, detail)
			}
		}
		res, err = t.serveSet(target, bs, bs.Pending.Envelope)
		return err
	})
	if err != nil {
		return mgmtapi.BundleSignResult{}, err
	}
	return res, nil
}

// serveEnvelope wraps a given attestation in a new operation for target. The set version does not
// move the counter of the target.
func (t *txn) serveEnvelope(target, role string, envelope []byte, res *mgmtapi.BundleSignResult) error {
	st, set, err := bundle.ParseAttestation(envelope, []crypto.PublicKey{t.key.Public()})
	if err != nil || st.Predicate.Target != target || st.Predicate.Env != t.p.cfg.Intent.Env {
		return refuse(mgmtapi.ReasonPayloadInvalid, "envelope")
	}
	if t.bundleOpen(target) {
		return refuse(mgmtapi.ReasonBundleOpen, "")
	}
	if t.st.Bundles == nil {
		t.st.Bundles = map[string]*BundleState{}
	}
	bs := t.st.Bundles[target]
	if bs == nil {
		bs = &BundleState{}
		t.st.Bundles[target] = bs
	}
	pending := bs.Pending
	r, err := t.wrapSet(target, bs, envelope, set.Version, set.Components, bundle.ContentSHA256(set), st.RootDigest(), DefaultBundleTTL)
	bs.Pending = pending
	*res = r
	return err
}

// replaceSignature returns the envelope with the signature of s.KeyID set to s. It keeps the
// payload text and every other signature.
func replaceSignature(envelope []byte, s record.Signature) ([]byte, error) {
	var env struct {
		PayloadType string          `json:"payloadType"`
		Payload     string          `json:"payload"`
		Signatures  []dsseSignature `json:"signatures"`
	}
	if err := json.Unmarshal(envelope, &env); err != nil {
		return nil, err
	}
	for i := range env.Signatures {
		if env.Signatures[i].KeyID == s.KeyID {
			env.Signatures[i].Sig = base64.StdEncoding.EncodeToString(s.Sig)
		}
	}
	return json.Marshal(env)
}
