package mgmt

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"slices"
	"strings"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

// Details of a refusal that no key set rule produces.
const (
	detailKeysetsExist = "keysets_exist"
	detailNoSet        = "no_set"
	detailNoPendingSet = "no_pending"
)

// ackEnvd is the name that the acknowledgement of envd carries. Only the recovery class has it.
const ackEnvd = "envd"

// The ways that the plane adopts a key set, for the log.
const (
	keysetViaInit    = "init"
	keysetViaSigned  = "signed"
	keysetViaRestore = "restored"
)

func invalidKeyset(err error) error {
	return refuse(mgmtapi.ReasonKeysetInvalid, keyset.Detail(err))
}

func knownClass(class string) bool {
	return class == keyset.ClassRecovery || class == keyset.ClassMgmtKeys || class == keyset.ClassEnvRoots
}

// heldKeyset returns the held set of a class, and false while the plane holds none.
func (s *State) heldKeyset(class string) (keyset.Held, bool) {
	ks := s.KeySets[class]
	if ks == nil || len(ks.Envelopes) == 0 {
		return keyset.Held{}, false
	}
	h, _, err := keyset.Parse(ks.Envelopes[len(ks.Envelopes)-1])
	return h, err == nil
}

// heldVersions returns the version of each held class, and nil while the plane holds none.
func heldVersions(s *State) map[string]bundle.Version {
	var out map[string]bundle.Version
	for class := range s.KeySets {
		if h, ok := s.heldKeyset(class); ok {
			if out == nil {
				out = map[string]bundle.Version{}
			}
			out[class] = h.Set.Version
		}
	}
	return out
}

// trust returns what the plane knows when it checks the signers of a change: the held recovery set,
// the held directory, and the held epoch statement with its epoch.
func (s *State) trust() keyset.Trust {
	var tr keyset.Trust
	if h, ok := s.heldKeyset(keyset.ClassRecovery); ok {
		tr.Recovery = &h
	}
	if s.Approvers != nil {
		if d, _, err := approve.ParseDirectory(s.Approvers.Envelope); err == nil {
			tr.Directory = &d
		}
	}
	if tr.Recovery != nil && len(s.Epoch) > 0 {
		if st, err := keyset.ParseStatement(s.Epoch, tr.Recovery.Set.Env, *tr.Recovery); err == nil {
			tr.Epoch, tr.Statement = st.Epoch, s.Epoch
		}
	}
	return tr
}

// signers returns the keys that sign a directory change: the key of the plane and each held mgmtd
// key, the held recovery keys and the epoch of the held statement.
func (s *State) signers(key ed25519.PrivateKey) approve.Signers {
	tr := s.trust()
	cur := key.Public().(ed25519.PublicKey)
	sg := approve.Signers{MgmtKeys: []ed25519.PublicKey{cur}, Epoch: tr.Epoch}
	if h, ok := s.heldKeyset(keyset.ClassMgmtKeys); ok {
		for _, k := range keyset.MgmtKeys(h) {
			if !k.Equal(cur) {
				sg.MgmtKeys = append(sg.MgmtKeys, k)
			}
		}
	}
	if tr.Recovery != nil {
		sg.Recovery = keyset.RecoveryKeys(*tr.Recovery)
	}
	return sg
}

// ackMember is one member of an ack set and the version of the class that it reported.
type ackMember struct {
	name string
	at   bundle.Version
}

// ackSet returns the members that must acknowledge a version of class: each bound cell of the
// intent that is not retired and not revoked, and envd for the recovery class. A member
// acknowledges a version when its last status reports it.
func (p *Plane) ackSet(st *State, class string) []ackMember {
	p.rmu.Lock()
	defer p.rmu.Unlock()
	var out []ackMember
	for _, name := range sortedKeys(st.Cells) {
		if _, retired := st.Retired[name]; retired || st.Cells[name].Revoked {
			continue
		}
		if _, in := p.cellIn(st, name); !in {
			continue
		}
		m := ackMember{name: name}
		if c := p.rt.cells[name]; c != nil {
			m.at = c.keysets[class]
		}
		out = append(out, m)
	}
	if class == keyset.ClassRecovery {
		out = append(out, ackMember{name: ackEnvd, at: p.rep.keySets})
	}
	return out
}

// unackedNames returns the names of the members that report a version below v.
func unackedNames(members []ackMember, v bundle.Version) []string {
	var out []string
	for _, m := range members {
		if m.at.Compare(v) < 0 {
			out = append(out, m.name)
		}
	}
	return out
}

// recordChain returns the envelopes of a class that a record carries: the held envelopes above the
// lowest version that every member of the ack set acknowledged, and always the latest. It keeps at
// most keyset.MaxChain envelopes and leaves out the oldest. A forced envelope goes last, and no held
// envelope above its version stays, so a lower forced envelope is the newest of the chain.
func (p *Plane) recordChain(st *State, class string, ks *KeysetState) []json.RawMessage {
	var out []json.RawMessage
	if n := len(ks.Envelopes); n > 0 {
		members := p.ackSet(st, class)
		start := n - 1
		if len(members) > 0 {
			low := members[0].at
			for _, m := range members[1:] {
				if m.at.Compare(low) < 0 {
					low = m.at
				}
			}
			for i, env := range ks.Envelopes[:n-1] {
				if h, _, err := keyset.Parse(env); err != nil || h.Set.Version.Compare(low) > 0 {
					start = i
					break
				}
			}
		}
		out = slices.Clone(ks.Envelopes[start:])
	}
	limit := keyset.MaxChain
	if len(ks.Forced) > 0 {
		limit--
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	if len(ks.Forced) > 0 {
		if f, _, err := keyset.Parse(ks.Forced); err == nil {
			out = slices.DeleteFunc(out, func(env json.RawMessage) bool {
				h, _, err := keyset.Parse(env)
				return err == nil && h.Set.Version.Compare(f.Set.Version) > 0
			})
		}
		out = append(out, ks.Forced)
	}
	return out
}

// keysetFields returns the key set chains and the epoch proof of a record, as they stand now. A
// transaction computes them once, because the reports do not change inside it.
func (t *txn) keysetFields() ([]json.RawMessage, json.RawMessage) {
	if t.ksReady {
		return t.ksField, t.ksProof
	}
	t.ksReady, t.ksField, t.ksProof = true, nil, nil
	for _, class := range sortedKeys(t.st.KeySets) {
		t.ksField = append(t.ksField, t.p.recordChain(t.st, class, t.st.KeySets[class])...)
	}
	if len(t.ksField) > 0 {
		t.ksProof = t.epochProof()
	}
	return t.ksField, t.ksProof
}

// putKeyset makes h the held set of its class. The envelope extends the chain of the held set only
// when its previous digest is the held digest. Any other set starts a chain of its own. The chain
// keeps the newest keyset.MaxChain envelopes. A pending proposal and a forced envelope end.
func (t *txn) putKeyset(h keyset.Held) {
	class := h.Set.Class
	var chain []json.RawMessage
	if prev, ok := t.st.heldKeyset(class); ok && h.Set.PreviousSHA256 == prev.PayloadSHA256 {
		chain = slices.Clone(t.st.KeySets[class].Envelopes)
	}
	chain = append(chain, slices.Clone(json.RawMessage(h.Envelope)))
	if n := len(chain); n > keyset.MaxChain {
		chain = chain[n-keyset.MaxChain:]
	}
	if t.st.KeySets == nil {
		t.st.KeySets = map[string]*KeysetState{}
	}
	t.st.KeySets[class] = &KeysetState{Envelopes: chain}
	t.ksReady = false
}

// signAllKeysets signs every record again in a new revision.
func (t *txn) signAllKeysets() error {
	if err := t.revise(); err != nil {
		return err
	}
	t.ksReady = false
	return t.signAllCells()
}

func (p *Plane) keysetAdopted(h keyset.Held, via string) {
	v := h.Set.Version
	p.cfg.Log.Info("keyset_adopted", "class", h.Set.Class, "epoch", v.Epoch, "counter", v.Counter, "via", via)
}

// notifyKeysets hands the newest adopted envelope of each class to Config.OnKeysets. It reads the
// current snapshot, so a callback that runs late still publishes the newest sets. It runs outside
// the commit mutex, and never for a plane that holds no key set.
func (p *Plane) notifyKeysets() {
	if p.cfg.OnKeysets == nil || !p.ready.Load() {
		return
	}
	p.cbmu.Lock()
	defer p.cbmu.Unlock()
	out := map[string][]byte{}
	st := p.snap.Load().st
	for class := range st.KeySets {
		if h, ok := st.heldKeyset(class); ok {
			out[class] = slices.Clone(h.Envelope)
		}
	}
	if len(out) > 0 {
		p.cfg.OnKeysets(out)
	}
}

// Keysets returns the held sets, their acknowledgements, the pending proposals and the epoch.
func (p *Plane) Keysets() mgmtapi.KeysetsView {
	st := p.snap.Load().st
	view := mgmtapi.KeysetsView{Classes: map[string]mgmtapi.KeysetView{}}
	for _, class := range sortedKeys(st.KeySets) {
		h, ok := st.heldKeyset(class)
		if !ok {
			if f := st.KeySets[class].Forced; len(f) > 0 {
				view.Classes[class] = mgmtapi.KeysetView{Keys: []string{}, Acked: []string{}, Unacked: []string{}, Forced: slices.Clone(f)}
			}
			continue
		}
		kv := mgmtapi.KeysetView{Version: h.Set.Version, Envelope: slices.Clone(json.RawMessage(h.Envelope)), Keys: []string{}, Acked: []string{}, Unacked: []string{}, Forced: slices.Clone(st.KeySets[class].Forced)}
		for _, k := range h.Set.Keys {
			kv.Keys = append(kv.Keys, k.ID)
		}
		for _, m := range p.ackSet(st, class) {
			if m.at.Compare(h.Set.Version) >= 0 {
				kv.Acked = append(kv.Acked, m.name)
			} else {
				kv.Unacked = append(kv.Unacked, m.name)
			}
		}
		view.Classes[class] = kv
		if pend := st.KeySets[class].Pending; len(pend) > 0 {
			if view.Pending == nil {
				view.Pending = map[string]json.RawMessage{}
			}
			view.Pending[class] = slices.Clone(pend)
			if quorumOnly(class, st.KeySets[class]) {
				if view.QuorumOnly == nil {
					view.QuorumOnly = map[string]bool{}
				}
				view.QuorumOnly[class] = true
			}
		}
	}
	tr := st.trust()
	view.Epoch = tr.Epoch
	if len(tr.Statement) > 0 {
		view.Statement = slices.Clone(json.RawMessage(tr.Statement))
	}
	return view
}

// InitKeysets adopts the genesis sets and signs every record. The recovery genesis comes with one
// proof of possession from each recovery key. The sets of the other classes need the quorum of the
// recovery genesis. It refuses with a conflict while the plane holds a key set.
func (p *Plane) InitKeysets(ctx context.Context, genesis map[string][]byte, pop [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var adopted []keyset.Held
	err := p.commit(func(t *txn) error {
		for class := range t.st.KeySets {
			if _, ok := t.st.heldKeyset(class); ok {
				return refuse(mgmtapi.ReasonConflict, detailKeysetsExist)
			}
		}
		held, err := p.genesisSets(genesis, pop)
		if err != nil {
			return err
		}
		t.st.KeySets = map[string]*KeysetState{}
		adopted = adopted[:0]
		for _, class := range sortedKeys(held) {
			t.putKeyset(held[class])
			adopted = append(adopted, held[class])
		}
		return t.signAllKeysets()
	})
	if err != nil {
		return err
	}
	for _, h := range adopted {
		p.keysetAdopted(h, keysetViaInit)
	}
	p.notifyKeysets()
	return nil
}

// genesisSets checks the genesis envelopes of each class.
func (p *Plane) genesisSets(genesis map[string][]byte, pop [][]byte) (map[string]keyset.Held, error) {
	env := p.cfg.Intent.Env
	rec, ok := genesis[keyset.ClassRecovery]
	if !ok {
		return nil, refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailClass)
	}
	rh, err := keyset.Genesis(rec, env, pop)
	if err != nil {
		return nil, invalidKeyset(err)
	}
	out := map[string]keyset.Held{keyset.ClassRecovery: rh}
	for _, class := range sortedKeys(genesis) {
		if class == keyset.ClassRecovery {
			continue
		}
		if !knownClass(class) {
			return nil, refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailClass)
		}
		h, err := keyset.GenesisSigned(genesis[class], env, keyset.Trust{Recovery: &rh})
		if err != nil {
			return nil, invalidKeyset(err)
		}
		if h.Set.Class != class {
			return nil, refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailClass)
		}
		out[class] = h
	}
	return out, nil
}

// ProposeKeyset signs next as mgmtd and holds it as the pending set of its class, in place of an
// earlier proposal. The change gate comes first: the plane refuses with not_acknowledged while a
// member of the ack set reports a version below the held one, unless emergency is set. Signatures
// then arrive through SignKeyset. The plane stores mode and emergency with the proposal. An
// emergency proposal adopts only through the quorum rule. A mgmt-keys change in mode Planned needs
// a key of the plane in the held set, because the rule counts the signature of mgmtd.
func (p *Plane) ProposeKeyset(ctx context.Context, next keyset.Set, mode keyset.Mode, emergency bool) (mgmtapi.KeysetsView, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.KeysetsView{}, err
	}
	err := p.commit(func(t *txn) error { return p.proposeIn(t, next, mode, emergency) })
	if err != nil {
		return mgmtapi.KeysetsView{}, err
	}
	return p.Keysets(), nil
}

// proposeIn is the body of ProposeKeyset inside a transaction, so that a key rotation proposes its
// set in the same save as its key change.
func (p *Plane) proposeIn(t *txn, next keyset.Set, mode keyset.Mode, emergency bool) error {
	if err := t.guard(); err != nil {
		return err
	}
	cur, ok := t.st.heldKeyset(next.Class)
	if !ok {
		return refuse(mgmtapi.ReasonKeysetInvalid, detailNoSet)
	}
	if emergency && next.Class == keyset.ClassMgmtKeys && mode != keyset.Quorum {
		return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
	}
	if next.Class == keyset.ClassMgmtKeys && mode == keyset.Planned {
		pub := t.key.Public().(ed25519.PublicKey)
		if !slices.ContainsFunc(keyset.MgmtKeys(cur), func(k ed25519.PublicKey) bool { return k.Equal(pub) }) {
			return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
		}
	}
	if next.Class == keyset.ClassMgmtKeys {
		own := []ed25519.PublicKey{t.key.Public().(ed25519.PublicKey)}
		if staged, ok := p.stagedKey(t.st); ok {
			own = append(own, staged.Public().(ed25519.PublicKey))
		}
		if !slices.ContainsFunc(keyset.MgmtKeys(keyset.Held{Set: next}), func(k ed25519.PublicKey) bool {
			return slices.ContainsFunc(own, func(o ed25519.PublicKey) bool { return o.Equal(k) })
		}) {
			return refuse(mgmtapi.ReasonKeysetInvalid, detailDropsSigningKey)
		}
	}
	if !emergency {
		if names := unackedNames(p.ackSet(t.st, next.Class), cur.Set.Version); len(names) > 0 {
			return refuse(mgmtapi.ReasonNotAcknowledged, strings.Join(names, ","))
		}
	}
	return p.holdProposal(t, cur, next, mode, emergency)
}

// holdProposal signs next as mgmtd and holds it as the pending set of its class. The caller has
// applied the change gate.
func (p *Plane) holdProposal(t *txn, cur keyset.Held, next keyset.Set, mode keyset.Mode, emergency bool) error {
	env, err := keyset.SignOnto(&cur, next, approve.KeyIDMgmt, t.key)
	if err != nil {
		return invalidKeyset(err)
	}
	_, changed, err := keyset.Adopt(&cur, env, p.cfg.Intent.Env, t.st.trust(), mode)
	switch {
	case err != nil && keyset.Detail(err) != keyset.DetailSigners:
		return invalidKeyset(err)
	case err == nil && !changed:
		return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailVersion)
	}
	ks := *t.st.KeySets[next.Class]
	ks.Pending, ks.Mode, ks.Emergency = env, mode, emergency
	t.st.KeySets[next.Class] = &ks
	t.dirty = true
	return nil
}

// modesFor returns the signer modes that SignKeyset tries for the pending set of a class. A
// mgmt-keys proposal adopts only under the mode that it was made for, and an emergency proposal
// only under the quorum. An env-roots change always needs the quorum, and the recovery rule has
// one form.
func modesFor(class string, ks *KeysetState) []keyset.Mode {
	switch {
	case quorumOnly(class, ks):
		return []keyset.Mode{keyset.Quorum}
	case class == keyset.ClassMgmtKeys:
		return []keyset.Mode{ks.Mode}
	}
	return []keyset.Mode{keyset.Planned}
}

// quorumOnly reports whether the pending set of a class adopts only through the quorum rule: an
// emergency proposal, a mgmt-keys proposal in mode Quorum, and every env-roots change. No signature of mgmtd or of an approver counts
// for such a set.
func quorumOnly(class string, ks *KeysetState) bool {
	return ks.Emergency || class == keyset.ClassEnvRoots || class == keyset.ClassMgmtKeys && ks.Mode == keyset.Quorum
}

// replacedSlot returns the ID of the one recovery key that pending replaces in held, and false when
// the sets do not differ in exactly one key.
func replacedSlot(held, pending keyset.Held) (string, bool) {
	if held.Set.Class != keyset.ClassRecovery || pending.Set.Class != keyset.ClassRecovery {
		return "", false
	}
	slot := ""
	for i, k := range pending.Set.Keys {
		if i < len(held.Set.Keys) && k.Data != held.Set.Keys[i].Data {
			if slot != "" {
				return "", false
			}
			slot = k.ID
		}
	}
	return slot, slot != ""
}

// signerKeys returns the keys that may have made a signature under id over the pending set: a
// held recovery key, or the new key under the ID of the slot that a recovery change replaces, or
// an approver of the held directory for a mgmt-keys change. mgmtd never signs through SignKeyset.
func signerKeys(tr keyset.Trust, pending keyset.Held, id string, quorum bool) []ed25519.PublicKey {
	var out []ed25519.PublicKey
	switch {
	case strings.HasPrefix(id, approve.KeyIDRecoveryPrefix):
		if slot, ok := replacedSlot(*tr.Recovery, pending); ok && slot == id {
			if k, ok := keyset.RecoveryKeys(pending)[id]; ok {
				out = append(out, k)
			}
			return out
		}
		if k, ok := keyset.RecoveryKeys(*tr.Recovery)[id]; ok {
			out = append(out, k)
		}
	case !quorum && approve.IsApproverKeyID(id) && pending.Set.Class == keyset.ClassMgmtKeys && tr.Directory != nil:
		for _, a := range tr.Directory.Directory.Approvers {
			if a.ID == id {
				out = append(out, a.PublicKey)
			}
		}
	}
	return out
}

// Details of a conflict that SignKeyset answers for a signature that cannot count.
const (
	detailReplacedKey   = "replaced_key"
	detailQuorumFull    = "quorum_complete"
	recoveryChangeSlots = 3
)

// SignKeyset merges the signature sig of the key id over the pending set of class. The plane
// adopts the set once keyset.Adopt passes against the held sets, and signs every record. A
// signature that no held key verifies is refused. A repeated signature changes nothing. A
// signature of the key that a recovery change replaces, and a fourth holder of a recovery change,
// answer a conflict, because neither can count and each would take the slot of the new key.
func (p *Plane) SignKeyset(ctx context.Context, class, id string, sig []byte) (mgmtapi.KeysetsView, error) {
	if err := ctx.Err(); err != nil {
		return mgmtapi.KeysetsView{}, err
	}
	if !knownClass(class) {
		return mgmtapi.KeysetsView{}, refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailClass)
	}
	if len(sig) != ed25519.SignatureSize {
		return mgmtapi.KeysetsView{}, refuse(mgmtapi.ReasonPayloadInvalid, "signature")
	}
	var adopted *keyset.Held
	var switched bool
	err := p.commit(func(t *txn) error {
		cur, ok := t.st.heldKeyset(class)
		if !ok {
			return refuse(mgmtapi.ReasonKeysetInvalid, detailNoSet)
		}
		ks := t.st.KeySets[class]
		if len(ks.Pending) == 0 {
			return refuse(mgmtapi.ReasonKeysetInvalid, detailNoPendingSet)
		}
		pend, _, err := keyset.Parse(ks.Pending)
		if err != nil {
			return invalidKeyset(err)
		}
		body, sigs, err := record.Signatures(ks.Pending, keyset.PayloadType)
		if err != nil {
			return invalidKeyset(err)
		}
		tr := t.st.trust()
		s := record.Signature{KeyID: id, Sig: sig}
		if tr.Recovery == nil && strings.HasPrefix(id, approve.KeyIDRecoveryPrefix) {
			return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
		}
		if tr.Recovery != nil {
			if slot, ok := replacedSlot(*tr.Recovery, pend); ok && slot == id {
				old := keyset.RecoveryKeys(*tr.Recovery)[id]
				if record.VerifySignature(keyset.PayloadType, body, s, old) {
					return refuse(mgmtapi.ReasonConflict, detailReplacedKey)
				}
			}
		}
		if !slices.ContainsFunc(signerKeys(tr, pend, id, quorumOnly(class, ks)), func(k ed25519.PublicKey) bool {
			return record.VerifySignature(keyset.PayloadType, body, s, k)
		}) {
			return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailSigners)
		}
		if err := checkRoom(class, cur, pend, sigs, id); err != nil {
			return err
		}
		merged, err := mergeSignature(class == keyset.ClassRecovery || quorumOnly(class, ks), body, sigs, s)
		if err != nil {
			return refuse(mgmtapi.ReasonTooManyApprovals, "")
		}
		for _, mode := range modesFor(class, ks) {
			h, changed, err := keyset.Adopt(&cur, merged, p.cfg.Intent.Env, tr, mode)
			switch {
			case err == nil && changed:
				adopted = &h
				t.putKeyset(h)
				if next, ok := p.stagedKeyOf(t, h); ok {
					switched = true
					return p.switchKeyDeferred(t, next)
				}
				return t.signAllKeysets()
			case err == nil:
				return nil
			case keyset.Detail(err) != keyset.DetailSigners:
				return invalidKeyset(err)
			}
		}
		if !slices.Equal(merged, ks.Pending) {
			next := *ks
			next.Pending = merged
			t.st.KeySets[class] = &next
			t.dirty = true
		}
		return nil
	})
	if err != nil {
		return mgmtapi.KeysetsView{}, err
	}
	if adopted != nil {
		p.keysetAdopted(*adopted, keysetViaSigned)
		if switched {
			p.cfg.Log.Warn("signing_key_rotated", "epoch", p.snap.Load().st.Last.Epoch, "keyset", versionLabel(adopted.Set.Version))
			p.notifyApprovers()
			if p.cfg.OnSigningKey != nil {
				p.cfg.OnSigningKey()
			}
		}
		p.notifyKeysets()
	}
	return p.Keysets(), nil
}

// checkRoom refuses a signature of a fourth holder of a recovery change. Three other holders
// and the new key fill the four slots, and a fourth holder would take the slot of the new key.
func checkRoom(class string, held, pending keyset.Held, sigs []record.Signature, id string) error {
	if class != keyset.ClassRecovery {
		return nil
	}
	slot, ok := replacedSlot(held, pending)
	if !ok || id == slot {
		return nil
	}
	others := map[string]bool{}
	for _, g := range sigs {
		if g.KeyID != slot && g.KeyID != approve.KeyIDMgmt {
			others[g.KeyID] = true
		}
	}
	if !others[id] && len(others) >= recoveryChangeSlots {
		return refuse(mgmtapi.ReasonConflict, detailQuorumFull)
	}
	return nil
}

// mergeSignature adds s to the signatures of a pending envelope. A repeated key ID changes nothing.
// A recovery change needs all four slots for the quorum and the new key, and a quorum-only change
// ignores mgmtd, so the proposal signature of mgmtd leaves with the first signature that arrives
// when dropMgmt is set.
func mergeSignature(dropMgmt bool, body []byte, sigs []record.Signature, s record.Signature) ([]byte, error) {
	var out []record.Signature
	for _, g := range sigs {
		if dropMgmt && g.KeyID == approve.KeyIDMgmt {
			continue
		}
		out = append(out, g)
	}
	if !slices.ContainsFunc(out, func(g record.Signature) bool { return g.KeyID == s.KeyID }) {
		out = append(out, s)
	}
	return record.Assemble(keyset.PayloadType, body, out)
}

// RestoreKeysets adopts each well-formed envelope at or above the held version of its class. A
// class that the plane holds goes through the change gate, and an envelope that chains to the held
// set must chain to it and goes through keyset.Adopt: the quorum rule, then the planned rule for
// mgmt-keys. An envelope that jumps the held set is refused with detail previous, so a resume
// restores the chain link by link. Any envelope of a class that the plane does not hold is taken
// on the authority of the admin socket, and the plane logs keyset_restored_unchained. Each cell
// checks every set itself. The same payload as the held one changes nothing, except that it ends a
// pending proposal and a forced envelope.
func (p *Plane) RestoreKeysets(ctx context.Context, envelopes [][]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	parsed := make([]keyset.Held, 0, len(envelopes))
	for _, e := range envelopes {
		h, _, err := keyset.Parse(e)
		if err != nil {
			return invalidKeyset(err)
		}
		if h.Set.Env != p.cfg.Intent.Env {
			return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailEnv)
		}
		parsed = append(parsed, h)
	}
	slices.SortStableFunc(parsed, func(a, b keyset.Held) int {
		if c := strings.Compare(a.Set.Class, b.Set.Class); c != 0 {
			return c
		}
		return a.Set.Version.Compare(b.Set.Version)
	})
	var adopted, unchained []keyset.Held
	err := p.commit(func(t *txn) error {
		t.exempt = true
		resign := false
		adopted, unchained = adopted[:0], unchained[:0]
		gated := map[string]bool{}
		for _, h := range parsed {
			class := h.Set.Class
			cur, ok := t.st.heldKeyset(class)
			if !ok {
				t.putKeyset(h)
				adopted, unchained, resign = append(adopted, h), append(unchained, h), true
				continue
			}
			c := h.Set.Version.Compare(cur.Set.Version)
			switch {
			case c < 0:
				return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailVersion)
			case c == 0 && h.PayloadSHA256 != cur.PayloadSHA256:
				return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailConflict)
			case c == 0:
				if ks := t.st.KeySets[class]; len(ks.Pending) > 0 || len(ks.Forced) > 0 {
					resign = resign || len(ks.Forced) > 0
					t.st.KeySets[class] = &KeysetState{Envelopes: ks.Envelopes}
					t.dirty = true
				}
				continue
			}
			if _, done := gated[class]; !done {
				gated[class] = true
				if names := unackedNames(p.ackSet(t.st, class), cur.Set.Version); len(names) > 0 {
					return refuse(mgmtapi.ReasonNotAcknowledged, strings.Join(names, ","))
				}
			}
			if h.Set.PreviousSHA256 != cur.PayloadSHA256 {
				return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailPrevious)
			}
			if err := p.adoptRestored(t, &cur, h); err != nil {
				return err
			}
			t.putKeyset(h)
			adopted, resign = append(adopted, h), true
		}
		if !resign {
			return nil
		}
		return t.signAllKeysets()
	})
	if err != nil {
		return err
	}
	for _, h := range adopted {
		p.keysetAdopted(h, keysetViaRestore)
	}
	for _, h := range unchained {
		v := h.Set.Version
		p.cfg.Log.Warn("keyset_restored_unchained", "class", h.Set.Class, "epoch", v.Epoch, "counter", v.Counter)
	}
	if len(adopted) > 0 {
		p.notifyKeysets()
	}
	return nil
}

// adoptRestored runs keyset.Adopt for an envelope that chains to cur. mgmt-keys tries the quorum
// rule and then the planned rule, and the other classes have one rule.
func (p *Plane) adoptRestored(t *txn, cur *keyset.Held, h keyset.Held) error {
	modes := []keyset.Mode{keyset.Quorum}
	if h.Set.Class == keyset.ClassMgmtKeys {
		modes = append(modes, keyset.Planned)
	}
	var err error
	for _, m := range modes {
		if _, _, err = keyset.Adopt(cur, h.Envelope, p.cfg.Intent.Env, t.st.trust(), m); err == nil {
			return nil
		}
	}
	return invalidKeyset(err)
}

// ServeKeyset puts an envelope into the chain of class in every record, with no check of the
// envelope, the version or the signers. It models a compromised plane: a cell refuses the
// envelope. The held set stays as it is, and a restore of the held set ends the served envelope.
func (p *Plane) ServeKeyset(ctx context.Context, class string, envelope []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !knownClass(class) {
		return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailClass)
	}
	if !json.Valid(envelope) || len(envelope) > keyset.MaxEnvelopeBytes {
		return refuse(mgmtapi.ReasonKeysetInvalid, keyset.DetailDecode)
	}
	err := p.commit(func(t *txn) error {
		ks := KeysetState{}
		if cur := t.st.KeySets[class]; cur != nil {
			ks = *cur
		}
		ks.Forced = slices.Clone(json.RawMessage(envelope))
		if t.st.KeySets == nil {
			t.st.KeySets = map[string]*KeysetState{}
		}
		t.st.KeySets[class] = &ks
		return t.signAllKeysets()
	})
	if err != nil {
		return err
	}
	p.cfg.Log.Warn("keyset_served", "class", class)
	return nil
}

// observeKeysets reports the counter of each held class and the count of members that did not
// acknowledge it.
func (p *Plane) observeKeysets(_ context.Context, o metric.Observer) error {
	st := p.snap.Load().st
	for _, class := range sortedKeys(st.KeySets) {
		h, ok := st.heldKeyset(class)
		if !ok {
			continue
		}
		attrs := metric.WithAttributes(attribute.String("class", class))
		o.ObserveInt64(p.keysetsVersion, int64(h.Set.Version.Counter), attrs)
		o.ObserveInt64(p.keysetsUnacked, int64(len(unackedNames(p.ackSet(st, class), h.Set.Version))), attrs)
	}
	return nil
}
