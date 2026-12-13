// Package envd pulls the signed spec and records of one environment from the management plane,
// verifies them, keeps them in a ConfigMap and reports its status.
package envd

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/revoke"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// MaxRecordBytes is the largest record envelope that Accept stores.
const MaxRecordBytes = 64 << 10

// MaxLoggedBytes bounds each string from an unverified source that Refused keeps for a log line.
const MaxLoggedBytes = 256

// clip cuts s to at most MaxLoggedBytes bytes of valid UTF-8.
func clip(s string) string {
	if len(s) <= MaxLoggedBytes {
		return s
	}
	return strings.ToValidUTF8(s[:MaxLoggedBytes], "")
}

// Code is the outward reason of every refusal.
const Code = mgmtapi.ReasonSpecInvalid

// Refused is the error of a bundle that envd does not accept. Reason is one of the detail reasons of
// package mgmtapi. Cell names the cell of a record failure, and Revision is the revision of the
// spec when the spec itself verified. KeyDetail is the detail name of keyset that a refusal of the
// reasons keyset_invalid and epoch_unproven carries.
type Refused struct {
	Reason    string
	Cell      string
	Revision  spec.Revision
	Detail    string
	KeyDetail string
}

func (r *Refused) Error() string {
	s := Code + ": " + r.Reason
	if r.Cell != "" {
		s += " (cell " + r.Cell + ")"
	}
	if r.Detail != "" {
		s += ": " + r.Detail
	}
	return s
}

// State is what envd has accepted: the signed spec, one signed record for each cell in it, and the
// highest revision ever seen for each cell, from the cells and the retired list of every spec.
type State struct {
	Revision     spec.Revision
	SpecSHA256   string
	SpecEnvelope []byte
	Records      map[string][]byte
	Cells        map[string]record.Cell
	Marks        map[string]spec.Revision
	// Recovery is the held recovery key set, and is nil while envd holds none. Epoch is the epoch
	// floor: the highest epoch that a statement proved. Statement is the envelope of that statement.
	// It is nil while the held recovery set does not verify it, and the floor stays.
	Recovery  *keyset.Held
	Statement []byte
	Epoch     uint64
	// Steps holds the signed step envelope of each cell that the spec indexes a step for.
	Steps map[string][]byte
	// stepsVerified is true only when Accept filled Steps from a bundle that it checked.
	stepsVerified bool
	// Revocations is the held overlay: one signed local revocation entry for each revoked cell. A
	// new spec keeps it, and the puller changes it after the spec leg of each round.
	Revocations revoke.Held
}

// Empty returns the state of a first start.
func Empty() *State {
	return &State{
		Records: map[string][]byte{},
		Cells:   map[string]record.Cell{},
		Marks:   map[string]spec.Revision{},
		Steps:   map[string][]byte{},
	}
}

// Accept checks the bundle against cur and returns the state that follows from it. It returns a
// state with the same spec and false when the bundle holds the spec that cur already has. The steps
// of the bundle are checked in both cases, and the returned state holds them. A refusal is a
// *Refused. Accept never changes cur.
func Accept(cur *State, b mgmtapi.SpecBundle, env string, keys []ed25519.PublicKey, opts ...AcceptOption) (*State, bool, error) {
	var o acceptOpts
	for _, f := range opts {
		f(&o)
	}
	var use currentUse
	o.use = &use
	next, changed, s, err := acceptRecords(cur, b, env, keys, o)
	if err != nil {
		return nil, false, err
	}
	steps, err := checkSteps(s, b, env, keys)
	if err != nil {
		return nil, false, err
	}
	if !changed {
		n := *next
		next = &n
	}
	next.Steps = steps
	next.stepsVerified = true
	o.report(use)
	return next, changed, nil
}

// acceptRecords runs every check of Accept except the steps. The store paths use it, because they
// build a bundle from the records ConfigMap, which holds no step envelopes. It returns the verified
// spec too. The state that it returns when the spec is unchanged is cur itself.
func acceptRecords(cur *State, b mgmtapi.SpecBundle, env string, keys []ed25519.PublicKey, o acceptOpts) (*State, bool, spec.Spec, error) {
	next, changed, s, err := acceptRecordsCore(cur, b, env, keys, o)
	if next != nil && changed && next.Steps == nil {
		next.Steps = map[string][]byte{}
	}
	return next, changed, s, err
}

func acceptRecordsCore(cur *State, b mgmtapi.SpecBundle, env string, keys []ed25519.PublicKey, o acceptOpts) (*State, bool, spec.Spec, error) {
	if cur == nil {
		cur = Empty()
	}
	s, payload, err := spec.Verify(b.Spec, keys)
	if err != nil {
		reason := mgmtapi.ReasonPayloadInvalid
		if errors.Is(err, record.ErrSignature) {
			reason = mgmtapi.ReasonSignatureInvalid
		}
		return nil, false, spec.Spec{}, &Refused{Reason: reason, Detail: clip(err.Error())}
	}
	refuse := func(reason, cell, format string, args ...any) error {
		return &Refused{Reason: reason, Cell: clip(cell), Revision: s.Revision, Detail: clip(fmt.Sprintf(format, args...))}
	}
	if s.Env != env {
		return nil, false, s, refuse(mgmtapi.ReasonEnvMismatch, "", "spec env %q, want %q", s.Env, env)
	}
	digest := spec.RecordDigest(payload)
	switch s.Revision.Compare(cur.Revision) {
	case -1:
		return nil, false, s, refuse(mgmtapi.ReasonRevisionOld, "", "spec revision %v is below %v", s.Revision, cur.Revision)
	case 0:
		if digest == cur.SpecSHA256 {
			return cur, false, s, nil
		}
		return nil, false, s, refuse(mgmtapi.ReasonRevisionConflict, "", "another spec at revision %v", s.Revision)
	}

	retired := make(map[string]spec.Revision, len(s.Retired))
	for _, r := range s.Retired {
		retired[r.Name] = r.Revision
	}
	listed := make(map[string]bool, len(s.Cells))
	for _, e := range s.Cells {
		listed[e.Name] = true
	}
	for name, mark := range cur.Marks {
		if r, ok := retired[name]; ok {
			if r.Compare(mark) < 0 {
				return nil, false, s, refuse(mgmtapi.ReasonSpecInvalid, name, "retired mark %v is below the mark %v", r, mark)
			}
		} else if !listed[name] {
			return nil, false, s, refuse(mgmtapi.ReasonSpecInvalid, name, "cell has a mark %v and is in neither list", mark)
		}
	}

	cells := make(map[string]record.Cell, len(s.Cells))
	records := make(map[string][]byte, len(s.Cells))
	for _, e := range s.Cells {
		raw, ok := b.Records[e.Name]
		if !ok {
			return nil, false, s, refuse(mgmtapi.ReasonRecordInvalid, e.Name, "bundle has no record")
		}
		if len(raw) > MaxRecordBytes {
			return nil, false, s, refuse(mgmtapi.ReasonRecordInvalid, e.Name, "record envelope has %d bytes, the limit is %d", len(raw), MaxRecordBytes)
		}
		c, recPayload, err := record.VerifyWithPayload(raw, keys)
		if err != nil {
			return nil, false, s, refuse(mgmtapi.ReasonRecordInvalid, e.Name, "%v", err)
		}
		if err := s.CheckRecord(e.Name, c, recPayload); err != nil {
			return nil, false, s, refuse(mgmtapi.ReasonRecordInvalid, e.Name, "%v", err)
		}
		cells[e.Name] = c
		records[e.Name] = slices.Clone(raw)
	}
	for name := range b.Records {
		if _, ok := cells[name]; !ok {
			return nil, false, s, refuse(mgmtapi.ReasonRecordUnindexed, name, "bundle has a record that the spec does not index")
		}
	}
	recovery, statement, epoch := cur.Recovery, cur.Statement, cur.Epoch
	if !o.trusted {
		var err error
		recovery, statement, epoch, err = adoptKeys(cur, s, env, cells, o)
		if err != nil {
			ke := &keyRefusal{reason: mgmtapi.ReasonKeysetInvalid, detail: keyset.DetailDecode, err: err}
			errors.As(err, &ke)
			return nil, false, s, &Refused{Reason: ke.reason, Revision: s.Revision, Detail: clip(ke.err.Error()), KeyDetail: ke.detail}
		}
	}

	for _, e := range s.Cells {
		mark, seen := cur.Marks[e.Name]
		if !seen {
			continue
		}
		switch e.Revision.Compare(mark) {
		case -1:
			return nil, false, s, refuse(mgmtapi.ReasonRecordOld, e.Name, "record revision %v is below its mark %v", e.Revision, mark)
		case 0:
			held, present := cur.Records[e.Name]
			if !present {
				return nil, false, s, refuse(mgmtapi.ReasonRecordOld, e.Name, "record revision %v equals the mark of a retired cell", e.Revision)
			}
			_, heldPayload, err := record.VerifyWithPayload(held, keys)
			if err != nil {
				return nil, false, s, fmt.Errorf("current state is inconsistent: record of cell %q: %w", e.Name, err)
			}
			if spec.RecordDigest(heldPayload) != e.RecordSHA256 {
				return nil, false, s, refuse(mgmtapi.ReasonRecordConflict, e.Name, "another record at revision %v", e.Revision)
			}
		}
	}

	invalidated := 0
	for name, old := range cur.Cells {
		if old.Revoked {
			continue
		}
		if now, ok := cells[name]; !ok || now.Revoked {
			invalidated++
		}
	}
	if invalidated > 1 {
		return nil, false, s, refuse(mgmtapi.ReasonTooManyInvalidated, "", "%d cells become invalid at once", invalidated)
	}

	marks := make(map[string]spec.Revision, len(cur.Marks)+len(s.Cells))
	for k, v := range cur.Marks {
		marks[k] = v
	}
	raise := func(name string, rev spec.Revision) {
		if rev.Compare(marks[name]) > 0 {
			marks[name] = rev
		}
	}
	for _, e := range s.Cells {
		raise(e.Name, e.Revision)
	}
	for _, r := range s.Retired {
		raise(r.Name, r.Revision)
	}
	return &State{
		Revision:     s.Revision,
		SpecSHA256:   digest,
		SpecEnvelope: slices.Clone(b.Spec),
		Records:      records,
		Cells:        cells,
		Marks:        marks,
		Recovery:     recovery,
		Statement:    statement,
		Epoch:        epoch,
		Revocations:  cur.Revocations,
	}, true, s, nil
}

// AcceptOption changes how Accept treats key sets.
type AcceptOption func(*acceptOpts)

type acceptOpts struct {
	// pin is the genesis of the recovery set, and is used only while no recovery set is held.
	pin *keyset.Held
	// current is the recovery set of the management plane that the render pinned next to the genesis.
	current *keyset.Held
	// usedCurrent is called by the caller after a check that started from the current set succeeded.
	// fallback is true when the held set did not chain.
	usedCurrent func(current *keyset.Held, fallback bool)
	// use receives the start from the current set. A caller that wants usedCurrent sets it.
	use *currentUse
	// trusted skips the key sets and the epoch proof. The store uses it to read its own content,
	// whose recovery set and statement it keeps in their own keys.
	trusted bool
}

// WithRecoveryPin gives Accept the recovery genesis that it takes on trust while it holds no
// recovery set. Without a pin and without a held set, Accept takes no epoch rule.
func WithRecoveryPin(pin *keyset.Held) AcceptOption {
	return func(o *acceptOpts) { o.pin = pin }
}

// currentUse records that a check started from the current set.
type currentUse struct {
	set      *keyset.Held
	fallback bool
}

func (o acceptOpts) report(u currentUse) {
	if u.set != nil && o.usedCurrent != nil {
		o.usedCurrent(u.set, u.fallback)
	}
}

// WithCurrentRecovery gives Accept the current recovery set of the plane. Accept starts from it
// in place of the genesis while it holds no recovery set, and when the held set does not chain to
// the sets of the records. It counts only with the genesis pin, only above the genesis version, and
// only when three keys of the set signed it. It never lowers a held set. The render checks the keys
// of the set against the recovery keys of the owner.
func WithCurrentRecovery(current *keyset.Held) AcceptOption {
	return func(o *acceptOpts) { o.current = current }
}

// ParseRecoveryPin checks the recovery genesis that an operator pins for env: a recovery set at
// version 1.1 with no previous digest. It checks no signature, because the pin is the root of trust.
func ParseRecoveryPin(raw []byte, env string) (*keyset.Held, error) {
	h, _, err := keyset.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("recovery pin: %w", err)
	}
	if h.Set.Class != keyset.ClassRecovery || h.Set.Env != env ||
		h.Set.Version != (keyset.Version{Epoch: 1, Counter: 1}) || h.Set.PreviousSHA256 != "" {
		return nil, fmt.Errorf("recovery pin: want the version 1.1 recovery set of env %q", env)
	}
	return &h, nil
}

// ParseCurrentRecovery checks the current recovery set that an operator pins for env: a recovery set
// of env at any version. Accept checks the signatures and the version.
func ParseCurrentRecovery(raw []byte, env string) (*keyset.Held, error) {
	h, _, err := keyset.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("current recovery set: %w", err)
	}
	if h.Set.Class != keyset.ClassRecovery || h.Set.Env != env {
		return nil, fmt.Errorf("current recovery set: want a recovery set of env %q", env)
	}
	return &h, nil
}

// usableCurrent returns the current recovery set when Accept may start from it: the genesis pin is
// set, the version is above the held set, and three of its own keys signed it. The held set is never
// below the genesis, because version 1.1 is the lowest that Parse accepts.
func (o acceptOpts) usableCurrent(held *keyset.Held) *keyset.Held {
	c := o.current
	if c == nil || o.pin == nil || !keyset.OwnQuorum(*c) {
		return nil
	}
	if held != nil && c.Set.Version.Compare(held.Set.Version) <= 0 {
		return nil
	}
	return c
}

// keyRefusal is a refusal of the key set or epoch rules.
type keyRefusal struct {
	reason string
	detail string
	err    error
}

func (k *keyRefusal) Error() string { return k.err.Error() }

func keyErr(reason string, err error) error {
	return &keyRefusal{reason: reason, detail: keyset.Detail(err), err: err}
}

// adoptKeys applies the recovery sets of the records, and then checks the epoch proof of the spec.
// It returns the recovery set, the epoch statement and its epoch that follow. cur is never changed.
// A genesis comes only from the pin. The proof must verify under the held set after the adoption.
func adoptKeys(cur *State, s spec.Spec, env string, cells map[string]record.Cell, o acceptOpts) (*keyset.Held, []byte, uint64, error) {
	held := cur.Recovery
	if held == nil {
		held = o.pin
	}
	statement, epoch := cur.Statement, cur.Epoch
	if held == nil {
		return nil, statement, epoch, nil
	}
	if cur.Recovery != nil && o.pin != nil && cur.Recovery.Set.Version == o.pin.Set.Version &&
		cur.Recovery.PayloadSHA256 != o.pin.PayloadSHA256 {
		return nil, nil, 0, &keyRefusal{reason: mgmtapi.ReasonKeysetInvalid, detail: keyset.DetailConflict,
			err: errors.New("held recovery set at version 1.1 differs from the pin")}
	}
	var chain []keyset.Held
	seen := map[string]bool{}
	for _, e := range s.Cells {
		for _, raw := range cells[e.Name].KeySets {
			h, _, err := keyset.Parse(raw)
			if err != nil || h.Set.Class != keyset.ClassRecovery || seen[h.PayloadSHA256] {
				continue
			}
			seen[h.PayloadSHA256] = true
			chain = append(chain, h)
		}
	}
	slices.SortFunc(chain, func(a, b keyset.Held) int { return a.Set.Version.Compare(b.Set.Version) })
	follow := func(from *keyset.Held) (*keyset.Held, error) {
		held := from
		for _, h := range chain {
			if h.Set.Version.Compare(held.Set.Version) < 0 {
				continue
			}
			t := keyset.Trust{Recovery: held, Epoch: epoch, Statement: statement}
			if st, err := keyset.ParseStatement(s.EpochProof, env, *held); err == nil && st.Epoch > t.Epoch {
				t.Epoch, t.Statement = st.Epoch, s.EpochProof
			}
			next, _, err := keyset.Adopt(held, h.Envelope, env, t, keyset.Quorum)
			if err != nil {
				return nil, keyErr(mgmtapi.ReasonKeysetInvalid, err)
			}
			held = &next
		}
		return held, nil
	}
	var fromCurrent *keyset.Held
	fallback := false
	if cur.Recovery == nil {
		fromCurrent = o.usableCurrent(held)
	}
	if fromCurrent != nil {
		held = fromCurrent
	}
	linked, err := follow(held)
	if err != nil && fromCurrent == nil {
		if c := o.usableCurrent(held); c != nil {
			if l, cerr := follow(c); cerr == nil {
				linked, err, fromCurrent, fallback = l, nil, c, true
			}
		}
	}
	if err != nil {
		return nil, nil, 0, err
	}
	held = linked
	if len(statement) > 0 && !statementHolds(statement, env, *held, epoch) {
		statement = nil
	}
	st, err := keyset.ParseStatement(s.EpochProof, env, *held)
	floor := max(cur.Revision.Epoch, cur.Epoch)
	if cur.Recovery != nil {
		floor = max(floor, cur.Recovery.Set.Version.Epoch)
	}
	if fromCurrent != nil && s.Revision.Epoch < held.Set.Version.Epoch {
		return nil, nil, 0, &keyRefusal{reason: mgmtapi.ReasonEpochUnproven, detail: keyset.DetailLower,
			err: fmt.Errorf("spec epoch %d is below the epoch %d of the current recovery set", s.Revision.Epoch, held.Set.Version.Epoch)}
	}
	if floor > 0 && s.Revision.Epoch > floor {
		switch {
		case err != nil:
			return nil, nil, 0, keyErr(mgmtapi.ReasonEpochUnproven, err)
		case st.Epoch < s.Revision.Epoch:
			return nil, nil, 0, &keyRefusal{reason: mgmtapi.ReasonEpochUnproven, detail: keyset.DetailLower,
				err: fmt.Errorf("epoch statement: epoch %d below the epoch %d of the spec", st.Epoch, s.Revision.Epoch)}
		}
	}
	if err == nil && (st.Epoch > epoch || st.Epoch == epoch && len(statement) == 0) {
		var buf bytes.Buffer
		if json.Compact(&buf, s.EpochProof) == nil {
			statement, epoch = buf.Bytes(), st.Epoch
		}
	}
	if fromCurrent != nil && o.use != nil {
		*o.use = currentUse{fromCurrent, fallback}
	}
	return held, statement, epoch, nil
}

// statementHolds reports whether statement verifies under recovery and is the statement of the
// epoch floor. The store applies the same rule when it reads its own keys.
func statementHolds(statement []byte, env string, recovery keyset.Held, floor uint64) bool {
	st, err := keyset.ParseStatement(statement, env, recovery)
	return err == nil && st.Epoch == floor
}
