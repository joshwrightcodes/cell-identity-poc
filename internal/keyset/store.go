package keyset

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"sync/atomic"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
)

const (
	// KeysetsKey holds the held envelope of each class, and EpochKey holds the epoch floor with the
	// held statement.
	KeysetsKey = "keysets.json"
	EpochKey   = "epoch.json"

	markerLabel = "poc.internal/made-by"
	markerValue = "celld"
	// writeTries is how often one write reads the ConfigMap again after a lost race.
	writeTries = 3
)

// ErrWrite wraps the error of a failed ConfigMap write. The new state stays in memory, and the next
// call writes it again.
var ErrWrite = errors.New("write the key set state")

// ErrRead wraps the error of a failed ConfigMap read while memory holds nothing from it.
var ErrRead = errors.New("read the key set state")

// ErrState wraps the error of a stored state that does not decode. The store then takes nothing from
// the ConfigMap until it is repaired.
var ErrState = errors.New("decode the key set state")

// Directory gives the held approver directory, which the planned mgmt-keys rule needs.
type Directory interface {
	Held(ctx context.Context) (*approve.Held, error)
}

// Store keeps the held key sets and the epoch of one cell in a ConfigMap. Only the cell daemon writes
// the ConfigMap, and each write names the resource version that it read. A Store must not be copied
// after first use.
type Store struct {
	Client          kubernetes.Interface
	Namespace, Name string
	// Env is the environment of the cell. A stored set of another env is a state error.
	Env string
	// Directory is the held approver directory. Nil means the cell holds none.
	Directory Directory
	// Log receives keyset_store_foreign. Nil logs nothing.
	Log *slog.Logger

	mu     sync.Mutex
	loaded bool
	sets   map[string]*Held
	// mgmtKeys is the key list of the held mgmt-keys set, which a reader takes with no lock.
	mgmtKeys atomic.Pointer[[]ed25519.PublicKey]
	// floor is the highest epoch that a statement proved. statement is the envelope of that
	// statement, or nil while the held recovery set does not verify it.
	floor     uint64
	statement []byte

	exists bool
	marked bool
	rv     string
	stored map[string]string
}

// epochDoc is the content of EpochKey.
type epochDoc struct {
	Epoch     uint64          `json:"epoch"`
	Statement json.RawMessage `json:"statement,omitempty"`
}

func compact(envelope []byte) []byte {
	var buf bytes.Buffer
	if json.Compact(&buf, envelope) != nil {
		return bytes.Clone(envelope)
	}
	return buf.Bytes()
}

// statementHolds reports whether statement verifies under recovery and is the statement of floor.
// The in-memory adoption and the reload apply the same rule.
func statementHolds(statement []byte, env string, recovery Held, floor uint64) bool {
	if len(statement) == 0 || floor == 0 {
		return false
	}
	st, err := ParseStatement(statement, env, recovery)
	return err == nil && st.Epoch == floor
}

// settle drops a statement that the held recovery set no longer verifies. The floor stays.
func (s *Store) settle() {
	s.publishMgmtKeys()
	rec := s.sets[ClassRecovery]
	if len(s.statement) > 0 && (rec == nil || !statementHolds(s.statement, s.Env, *rec, s.floor)) {
		s.statement = nil
	}
}

// publishMgmtKeys stores the keys of the held mgmt-keys set for HeldMgmtKeys.
func (s *Store) publishMgmtKeys() {
	var keys []ed25519.PublicKey
	if h := s.sets[ClassMgmtKeys]; h != nil {
		keys = MgmtKeys(*h)
	}
	s.mgmtKeys.Store(&keys)
}

// HeldMgmtKeys returns the keys of the held mgmt-keys set as of the last change in memory, or nil while the cell holds none. It takes no
// lock, so the approver directory store can call it while this store calls the directory.
func (s *Store) HeldMgmtKeys() []ed25519.PublicKey {
	if k := s.mgmtKeys.Load(); k != nil {
		return *k
	}
	return nil
}

func (s *Store) decodeStored(cm *corev1.ConfigMap) (map[string]*Held, epochDoc, error) {
	sets := map[string]*Held{}
	if raw := cm.Data[KeysetsKey]; raw != "" {
		var m map[string]json.RawMessage
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			return nil, epochDoc{}, fmt.Errorf("%w: %s: %v", ErrState, KeysetsKey, err)
		}
		for class, env := range m {
			h, _, err := Parse(env)
			if err != nil || h.Set.Class != class || (s.Env != "" && h.Set.Env != s.Env) {
				return nil, epochDoc{}, fmt.Errorf("%w: %s: class %q does not hold a key set of this env", ErrState, KeysetsKey, class)
			}
			sets[class] = &h
		}
	}
	var doc epochDoc
	if raw := cm.Data[EpochKey]; raw != "" {
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			return nil, epochDoc{}, fmt.Errorf("%w: %s: %v", ErrState, EpochKey, err)
		}
	}
	return sets, doc, nil
}

// read loads the ConfigMap and merges it into memory. A stored set takes the place of a missing one on
// trust, because only this store writes the ConfigMap. A stored set above the held one replaces it
// only through the change rule. The higher floor wins. A read that fails leaves memory as it is.
func (s *Store) read(ctx context.Context) error {
	if s.sets == nil {
		s.sets = map[string]*Held{}
	}
	cm, err := s.Client.CoreV1().ConfigMaps(s.Namespace).Get(ctx, s.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		s.exists, s.marked, s.rv, s.stored = false, false, "", nil
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRead, err)
	}
	sets, doc, err := s.decodeStored(cm)
	if err != nil {
		return err
	}
	s.exists, s.marked, s.rv = true, cm.Labels[markerLabel] == markerValue, cm.ResourceVersion
	s.stored = maps.Clone(cm.Data)
	for class, h := range sets {
		if s.sets[class] == nil {
			s.sets[class] = h
		}
	}
	// A stored epoch above memory raises the floor, and the stored statement counts only while the
	// held recovery set verifies it. The adoption in memory drops a statement by the same rule.
	if doc.Epoch > s.floor {
		s.floor, s.statement = doc.Epoch, nil
	}
	if s.statement == nil && len(doc.Statement) > 0 && doc.Epoch == s.floor {
		s.statement = compact(doc.Statement)
	}
	s.settle()
	for _, class := range []string{ClassRecovery, ClassMgmtKeys, ClassEnvRoots} {
		h, cur := sets[class], s.sets[class]
		if h != nil && cur != nil && h.Set.Version.Compare(cur.Set.Version) > 0 {
			if next, ok := s.tryChange(ctx, cur, h.Envelope); ok {
				s.sets[class] = &next
				s.settle()
			} else if s.Log != nil {
				// A higher stored set that does not chain under the held rules is foreign. The next
				// write puts the held set over it.
				s.Log.LogAttrs(ctx, slog.LevelWarn, "keyset_store_foreign", slog.String("class", class))
			}
		}
	}
	s.loaded = true
	return nil
}

// tryChange applies one stored envelope as a change of held.
func (s *Store) tryChange(ctx context.Context, held *Held, envelope []byte) (Held, bool) {
	t := s.trust(ctx)
	next, changed, err := adoptAny(held, envelope, s.Env, t)
	return next, err == nil && changed
}

// adoptAny applies a change in the signer mode that fits it. A mgmt-keys set tries the planned rule
// and then the quorum, because a held set cannot tell which of them signed it.
func adoptAny(held *Held, envelope []byte, env string, t Trust) (Held, bool, error) {
	if held == nil || held.Set.Class != ClassMgmtKeys {
		return Adopt(held, envelope, env, t, Quorum)
	}
	next, changed, err := Adopt(held, envelope, env, t, Planned)
	if err == nil {
		return next, changed, nil
	}
	next, changed, qerr := Adopt(held, envelope, env, t, Quorum)
	if qerr == nil {
		return next, changed, nil
	}
	if Detail(err) != DetailSigners {
		return Held{}, false, err
	}
	return Held{}, false, qerr
}

func clone(h *Held) *Held {
	if h == nil {
		return nil
	}
	c := *h
	c.Envelope = bytes.Clone(h.Envelope)
	return &c
}

// trust returns what a change is checked against. Epoch and Statement are set only while the held
// recovery set verifies the statement.
func (s *Store) trust(ctx context.Context) Trust {
	t := Trust{Recovery: clone(s.sets[ClassRecovery])}
	if len(s.statement) > 0 {
		t.Epoch, t.Statement = s.floor, bytes.Clone(s.statement)
	}
	if s.Directory != nil {
		if d, err := s.Directory.Held(ctx); err == nil {
			t.Directory = d
		}
	}
	return t
}

// desired returns the ConfigMap data that memory implies.
func (s *Store) desired() map[string]string {
	data := map[string]string{}
	if len(s.sets) > 0 {
		m := map[string]json.RawMessage{}
		for class, h := range s.sets {
			m[class] = h.Envelope
		}
		raw, _ := json.Marshal(m)
		data[KeysetsKey] = string(raw)
	}
	if s.floor > 0 || len(s.statement) > 0 {
		raw, _ := json.Marshal(epochDoc{Epoch: s.floor, Statement: s.statement})
		data[EpochKey] = string(raw)
	}
	return data
}

func (s *Store) dirty(data map[string]string) bool {
	if len(data) == 0 && !s.exists {
		return false
	}
	return !maps.Equal(data, s.stored) || (s.exists && !s.marked)
}

// flush writes memory to the ConfigMap when it is ahead. A lost race reads again and retries.
func (s *Store) flush(ctx context.Context) error {
	for range writeTries {
		data := s.desired()
		if !s.dirty(data) {
			return nil
		}
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: s.Name, ResourceVersion: s.rv, Labels: map[string]string{markerLabel: markerValue}},
			Data:       data,
		}
		cms := s.Client.CoreV1().ConfigMaps(s.Namespace)
		var out *corev1.ConfigMap
		var err error
		if s.exists {
			out, err = cms.Update(ctx, cm, metav1.UpdateOptions{FieldManager: "celld"})
		} else {
			out, err = cms.Create(ctx, cm, metav1.CreateOptions{FieldManager: "celld"})
		}
		switch {
		case err == nil:
			s.exists, s.marked, s.rv, s.stored = true, true, out.ResourceVersion, data
			return nil
		case apierrors.IsConflict(err), apierrors.IsAlreadyExists(err), apierrors.IsNotFound(err) && s.exists:
			if err := s.read(ctx); err != nil {
				return fmt.Errorf("%w: %v", ErrWrite, err)
			}
		default:
			return fmt.Errorf("%w: %w", ErrWrite, err)
		}
	}
	return fmt.Errorf("%w: lost the race %d times", ErrWrite, writeTries)
}

// prepare reads the ConfigMap and writes memory that is ahead of it. A failed read is an error only
// while memory holds nothing from the ConfigMap, so a cell fails closed at the start.
func (s *Store) prepare(ctx context.Context) (writeErr error, err error) {
	if rerr := s.read(ctx); rerr != nil && !s.loaded {
		return nil, rerr
	}
	if s.loaded {
		writeErr = s.flush(ctx)
	}
	return writeErr, nil
}

// Held returns what the cell holds for a change check: the recovery set, the approver directory, and
// the epoch with its statement. Epoch is 0 while the held recovery set verifies no statement.
func (s *Store) Held(ctx context.Context) (Trust, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return Trust{}, err
	}
	return s.trust(ctx), nil
}

// Set returns the held set of a class, or nil while the cell holds none.
func (s *Store) Set(ctx context.Context, class string) (*Held, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return nil, err
	}
	return clone(s.sets[class]), nil
}

// Signers returns the signers of the held sets for a directory change. MgmtKeys is empty while the
// cell holds no mgmt-keys set.
func (s *Store) Signers(ctx context.Context) (approve.Signers, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return approve.Signers{}, err
	}
	var sg approve.Signers
	if h := s.sets[ClassMgmtKeys]; h != nil {
		sg.MgmtKeys = MgmtKeys(*h)
	}
	if h := s.sets[ClassRecovery]; h != nil {
		sg.Recovery = RecoveryKeys(*h)
	}
	if len(s.statement) > 0 {
		sg.Epoch = s.floor
	}
	return sg, nil
}

// MgmtKeyList returns the held mgmt-keys keys, or nil while the cell holds none.
func (s *Store) MgmtKeyList(ctx context.Context) ([]ed25519.PublicKey, error) {
	sg, err := s.Signers(ctx)
	return sg.MgmtKeys, err
}

// Current returns the held version of a class from memory, with no read.
func (s *Store) Current(class string) (Version, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.sets[class]; h != nil {
		return h.Set.Version, true
	}
	return Version{}, false
}

// Versions returns the held version of each class from memory, with no read.
func (s *Store) Versions() map[string]Version {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]Version{}
	for class, h := range s.sets {
		out[class] = h.Set.Version
	}
	return out
}

// PayloadSHA returns the payload digest of the held set of a class from memory, or the empty string.
func (s *Store) PayloadSHA(class string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if h := s.sets[class]; h != nil {
		return h.PayloadSHA256
	}
	return ""
}

// StatementMissing reports whether the epoch floor is above zero while the held recovery set verifies
// no statement for it. It is a state after a rotation of a signer of the statement, not a refusal.
func (s *Store) StatementMissing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.floor > 0 && len(s.statement) == 0
}

// Epoch returns the epoch floor from memory, with no read. It is 0 until a statement raises it.
func (s *Store) Epoch() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.floor
}

// Adopt applies a key set envelope to the held set of its class. A class that the cell holds no set
// of takes only its pin. A mgmt-keys set tries the planned rule and then the quorum. It reports whether
// the held set changed. A failed write keeps the set in memory and returns true with an error that
// wraps ErrWrite; the next call writes it again.
func (s *Store) Adopt(ctx context.Context, envelope []byte, env string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return false, err
	}
	h, _, err := Parse(envelope)
	if err != nil {
		return false, err
	}
	next, changed, err := adoptAny(s.sets[h.Set.Class], envelope, env, s.trust(ctx))
	if err != nil {
		return false, err
	}
	if !changed {
		return false, nil
	}
	next.Envelope = compact(next.Envelope)
	s.sets[h.Set.Class] = &next
	s.settle()
	return true, s.flush(ctx)
}

// AdoptStatement applies an epoch statement. The held recovery set must verify it with three
// signatures. A statement above the floor raises the floor. A statement at the floor takes the place
// of a statement that the held recovery set no longer verifies. It reports whether memory changed.
func (s *Store) AdoptStatement(ctx context.Context, envelope []byte, env string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return false, err
	}
	rec := s.sets[ClassRecovery]
	if rec == nil {
		return false, refuse(DetailQuorum, "epoch statement: no held recovery set")
	}
	st, err := ParseStatement(envelope, env, *rec)
	if err != nil {
		return false, err
	}
	floor := s.floor
	for _, h := range s.sets {
		floor = max(floor, h.Set.Version.Epoch)
	}
	switch {
	case st.Epoch < floor:
		return false, refuse(DetailLower, "epoch statement: epoch %d below the held epoch %d", st.Epoch, floor)
	case st.Epoch == s.floor && len(s.statement) > 0:
		return false, nil
	}
	s.floor, s.statement = st.Epoch, compact(envelope)
	return true, s.flush(ctx)
}

// Pin takes the first set of a class from its pin, on trust, while the cell holds none. check tests
// the set against the pin files of the cell. A pin never replaces a held set. A held set at the version of the
// pin with another payload is a conflict.
func (s *Store) Pin(ctx context.Context, envelope []byte, env string, check func(Held) error) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return false, err
	}
	h, _, err := Parse(envelope)
	if err != nil {
		return false, err
	}
	if h.Set.Env != env {
		return false, refuse(DetailEnv, "pin: env %q, want %q", h.Set.Env, env)
	}
	if cur := s.sets[h.Set.Class]; cur != nil {
		if cur.Set.Version == h.Set.Version && cur.PayloadSHA256 != h.PayloadSHA256 {
			return false, refuse(DetailConflict, "pin: held %s set at version %d.%d differs from the pin", h.Set.Class, cur.Set.Version.Epoch, cur.Set.Version.Counter)
		}
		return false, nil
	}
	if check != nil {
		if err := check(h); err != nil {
			return false, err
		}
	}
	h.Envelope = compact(h.Envelope)
	s.sets[h.Set.Class] = &h
	s.publishMgmtKeys()
	return true, s.flush(ctx)
}

// MatchOpKeys returns a pin check for the mgmt-keys class: one key of the set must be an operation
// key of the pin. A set of another class fails.
func MatchOpKeys(opKeys []ed25519.PublicKey) func(Held) error {
	return func(h Held) error {
		if h.Set.Class != ClassMgmtKeys {
			return refuse(DetailClass, "pin: class %q takes no operation key match", h.Set.Class)
		}
		for _, k := range MgmtKeys(h) {
			if slices.ContainsFunc(opKeys, func(o ed25519.PublicKey) bool { return k.Equal(o) }) {
				return nil
			}
		}
		return refuse(DetailSigners, "pin: no key of the mgmt-keys set is an operation key of the pin")
	}
}

// MatchRoots returns a pin check for the env-roots class: the roots of the set must equal the roots
// of the trust bundle file. A set of another class fails.
func MatchRoots(bundle []*x509.Certificate) func(Held) error {
	return func(h Held) error {
		if h.Set.Class != ClassEnvRoots {
			return refuse(DetailClass, "pin: class %q takes no root match", h.Set.Class)
		}
		roots, err := Roots(h)
		if err != nil {
			return refuse(DetailShape, "pin: %v", err)
		}
		if len(roots) != len(bundle) {
			return refuse(DetailSigners, "pin: the env-roots set holds %d roots and the trust bundle file %d", len(roots), len(bundle))
		}
		for _, r := range roots {
			if !slices.ContainsFunc(bundle, func(b *x509.Certificate) bool { return r.Equal(b) }) {
				return refuse(DetailSigners, "pin: a root of the env-roots set is not in the trust bundle file")
			}
		}
		return nil
	}
}

// MatchClass returns a pin check that the set holds class, so that a pin file of one class cannot
// carry a set of another.
func MatchClass(class string, next func(Held) error) func(Held) error {
	return func(h Held) error {
		if h.Set.Class != class {
			return refuse(DetailClass, "pin: the file of class %q holds a set of class %q", class, h.Set.Class)
		}
		if next == nil {
			return nil
		}
		return next(h)
	}
}
