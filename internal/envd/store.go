package envd

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/mgmtapi"
	"github.com/joshwrightcodes/cell-identity-poc/internal/revoke"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
)

// The keys and annotations of the records ConfigMap.
const (
	SpecKey           = "spec-envelope.json"
	RecordSuffix      = ".dsse.json"
	AnnotationEpoch   = "poc.internal/spec-epoch"
	AnnotationCounter = "poc.internal/spec-counter"
	AnnotationKeySHA  = "poc.internal/spec-key-sha256"
	// RevocationsKey holds the held overlay: a JSON array of entry envelopes, sorted by cell. The
	// key is present only while the overlay holds an entry.
	RevocationsKey = "local-revocations.json"
	// KeysetsKey holds the envelope of the held recovery set, and EpochKey the epoch floor with the
	// held epoch statement. Each key is present only while envd holds the value.
	KeysetsKey = "keysets.json"
	EpochKey   = "epoch.json"
)

// StoreOption changes a store that NewConfigMapStore returns.
type StoreOption func(*configMapStore)

// WithOperatorKeys makes the store read the held overlay of RevocationsKey: each envelope must verify
// under the keys that keys returns and name the env of the store. Without it, the key is a stray key.
func WithOperatorKeys(keys func() []ed25519.PublicKey) StoreOption {
	return func(s *configMapStore) { s.operatorKeys = keys }
}

// ErrStateUnverifiable means the stored state carries the fingerprint of the pinned key but does
// not verify. Load never replaces such a state with an empty one, because that would drop the marks.
var ErrStateUnverifiable = errors.New(mgmtapi.ReasonStateUnverifiable)

// ErrStoreNewer means the stored state holds a verified revision above the one to save. Save never
// writes a lower revision over a higher one.
var ErrStoreNewer = errors.New("stored revision is above the revision to save")

// maxSaveAttempts bounds the read-and-write cycles of one Save against concurrent writers.
const maxSaveAttempts = 3

// Store keeps the accepted state.
type Store interface {
	// Load returns the stored state, Empty() when there is none, or an error that wraps
	// ErrStateUnverifiable.
	Load(ctx context.Context) (*State, error)
	// Save writes s as the whole content of the store. It writes against the version that it last
	// read and refuses to lower a verified stored revision.
	Save(ctx context.Context, s *State) error
	// Replace writes s like Save, but without the check on the stored revision. envd uses it only
	// when it has refused the stored state.
	Replace(ctx context.Context, s *State) error
	// Peek returns the verified stored state and whether the stored content is exactly the canonical
	// form of that state, with no extra keys. The caller owns the returned state. A stored state that
	// does not verify gives an error that wraps ErrStateUnverifiable.
	Peek(ctx context.Context) (live *State, clean bool, err error)
}

type configMapStore struct {
	c         kubernetes.Interface
	namespace string
	name      string
	env       string
	keys      []ed25519.PublicKey
	pin       string
	log       *slog.Logger
	// operatorKeys is nil when the store does not read the overlay.
	operatorKeys func() []ed25519.PublicKey
}

// KeyFingerprint returns the lowercase hex SHA-256 of the pinned keys, joined in order.
func KeyFingerprint(keys []ed25519.PublicKey) string {
	h := sha256.New()
	for _, k := range keys {
		h.Write(k)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// NewConfigMapStore returns a Store on the ConfigMap namespace/name. Load gives Empty() for an
// absent ConfigMap, and for one whose spec does not verify under the pinned keys and whose key
// annotation differs from the pin. A stored spec that verifies is kept, whatever the annotation says.
// A state that does not verify and carries the pin gives an error that wraps ErrStateUnverifiable.
// When the pin differs, Load returns an empty state that keeps the stored revision as its mark and the
// stored recovery set and statement.
func NewConfigMapStore(c kubernetes.Interface, namespace, name, env string, keys []ed25519.PublicKey, log *slog.Logger, opts ...StoreOption) Store {
	s := &configMapStore{c: c, namespace: namespace, name: name, env: env, keys: keys, pin: KeyFingerprint(keys), log: log}
	for _, o := range opts {
		o(s)
	}
	return s
}

// overlayJSON returns the canonical form of the held overlay of RevocationsKey.
func overlayJSON(h revoke.Held) string {
	// A list of compact envelopes always encodes.
	raw, _ := json.Marshal(h.Envelopes())
	return string(raw)
}

func unverifiable(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrStateUnverifiable, clip(fmt.Sprintf(format, args...)))
}

// decode verifies the content of cm. The spec comes first, and only the records that it indexes are
// read. clean is false when the ConfigMap holds anything else, or annotations that do not match.
func (s *configMapStore) decode(cm *corev1.ConfigMap) (st *State, clean bool, err error) {
	raw, ok := cm.Data[SpecKey]
	if !ok {
		return nil, false, unverifiable("configmap %s/%s has no %s", s.namespace, s.name, SpecKey)
	}
	sp, _, err := spec.Verify([]byte(raw), s.keys)
	if err != nil {
		return nil, false, unverifiable("configmap %s/%s: %v", s.namespace, s.name, err)
	}
	b := mgmtapi.SpecBundle{Spec: json.RawMessage(raw), Records: map[string]json.RawMessage{}}
	want := map[string]bool{SpecKey: true}
	for _, e := range sp.Cells {
		want[e.Name+RecordSuffix] = true
		if v, ok := cm.Data[e.Name+RecordSuffix]; ok {
			b.Records[e.Name] = json.RawMessage(v)
		}
	}
	st, _, _, err = acceptRecords(Empty(), b, s.env, s.keys, acceptOpts{trusted: true})
	if err != nil {
		return nil, false, unverifiable("configmap %s/%s: %v", s.namespace, s.name, err)
	}
	keysClean := true
	st.Recovery, st.Statement, st.Epoch = s.heldKeys(cm)
	if st.Recovery != nil {
		want[KeysetsKey] = true
		keysClean = cm.Data[KeysetsKey] == string(st.Recovery.Envelope)
	}
	if st.Epoch > 0 || len(st.Statement) > 0 {
		want[EpochKey] = true
		keysClean = keysClean && cm.Data[EpochKey] == epochJSON(st)
	}
	overlayClean := true
	if raw, ok := cm.Data[RevocationsKey]; ok && s.operatorKeys != nil {
		want[RevocationsKey] = true
		st.Revocations, overlayClean = s.decodeOverlay(raw)
	}
	clean = overlayClean && keysClean && len(cm.BinaryData) == 0 && len(cm.Data) == len(want) &&
		cm.Annotations[AnnotationKeySHA] == s.pin &&
		cm.Annotations[AnnotationEpoch] == strconv.FormatUint(st.Revision.Epoch, 10) &&
		cm.Annotations[AnnotationCounter] == strconv.FormatUint(st.Revision.Counter, 10)
	return st, clean, nil
}

// epochDoc is the content of EpochKey: the epoch floor and, while the held recovery set verifies it,
// the statement of that epoch.
type epochDoc struct {
	Epoch     uint64          `json:"epoch"`
	Statement json.RawMessage `json:"statement,omitempty"`
}

// epochJSON returns the canonical content of EpochKey for st.
func epochJSON(st *State) string {
	raw, _ := json.Marshal(epochDoc{Epoch: st.Epoch, Statement: st.Statement})
	return string(raw)
}

// heldKeys reads the recovery set, the statement and the epoch floor that cm keeps. A value that does
// not parse reads as absent. The statement counts only when the stored recovery set verifies it for
// the floor, the same rule that adoptKeys applies.
func (s *configMapStore) heldKeys(cm *corev1.ConfigMap) (*keyset.Held, []byte, uint64) {
	var doc epochDoc
	if raw, ok := cm.Data[EpochKey]; ok {
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			doc = epochDoc{}
		}
	}
	raw, ok := cm.Data[KeysetsKey]
	if !ok {
		return nil, nil, doc.Epoch
	}
	h, _, err := keyset.Parse([]byte(raw))
	if err != nil || h.Set.Class != keyset.ClassRecovery || h.Set.Env != s.env {
		return nil, nil, doc.Epoch
	}
	if len(doc.Statement) == 0 || !statementHolds(doc.Statement, s.env, h, doc.Epoch) {
		return &h, nil, doc.Epoch
	}
	return &h, []byte(doc.Statement), doc.Epoch
}

// maxStoredOverlayBytes bounds the stored overlay that decodeOverlay parses. The canonical form of
// revoke.MaxHeld entries takes at most half of it.
const maxStoredOverlayBytes = 2 * revoke.MaxHeld * revoke.MaxCanonicalBytes

// decodeOverlay reads the stored overlay with revoke.Load, which applies no stale rule. It returns the
// entries that verify, and whether raw is exactly the canonical form of a non-empty overlay. A value
// above maxStoredOverlayBytes or a list of more than revoke.MaxHeld items gives no entries and is not
// clean, so the puller writes back the overlay that it holds.
func (s *configMapStore) decodeOverlay(raw string) (revoke.Held, bool) {
	if len(raw) > maxStoredOverlayBytes {
		return nil, false
	}
	var list []json.RawMessage
	if err := json.Unmarshal([]byte(raw), &list); err != nil || len(list) > revoke.MaxHeld {
		return nil, false
	}
	envelopes := make([][]byte, 0, len(list))
	for _, e := range list {
		envelopes = append(envelopes, e)
	}
	held, refusals := revoke.Load(envelopes, s.operatorKeys(), s.env)
	if len(held) == 0 {
		return nil, false
	}
	return held, len(refusals) == 0 && raw == overlayJSON(held)
}

func (s *configMapStore) get(ctx context.Context) (*corev1.ConfigMap, error) {
	cm, err := s.c.CoreV1().ConfigMaps(s.namespace).Get(ctx, s.name, metav1.GetOptions{})
	if err != nil && !apierrors.IsNotFound(err) {
		return nil, fmt.Errorf("read configmap %s/%s: %w", s.namespace, s.name, err)
	}
	if err != nil {
		return nil, nil
	}
	return cm, nil
}

func (s *configMapStore) Load(ctx context.Context) (*State, error) {
	cm, err := s.get(ctx)
	if err != nil {
		return nil, err
	}
	if cm == nil {
		return Empty(), nil
	}
	st, _, err := s.decode(cm)
	if err == nil {
		return st, nil
	}
	if got := cm.Annotations[AnnotationKeySHA]; got != s.pin {
		kept := Empty()
		kept.Revision = storedRevision(cm)
		kept.Recovery, kept.Statement, kept.Epoch = s.heldKeys(cm)
		s.log.Warn("state_key_changed", "configmap", s.namespace+"/"+s.name, "stored_key_sha256", clip(got), "pinned_key_sha256", s.pin,
			"kept_epoch", kept.Revision.Epoch, "kept_counter", kept.Revision.Counter)
		return kept, nil
	}
	return nil, err
}

// storedRevision reads the revision that the annotations of cm name. A value that does not parse
// reads as zero.
func storedRevision(cm *corev1.ConfigMap) spec.Revision {
	e, errE := strconv.ParseUint(cm.Annotations[AnnotationEpoch], 10, 64)
	c, errC := strconv.ParseUint(cm.Annotations[AnnotationCounter], 10, 64)
	if errE != nil || errC != nil {
		return spec.Revision{}
	}
	return spec.Revision{Epoch: e, Counter: c}
}

func (s *configMapStore) Peek(ctx context.Context) (*State, bool, error) {
	cm, err := s.get(ctx)
	if err != nil {
		return nil, false, err
	}
	if cm == nil {
		return Empty(), true, nil
	}
	return s.decode(cm)
}

func (s *configMapStore) Save(ctx context.Context, st *State) error { return s.write(ctx, st, true) }

func (s *configMapStore) Replace(ctx context.Context, st *State) error {
	return s.write(ctx, st, false)
}

func (s *configMapStore) write(ctx context.Context, st *State, guard bool) error {
	if len(st.SpecEnvelope) == 0 {
		return errors.New("refusing to write a state with no spec")
	}
	data := make(map[string]string, len(st.Records)+1)
	data[SpecKey] = string(st.SpecEnvelope)
	for name, raw := range st.Records {
		data[name+RecordSuffix] = string(raw)
	}
	if len(st.Revocations) > 0 {
		data[RevocationsKey] = overlayJSON(st.Revocations)
	}
	if st.Recovery != nil {
		data[KeysetsKey] = string(st.Recovery.Envelope)
	}
	if st.Epoch > 0 || len(st.Statement) > 0 {
		data[EpochKey] = epochJSON(st)
	}
	annotations := map[string]string{
		AnnotationEpoch:   strconv.FormatUint(st.Revision.Epoch, 10),
		AnnotationCounter: strconv.FormatUint(st.Revision.Counter, 10),
		AnnotationKeySHA:  s.pin,
	}
	cms := s.c.CoreV1().ConfigMaps(s.namespace)
	var last error
	for range maxSaveAttempts {
		live, err := s.get(ctx)
		if err != nil {
			return err
		}
		if live == nil {
			_, err = cms.Create(ctx, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: s.name, Namespace: s.namespace, Annotations: annotations},
				Data:       data,
			}, metav1.CreateOptions{})
			if apierrors.IsAlreadyExists(err) {
				last = err
				continue
			}
			if err != nil {
				return fmt.Errorf("create configmap %s/%s: %w", s.namespace, s.name, err)
			}
			return nil
		}
		if stored, _, derr := s.decode(live); guard && derr == nil && stored.Revision.Compare(st.Revision) > 0 {
			return fmt.Errorf("%w: stored %v, saving %v", ErrStoreNewer, stored.Revision, st.Revision)
		}
		next := live.DeepCopy()
		next.Data = data
		next.BinaryData = nil
		if next.Annotations == nil {
			next.Annotations = map[string]string{}
		}
		for k, v := range annotations {
			next.Annotations[k] = v
		}
		_, err = cms.Update(ctx, next, metav1.UpdateOptions{})
		if apierrors.IsConflict(err) {
			last = err
			continue
		}
		if err != nil {
			return fmt.Errorf("update configmap %s/%s: %w", s.namespace, s.name, err)
		}
		return nil
	}
	return fmt.Errorf("save configmap %s/%s: still conflicting after %d attempts: %w", s.namespace, s.name, maxSaveAttempts, last)
}
