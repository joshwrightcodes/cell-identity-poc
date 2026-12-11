package hostsvc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
)

const (
	specFile = "spec.json"
	// maxSeenSteps is the number of step IDs that the store remembers after a spec indexed them.
	maxSeenSteps = 256
)

// IndexState tells how the newest spec indexes a step.
type IndexState int

const (
	// IndexMatch means the newest spec indexes the step ID and the digest of the envelope.
	IndexMatch IndexState = iota
	// IndexResign means the newest spec indexes the step ID with another digest: a re-signed envelope.
	IndexResign
	// IndexDropped means an earlier spec indexed the step ID and the newest one does not.
	IndexDropped
	// IndexAbsent means no spec indexed the step ID that this host has seen.
	IndexAbsent
)

type storedSpec struct {
	Envelope string `json:"envelope"`
	SignedBy string `json:"signedBy"`
}

// SpecStore keeps the newest verified spec that the management plane sent, in dir/spec.json.
type SpecStore struct {
	dir  string
	keys func() []ed25519.PublicKey
	env  string
	log  *slog.Logger

	recovery RecoverySource

	mu     sync.Mutex
	cur    *spec.Spec
	sha    string
	signer string
	seen   []string
	subs   []chan spec.Spec
}

// OpenSpecStore loads dir/spec.json. A stored spec that no key verifies any more is ignored, and
// the next Put replaces it. keys supplies the trusted public keys at each call. With WithRecovery,
// a stored spec whose epoch no quorum statement in the spec proves is ignored in the same way.
func OpenSpecStore(dir string, keys func() []ed25519.PublicKey, env string, opts ...StoreOption) (*SpecStore, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("spec directory: %w", err)
	}
	s := &SpecStore{dir: dir, keys: keys, env: env, log: slog.Default()}
	for _, o := range opts {
		o(s)
	}
	data, err := os.ReadFile(filepath.Join(dir, specFile))
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read spec: %w", err)
	}
	var st storedSpec
	if err := json.Unmarshal(data, &st); err != nil {
		s.log.Warn("spec_reset", "reason", "stored file does not parse")
		return s, nil
	}
	sp, payload, err := spec.Verify([]byte(st.Envelope), keys())
	if err != nil || sp.Env != env {
		s.log.Warn("spec_reset", "reason", "stored spec does not verify under the current keys")
		return s, nil
	}
	if err := s.checkEpoch(sp, 0); err != nil {
		s.log.Warn("spec_reset", "reason", "stored spec epoch has no recovery quorum statement", "revision", sp.Revision)
		return s, nil
	}
	s.cur, s.sha, s.signer = &sp, step.PayloadSHA256(payload), st.SignedBy
	s.noteSeen(sp)
	return s, nil
}

// SetLogger sets the logger of the store.
func (s *SpecStore) SetLogger(l *slog.Logger) {
	s.mu.Lock()
	s.log = l
	s.mu.Unlock()
}

func keySHA(k ed25519.PublicKey) string {
	sum := sha256.Sum256(k)
	return hex.EncodeToString(sum[:])
}

// Put verifies the envelope under the trusted keys and keeps it when its revision is higher than
// the stored one. The same revision with the same payload succeeds and writes nothing, but it
// notifies every subscriber like a new spec, because it shows that the management plane holds
// nothing newer, and the actor ends its start hold on it. A lower
// revision, or the same revision with another payload, gets revision_old, unless the signing key
// replaced the key of the stored spec in the trusted set: then the mark resets, as envd does. The
// errors carry a step detail: signature_invalid, payload_invalid, env_mismatch, epoch_unproven or
// revision_old. With a recovery source, a spec above the held epoch needs a statement of three
// recovery keys for its epoch, else epoch_unproven.
func (s *SpecStore) Put(envelope []byte) (spec.Spec, error) {
	keys := s.keys()
	sp, payload, err := spec.Verify(envelope, keys)
	if err != nil {
		return spec.Spec{}, &step.Error{Detail: step.DetailOf(err)}
	}
	if sp.Env != s.env {
		return spec.Spec{}, &step.Error{Detail: step.DetailEnvMismatch}
	}
	signer := ""
	for _, k := range keys {
		if _, _, err := spec.Verify(envelope, []ed25519.PublicKey{k}); err == nil {
			signer = keySHA(k)
			break
		}
	}
	sha := step.PayloadSHA256(payload)

	s.mu.Lock()
	defer s.mu.Unlock()
	var curEpoch uint64
	if s.cur != nil {
		curEpoch = s.cur.Revision.Epoch
	}
	if err := s.checkEpoch(sp, curEpoch); err != nil {
		return spec.Spec{}, err
	}
	reset := false
	if s.cur != nil {
		switch c := sp.Revision.Compare(s.cur.Revision); {
		case c == 0 && sha == s.sha:
			s.notify(*s.cur)
			return *s.cur, nil
		case c <= 0:
			if s.signerTrusted(keys) || signer == s.signer {
				return spec.Spec{}, &step.Error{Detail: step.DetailRevisionOld}
			}
			reset = true
		}
	}
	data, err := json.Marshal(storedSpec{Envelope: string(envelope), SignedBy: signer})
	if err != nil {
		return spec.Spec{}, err
	}
	if err := writeFileAtomic(filepath.Join(s.dir, specFile), data, 0o644); err != nil {
		return spec.Spec{}, fmt.Errorf("write spec: %w", err)
	}
	if reset {
		s.log.Warn("spec_reset", "reason", "signing key replaced the stored key", "from", s.cur.Revision, "to", sp.Revision)
	}
	s.cur, s.sha, s.signer = &sp, sha, signer
	s.noteSeen(sp)
	s.notify(sp)
	return sp, nil
}

// Reset moves spec.json aside as spec.json.<UTC time>, keeps the file as evidence, and forgets the
// stored spec, so that the next Put sets the mark again. It returns the new file name, and an empty
// name when the store holds no file.
func (s *SpecStore) Reset(now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	from := filepath.Join(s.dir, specFile)
	to := from + "." + now.UTC().Format("20060102T150405Z")
	var old *spec.Revision
	if s.cur != nil {
		old = &s.cur.Revision
	}
	if err := os.Rename(from, to); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			s.cur, s.sha, s.signer = nil, "", ""
			return "", nil
		}
		return "", fmt.Errorf("move spec aside: %w", err)
	}
	s.cur, s.sha, s.signer = nil, "", ""
	s.log.Warn("spec_reset", "reason", "admin", "from", old, "movedTo", filepath.Base(to))
	return filepath.Base(to), nil
}

// notify hands sp to every subscriber, in place of a spec that it has not read yet. The caller
// holds s.mu. A push that repeats the stored spec also notifies, because it shows that the
// management plane holds nothing newer.
func (s *SpecStore) notify(sp spec.Spec) {
	for _, ch := range s.subs {
		select {
		case <-ch:
		default:
		}
		ch <- sp
	}
}

// signerTrusted reports whether the key that signed the stored spec is still trusted.
func (s *SpecStore) signerTrusted(keys []ed25519.PublicKey) bool {
	return slices.ContainsFunc(keys, func(k ed25519.PublicKey) bool { return keySHA(k) == s.signer })
}

// SignerKey returns the key that signed the newest spec, when keys still holds it. has tells
// whether the store holds a spec at all.
func (s *SpecStore) SignerKey(keys []ed25519.PublicKey) (key ed25519.PublicKey, has bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return nil, false
	}
	for _, k := range keys {
		if keySHA(k) == s.signer {
			return k, true
		}
	}
	return nil, true
}

func (s *SpecStore) noteSeen(sp spec.Spec) {
	for _, e := range sp.Steps {
		if !slices.Contains(s.seen, e.StepID) {
			s.seen = append(s.seen, e.StepID)
		}
	}
	if n := len(s.seen) - maxSeenSteps; n > 0 {
		s.seen = slices.Delete(s.seen, 0, n)
	}
}

// Current returns the newest spec.
func (s *SpecStore) Current() (spec.Spec, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur == nil {
		return spec.Spec{}, false
	}
	return *s.cur, true
}

// Subscribe returns a channel that holds the newest accepted spec. A slow reader sees only the
// latest one.
func (s *SpecStore) Subscribe() <-chan spec.Spec {
	ch := make(chan spec.Spec, 1)
	s.mu.Lock()
	s.subs = append(s.subs, ch)
	s.mu.Unlock()
	return ch
}

// Index tells how the newest spec indexes the step with this ID for cell and payload digest.
func (s *SpecStore) Index(cell, id, payloadSHA string) IndexState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		for _, e := range s.cur.Steps {
			if e.StepID != id {
				continue
			}
			if e.Name == cell && e.StepSHA256 == payloadSHA {
				return IndexMatch
			}
			if e.Name == cell {
				return IndexResign
			}
		}
	}
	if slices.Contains(s.seen, id) {
		return IndexDropped
	}
	return IndexAbsent
}

// IndexedDigest returns the digest that the newest spec holds for step id, and whether it indexes
// the ID at all.
func (s *SpecStore) IndexedDigest(id string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cur != nil {
		for _, e := range s.cur.Steps {
			if e.StepID == id {
				return e.StepSHA256, true
			}
		}
	}
	return "", false
}
