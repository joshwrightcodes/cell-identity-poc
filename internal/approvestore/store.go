// Package approvestore keeps the approver directory and the floor that celld holds in one ConfigMap.
// Celld and the harness floor rule write the ConfigMap, and each write of celld names the resource
// version that it read.
package approvestore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"

	"github.com/joshwrightcodes/cell-identity-poc/internal/approve"
	"github.com/joshwrightcodes/cell-identity-poc/internal/bundle"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
)

const (
	// markerLabel and markerValue mark the ConfigMap as written by celld, which cell:verify checks.
	markerLabel = "poc.internal/made-by"
	markerValue = "celld"

	directoryKey = "directory.json"
	floorKey     = "floor.json"
	// writeTries is how often one write reads the ConfigMap again after a lost race.
	writeTries = 3
)

// ErrWrite wraps the error of a failed ConfigMap write. The new state stays in memory, and the next
// call writes it again.
var ErrWrite = errors.New("write the approval state")

// ErrRead wraps the error of a failed ConfigMap read. The store then holds no directory.
var ErrRead = errors.New("read the approval state")

// ErrState wraps the error of a stored state that does not decode. The store then holds no
// directory, so each set fails with an error and does not apply until the ConfigMap is repaired. A
// repaired ConfigMap works at the next call.
var ErrState = errors.New("decode the approval state")

// Store keeps the held directory and the floor. The zero value of the unexported fields is ready.
// A Store must not be copied after first use.
type Store struct {
	Client          kubernetes.Interface
	Namespace, Name string
	// Env and Keys are the env of the cell and the public keys of mgmtd from the pin. HeldKeys, when
	// set, returns the keys of the held mgmt-keys set, and they replace Keys while the cell holds
	// such a set. A directory that a read finds above the held one replaces it only when it chains
	// from the held directory under these checks, which are the checks of Adopt. HeldKeys must not
	// take a lock that a caller of the store can hold.
	Env      string
	Keys     []ed25519.PublicKey
	HeldKeys func() []ed25519.PublicKey
	// Log receives approvers_store_foreign. Nil logs nothing.
	Log *slog.Logger

	mu     sync.Mutex
	loaded bool
	held   *approve.Held
	floor  bundle.Version
	// stored is what the last read or write left in the ConfigMap.
	exists     bool
	marked     bool
	rv         string
	storedHeld string
	storedFlr  bundle.Version
}

type floorFile struct {
	Floor bundle.Version `json:"floor"`
}

// read loads the ConfigMap and merges it into memory. A directory above the held one wins only when
// it is the next link of the held directory (approve.AdoptChain), and a cell that holds none takes
// the one of the ConfigMap only in its env. Any other directory stays in the ConfigMap until a write
// puts memory back. The higher floor wins. A read that fails leaves memory as it is.
func (s *Store) read(ctx context.Context) error {
	cm, err := s.Client.CoreV1().ConfigMaps(s.Namespace).Get(ctx, s.Name, metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		s.exists, s.marked, s.rv, s.storedHeld, s.storedFlr = false, false, "", "", bundle.Version{}
		s.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRead, err)
	}
	var h *approve.Held
	if raw := cm.Data[directoryKey]; raw != "" {
		parsed, _, err := approve.ParseDirectory([]byte(raw))
		if err != nil {
			return fmt.Errorf("%w: held directory: %w", ErrState, err)
		}
		h = &parsed
		if s.held == nil && s.Env != "" && parsed.Directory.Env != s.Env {
			return fmt.Errorf("%w: held directory: env %q, want %q", ErrState, parsed.Directory.Env, s.Env)
		}
	}
	var ff floorFile
	if raw := cm.Data[floorKey]; raw != "" {
		if err := record.DecodeStrict([]byte(raw), &ff); err != nil {
			return fmt.Errorf("%w: floor: %w", ErrState, err)
		}
	}
	s.exists, s.marked, s.rv, s.storedFlr = true, cm.Labels[markerLabel] == markerValue, cm.ResourceVersion, ff.Floor
	s.storedHeld = ""
	if h != nil {
		s.storedHeld = h.PayloadSHA256
	}
	switch {
	case h == nil:
	case s.held == nil:
		s.held = h
	case h.Directory.Version.Compare(s.held.Directory.Version) > 0:
		keys := s.Keys
		if s.HeldKeys != nil {
			if held := s.HeldKeys(); len(held) > 0 {
				keys = held
			}
		}
		if next, changed, err := approve.AdoptChain(s.held, [][]byte{h.Envelope}, s.Env, approve.Signers{MgmtKeys: keys}); err == nil && changed {
			s.held = &next
		} else if s.Log != nil {
			// A higher stored directory that does not chain under the held rules is foreign. The next
			// write puts the held directory over it.
			s.Log.LogAttrs(ctx, slog.LevelWarn, "approvers_store_foreign")
		}
	}
	if ff.Floor.Compare(s.floor) > 0 {
		s.floor = ff.Floor
	}
	s.loaded = true
	return nil
}

// dirty reports whether memory is ahead of the ConfigMap.
func (s *Store) dirty() bool {
	heldSHA := ""
	if s.held != nil {
		heldSHA = s.held.PayloadSHA256
	}
	return heldSHA != s.storedHeld || s.floor != s.storedFlr || (s.exists && !s.marked)
}

// flush writes memory to the ConfigMap when it is ahead. A lost race reads again and retries.
func (s *Store) flush(ctx context.Context) error {
	for range writeTries {
		if !s.dirty() {
			return nil
		}
		data := map[string]string{}
		if s.held != nil {
			data[directoryKey] = string(s.held.Envelope)
		}
		fl, err := json.Marshal(floorFile{Floor: s.floor})
		if err != nil {
			return err
		}
		data[floorKey] = string(fl)
		cm := &corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Namespace: s.Namespace, Name: s.Name, ResourceVersion: s.rv, Labels: map[string]string{markerLabel: markerValue}},
			Data:       data,
		}
		cms := s.Client.CoreV1().ConfigMaps(s.Namespace)
		var out *corev1.ConfigMap
		if s.exists {
			out, err = cms.Update(ctx, cm, metav1.UpdateOptions{})
		} else {
			out, err = cms.Create(ctx, cm, metav1.CreateOptions{})
		}
		switch {
		case err == nil:
			s.exists, s.marked, s.rv, s.storedFlr = true, true, out.ResourceVersion, s.floor
			s.storedHeld = ""
			if s.held != nil {
				s.storedHeld = s.held.PayloadSHA256
			}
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
// while memory holds nothing from the ConfigMap, so a cell fails closed at the start. A failed
// write is returned for the caller to log.
func (s *Store) prepare(ctx context.Context) (writeErr error, err error) {
	if rerr := s.read(ctx); rerr != nil && !s.loaded {
		return nil, rerr
	}
	if s.loaded {
		writeErr = s.flush(ctx)
	}
	return writeErr, nil
}

func copyHeld(h *approve.Held) *approve.Held {
	if h == nil {
		return nil
	}
	c := *h
	c.Envelope = bytes.Clone(h.Envelope)
	return &c
}

// Held returns the held directory, or nil while the cell holds none.
func (s *Store) Held(ctx context.Context) (*approve.Held, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return nil, err
	}
	return copyHeld(s.held), nil
}

// Floor returns the floor, the lowest set version that the cell takes. It is the zero version when
// the cell holds none.
func (s *Store) Floor(ctx context.Context) (bundle.Version, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return bundle.Version{}, err
	}
	return s.floor, nil
}

// Current returns the held version from memory, with no read. It is false while memory holds none.
func (s *Store) Current() (bundle.Version, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held == nil {
		return bundle.Version{}, false
	}
	return s.held.Directory.Version, true
}

// RaiseFloor raises the floor to v. A version at or below the floor changes nothing, so the floor
// never falls. A failed write keeps the new floor in memory and returns an error that wraps ErrWrite.
func (s *Store) RaiseFloor(ctx context.Context, v bundle.Version) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	werr, err := s.prepare(ctx)
	if err != nil {
		return err
	}
	if v.Compare(s.floor) > 0 {
		s.floor = v
	}
	if err := s.flush(ctx); err != nil {
		return err
	}
	return werr
}

// chainOf decodes the approvers field of a record: a JSON array of directory envelopes.
func chainOf(field []byte) ([][]byte, error) {
	var raw []json.RawMessage
	if err := json.Unmarshal(field, &raw); err != nil {
		return nil, fmt.Errorf("%w directory chain: %v", record.ErrDecode, err)
	}
	out := make([][]byte, len(raw))
	for i, r := range raw {
		out[i] = r
	}
	return out, nil
}

// Adopt applies the approvers field of a signed record to the held directory. The field holds the
// directory envelopes that follow the genesis, oldest first, and AdoptChain applies them in order.
// A store that holds no directory refuses with detail unpinned, because only the pin seeds a
// directory. It reports whether the held directory changed. A failed write keeps the directory in
// memory and returns true with an error that wraps ErrWrite; the next call writes it again.
func (s *Store) Adopt(ctx context.Context, field []byte, env string, signers approve.Signers) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return false, err
	}
	chain, err := chainOf(field)
	if err != nil {
		return false, err
	}
	return s.apply(ctx, chain, env, signers)
}

// Pin applies the directory of the render pin. A store that holds none takes it on trust at any
// version. A store that holds a directory treats a pin above it as one more change, so the change
// rule applies, and a pin at or below the held version changes nothing.
func (s *Store) Pin(ctx context.Context, envelope []byte, env string, signers approve.Signers) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.prepare(ctx); err != nil {
		return false, err
	}
	if s.held == nil {
		h, err := approve.TrustPin(envelope, env)
		if err != nil {
			return false, err
		}
		s.held = &h
		return true, s.flush(ctx)
	}
	return s.apply(ctx, [][]byte{envelope}, env, signers)
}

func (s *Store) apply(ctx context.Context, chain [][]byte, env string, signers approve.Signers) (bool, error) {
	next, changed, err := approve.AdoptChain(s.held, chain, env, signers)
	if err != nil {
		return false, err
	}
	if changed {
		s.held = &next
	}
	if err := s.flush(ctx); err != nil {
		return changed, err
	}
	return changed, nil
}
