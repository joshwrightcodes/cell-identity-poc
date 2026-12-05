package hostsvc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/record"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
)

// The files of a recovery directory. Both hold public data only.
const (
	// RecoveryPinFile holds the version 1.1 recovery set of the environment.
	RecoveryPinFile = "recovery.json"
	// RecoveryChainFile holds a JSON array of the recovery set envelopes, oldest first.
	RecoveryChainFile = "recovery.chain.json"
	// RecoveryCurrentFile holds the newest recovery set that sync checked against the recovery keys of the owner.
	RecoveryCurrentFile = "recovery.current.json"
)

// RecoverySource supplies the recovery genesis, the newest pinned set (nil when sync wrote none) and
// the later recovery sets. It returns a nil pin and no error while the host holds no recovery set.
type RecoverySource func() (pin, current []byte, chain [][]byte, err error)

// RecoveryFromDir reads the pin and the chain from dir at each call, so that a sync takes effect
// with no restart. An absent chain file means no later set.
func RecoveryFromDir(dir string) RecoverySource {
	return func() ([]byte, []byte, [][]byte, error) {
		pin, err := os.ReadFile(filepath.Join(dir, RecoveryPinFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, nil
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read recovery pin: %w", err)
		}
		current, err := os.ReadFile(filepath.Join(dir, RecoveryCurrentFile))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil, fmt.Errorf("read current recovery set: %w", err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, RecoveryChainFile))
		if errors.Is(err, os.ErrNotExist) {
			return pin, current, nil, nil
		}
		if err != nil {
			return nil, nil, nil, fmt.Errorf("read recovery chain: %w", err)
		}
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, nil, nil, fmt.Errorf("recovery chain: %w", err)
		}
		chain := make([][]byte, 0, len(list))
		for _, e := range list {
			chain = append(chain, e)
		}
		return pin, current, chain, nil
	}
}

// WithRecovery makes the store refuse an epoch rise that no recovery quorum statement proves.
// Without it, or while the source holds no pin, the store takes the highest epoch.
func WithRecovery(src RecoverySource) StoreOption {
	return func(s *SpecStore) { s.recovery = src }
}

// StoreOption changes how OpenSpecStore builds the store.
type StoreOption func(*SpecStore)

func parseRecoveryPin(raw []byte, env string) (keyset.Held, error) {
	h, _, err := keyset.Parse(raw)
	if err != nil {
		return keyset.Held{}, fmt.Errorf("recovery pin: %w", err)
	}
	if h.Set.Class != keyset.ClassRecovery || h.Set.Env != env ||
		h.Set.Version != (keyset.Version{Epoch: 1, Counter: 1}) || h.Set.PreviousSHA256 != "" {
		return keyset.Held{}, fmt.Errorf("recovery pin: want the version 1.1 recovery set of env %q", env)
	}
	return h, nil
}

// heldRecovery returns the recovery set that applies to sp. The base is the newer of the genesis
// and the current pin. sync checked the keys of both against the recovery keys of the owner, and the
// current pin also needs three signatures of its own keys, so a key that an older set held does
// not count once a newer pinned set is held, and the plane cannot raise the floor with a version. Each later link of the chain
// then has to pass keyset.Adopt from the held set. A link that fails is skipped, so a forged or
// non-chaining link adds no key. It returns nil while the host holds no pin.
func (s *SpecStore) heldRecovery(sp spec.Spec) (*keyset.Held, error) {
	if s.recovery == nil {
		return nil, nil
	}
	rawPin, rawCurrent, rawChain, err := s.recovery()
	if err != nil {
		return nil, err
	}
	if rawPin == nil {
		return nil, nil
	}
	pin, err := parseRecoveryPin(rawPin, s.env)
	if err != nil {
		return nil, err
	}
	held := &pin
	if len(bytes.TrimSpace(rawCurrent)) > 0 {
		cur, _, err := keyset.Parse(rawCurrent)
		if err != nil || cur.Set.Class != keyset.ClassRecovery || cur.Set.Env != s.env {
			return nil, errors.New("current recovery set: not a recovery set of this env")
		}
		if cur.Set.Version.Compare(held.Set.Version) > 0 && signedByThreeOwnKeys(rawCurrent, cur) {
			held = &cur
		}
	}
	var chain []keyset.Held
	for _, raw := range rawChain {
		h, _, err := keyset.Parse(raw)
		if err != nil || h.Set.Class != keyset.ClassRecovery {
			continue
		}
		chain = append(chain, h)
	}
	slices.SortFunc(chain, func(a, b keyset.Held) int { return a.Set.Version.Compare(b.Set.Version) })
	for _, h := range chain {
		if h.Set.Version.Compare(held.Set.Version) <= 0 {
			continue
		}
		t := keyset.Trust{Recovery: held}
		if st, err := keyset.ParseStatement(sp.EpochProof, s.env, *held); err == nil {
			t.Epoch, t.Statement = st.Epoch, sp.EpochProof
		}
		next, _, err := keyset.Adopt(held, h.Envelope, s.env, t, keyset.Quorum)
		if err != nil {
			continue
		}
		held = &next
	}
	return held, nil
}

// signedByThreeOwnKeys reports whether three distinct keys of the set signed its payload. The
// current pin comes from the management plane, so only a change that the quorum of the older set
// signed, which keeps three of its keys, can carry a version above the genesis.
func signedByThreeOwnKeys(envelope []byte, h keyset.Held) bool {
	body, sigs, err := record.Signatures(envelope, keyset.PayloadType)
	if err != nil {
		return false
	}
	keys := keyset.RecoveryKeys(h)
	seen := map[string]bool{}
	for _, sg := range sigs {
		if k, ok := keys[sg.KeyID]; ok && record.VerifySignature(keyset.PayloadType, body, sg, k) {
			seen[sg.KeyID] = true
		}
	}
	return len(seen) >= 3
}

// revisionError is a refusal that names the revision of the spec, for the log of the handler.
type revisionError struct {
	err *step.Error
	rev spec.Revision
}

func (e *revisionError) Error() string { return e.err.Error() }
func (e *revisionError) Unwrap() error { return e.err }

// checkEpoch refuses sp with epoch_unproven when its epoch is above both the epoch that the store
// holds and the epoch of the held recovery set, and no statement of three recovery keys for that
// epoch comes with it. The statement is part of the signed spec. The caller holds s.mu.
func (s *SpecStore) checkEpoch(sp spec.Spec, curEpoch uint64) error {
	if s.recovery == nil || sp.Revision.Epoch <= max(curEpoch, 1) {
		return nil
	}
	refuse := &revisionError{err: &step.Error{Detail: step.DetailEpochUnproven}, rev: sp.Revision}
	held, err := s.heldRecovery(sp)
	if err != nil {
		s.log.Warn("spec_recovery_unreadable", "error", err.Error())
		return refuse
	}
	if held == nil || sp.Revision.Epoch <= held.Set.Version.Epoch {
		return nil
	}
	st, err := keyset.ParseStatement(sp.EpochProof, s.env, *held)
	if err != nil || st.Epoch < sp.Revision.Epoch {
		return refuse
	}
	return nil
}
