package hostsvc

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
	"github.com/joshwrightcodes/cell-identity-poc/internal/spec"
	"github.com/joshwrightcodes/cell-identity-poc/internal/step"
)

// The files of a recovery directory. Both hold public data only.
const (
	// RecoveryPinFile holds the version 1.1 recovery set of the environment.
	RecoveryPinFile = "recovery.json"
	// RecoveryChainFile holds a JSON array of the recovery set envelopes, oldest first.
	RecoveryChainFile = "recovery.chain.json"
)

// RecoverySource supplies the recovery genesis and the later recovery sets. It returns a nil pin
// and no error while the host holds no recovery set.
type RecoverySource func() (pin []byte, chain [][]byte, err error)

// RecoveryFromDir reads the pin and the chain from dir at each call, so that a sync takes effect
// with no restart. An absent chain file means no later set.
func RecoveryFromDir(dir string) RecoverySource {
	return func() ([]byte, [][]byte, error) {
		pin, err := os.ReadFile(filepath.Join(dir, RecoveryPinFile))
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read recovery pin: %w", err)
		}
		raw, err := os.ReadFile(filepath.Join(dir, RecoveryChainFile))
		if errors.Is(err, os.ErrNotExist) {
			return pin, nil, nil
		}
		if err != nil {
			return nil, nil, fmt.Errorf("read recovery chain: %w", err)
		}
		var list []json.RawMessage
		if err := json.Unmarshal(raw, &list); err != nil {
			return nil, nil, fmt.Errorf("recovery chain: %w", err)
		}
		chain := make([][]byte, 0, len(list))
		for _, e := range list {
			chain = append(chain, e)
		}
		return pin, chain, nil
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

// heldRecovery returns the recovery set that applies to sp: the pin, then each later set of the
// chain that the keyset rules adopt. A link that fails ends the adoption, so a statement of a
// later set does not verify. It returns nil while the host holds no pin.
func (s *SpecStore) heldRecovery(sp spec.Spec) (*keyset.Held, error) {
	if s.recovery == nil {
		return nil, nil
	}
	rawPin, rawChain, err := s.recovery()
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
			break
		}
		held = &next
	}
	return held, nil
}

// checkEpoch refuses sp with epoch_unproven when its epoch is above both the epoch that the store
// holds and the epoch of the held recovery set, and no statement of three recovery keys for that
// epoch comes with it. The statement is part of the signed spec. The caller holds s.mu.
func (s *SpecStore) checkEpoch(sp spec.Spec, curEpoch uint64) error {
	held, err := s.heldRecovery(sp)
	if err != nil {
		s.log.Warn("spec_recovery_unreadable", "error", err.Error())
		return &step.Error{Detail: step.DetailEpochUnproven}
	}
	if held == nil {
		return nil
	}
	if sp.Revision.Epoch <= max(curEpoch, held.Set.Version.Epoch) {
		return nil
	}
	st, err := keyset.ParseStatement(sp.EpochProof, s.env, *held)
	if err != nil || st.Epoch < sp.Revision.Epoch {
		return &step.Error{Detail: step.DetailEpochUnproven}
	}
	return nil
}
