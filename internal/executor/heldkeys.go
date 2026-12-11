package executor

import (
	"context"
	"crypto/ed25519"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// HeldKeys is the KeySource of a cell that holds key sets. MgmtKeys returns the keys of the held
// mgmt-keys set, or Pin while the cell holds none. A held set never falls back to Pin. Each call reads
// the store, so a key switch takes effect with no restart.
type HeldKeys struct {
	Store *keyset.Store
	Pin   []ed25519.PublicKey
}

// MgmtKeys returns the keys that verify operations and bundle attestations.
func (h *HeldKeys) MgmtKeys(ctx context.Context) ([]ed25519.PublicKey, error) {
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	held, err := h.Store.MgmtKeyList(kctx)
	if err != nil {
		return nil, err
	}
	if len(held) == 0 {
		return h.Pin, nil
	}
	return held, nil
}

// Epoch returns the epoch floor of the store, which only a held quorum statement raises.
func (h *HeldKeys) Epoch(ctx context.Context) (uint64, error) {
	kctx, cancel := context.WithTimeout(ctx, kubeTimeout)
	defer cancel()
	if _, err := h.Store.Held(kctx); err != nil {
		return 0, err
	}
	return h.Store.Epoch(), nil
}
