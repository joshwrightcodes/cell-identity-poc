package mgmt

import (
	"crypto/ed25519"

	"github.com/joshwrightcodes/cell-identity-poc/internal/keyset"
)

// StateKey reads the signing key fingerprint that a state names. held is true when the state holds a
// mgmt-keys set, and inSet tells whether that set names pub.
func StateKey(data []byte, pub ed25519.PublicKey) (fp string, held, inSet bool, err error) {
	st, err := parseState(data)
	if err != nil {
		return "", false, false, err
	}
	h, ok := st.heldKeyset(keyset.ClassMgmtKeys)
	if !ok {
		return st.KeySHA256, false, false, nil
	}
	return st.KeySHA256, true, setHasKey(h, pub), nil
}
