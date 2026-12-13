// Package keyseed formats and parses the one-line text of an Ed25519 seed. Each kind of key has its
// own prefix, so the token scan of the gate finds each kind.
package keyseed

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"io"
)

// RecoveryPrefix starts the seed line of a recovery key. The gate token scan looks for it.
const RecoveryPrefix = "RECOVERY-ED25519-SEED:"

// MaxRead is the most bytes that Parse reads.
const MaxRead = 256

// The errors of Parse. Their text is fixed, so no error carries a byte of the input.
var (
	ErrRead   = errors.New("seed: read failed")
	ErrLines  = errors.New("seed: input is not one line")
	ErrFormat = errors.New("seed: line has the wrong format")
	ErrLength = errors.New("seed: seed is not 32 bytes")
)

// Format returns the seed line of k without a line break: prefix and the standard base64 of the
// 32-byte seed. It returns the empty string when k is not an Ed25519 private key.
func Format(prefix string, k ed25519.PrivateKey) string {
	if len(k) != ed25519.PrivateKeySize {
		return ""
	}
	return prefix + base64.StdEncoding.EncodeToString(k.Seed())
}

// Parse reads one seed line from r, as Format writes it, with an optional "\n" or "\r\n" at the
// end. It reads at most 256 bytes. Its error text never holds input bytes, and it clears its copy of
// the input before it returns.
func Parse(prefix string, r io.Reader) (ed25519.PrivateKey, error) {
	buf := make([]byte, MaxRead)
	defer clear(buf)
	n, err := io.ReadFull(r, buf)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return nil, ErrRead
	}
	line := buf[:n]
	if l, ok := bytes.CutSuffix(line, []byte("\n")); ok {
		line = bytes.TrimSuffix(l, []byte("\r"))
	}
	if n == MaxRead || bytes.ContainsAny(line, "\r\n") {
		return nil, ErrLines
	}
	body, ok := bytes.CutPrefix(line, []byte(prefix))
	if !ok || len(body) != base64.StdEncoding.EncodedLen(ed25519.SeedSize) {
		return nil, ErrFormat
	}
	seed := make([]byte, base64.StdEncoding.DecodedLen(len(body)))
	defer clear(seed)
	m, err := base64.StdEncoding.Strict().Decode(seed, body)
	if err != nil {
		return nil, ErrFormat
	}
	if m != ed25519.SeedSize {
		return nil, ErrLength
	}
	return ed25519.NewKeyFromSeed(seed[:m]), nil
}
