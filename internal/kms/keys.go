// Package kms holds the key service that plays the cloud KMS: the KEK of each cluster lives in memory only, and
// a node wraps and unwraps data keys over mTLS.
package kms

import (
	"bytes"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"sync"
)

const (
	// KEKPrefix starts a key line of a KEK: KMS-KEK:<cluster>:<key_id>:<standard base64 of 32 bytes>.
	KEKPrefix = "KMS-KEK"
	// TLSPrefix starts a key line of a TLS key: KMS-TLS:<key_id>:<standard base64 of a PKCS #8 PEM>.
	TLSPrefix = "KMS-TLS"
	// EndMarker ends the key stream of a start. A stream without it is truncated, and kmsd refuses it.
	EndMarker = "KMS-END"
	// KEKSize is the size of a KEK in bytes: AES-256-GCM.
	KEKSize = 32

	maxLine = 16 << 10
)

var (
	// ErrNoKEK means that the cluster has no active KEK.
	ErrNoKEK = errors.New("no KEK for the cluster")
	// ErrUnknownKey means that no key has the key_id.
	ErrUnknownKey = errors.New("unknown key_id")
	// ErrRetired means that the key with the key_id is retired.
	ErrRetired = errors.New("key_id is retired")
	// ErrUnwrap means that the wrapped key does not open under the key. It never says why.
	ErrUnwrap = errors.New("unwrap failed")
	// ErrKeyID means that a key_id does not rise above every key_id that the cluster has seen.
	ErrKeyID = errors.New("key_id does not rise above the known key_ids")
	// ErrTruncated means that a key stream ended with no EndMarker.
	ErrTruncated = errors.New("key stream ended without " + EndMarker)

	clusterRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	keyIDRE   = regexp.MustCompile(`^[0-9]{8}T[0-9]{6}Z$`)
)

type clusterKeys struct {
	active  string
	keys    map[string][]byte
	retired map[string]bool
	maxID   string
}

type tlsKey struct {
	id  string
	key *ecdsa.PrivateKey
}

type ringState struct {
	mu        sync.RWMutex
	clusters  map[string]*clusterKeys
	tls       []tlsKey
	tlsActive string
	tlsMax    string
}

// KeyRing holds the KEKs of the clusters and the TLS keys of the service, in memory only. The zero value does not work: use
// NewKeyRing. Copies share the same keys.
type KeyRing struct{ s *ringState }

// NewKeyRing returns an empty ring.
func NewKeyRing() KeyRing {
	return KeyRing{s: &ringState{clusters: map[string]*clusterKeys{}}}
}

// ValidCluster reports whether name is a cluster name.
func ValidCluster(name string) bool { return clusterRE.MatchString(name) }

// ValidKeyID reports whether id is a key_id: a UTC time stamp yyyymmddThhmmssZ.
func ValidKeyID(id string) bool { return keyIDRE.MatchString(id) }

// AddKEK adds a KEK. The ring keeps a copy, so the caller may zero key. The first key of a cluster becomes active. A later
// key waits for Promote. The key_id must rise above every key_id that the cluster has seen, the retired ones included.
func (k KeyRing) AddKEK(cluster, keyID string, key []byte) error {
	if !ValidCluster(cluster) {
		return errors.New("invalid cluster name")
	}
	if !ValidKeyID(keyID) {
		return errors.New("invalid key_id")
	}
	if len(key) != KEKSize {
		return errors.New("a KEK has 32 bytes")
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	ck := k.s.clusters[cluster]
	if ck == nil {
		ck = &clusterKeys{keys: map[string][]byte{}, retired: map[string]bool{}}
		k.s.clusters[cluster] = ck
	}
	if keyID <= ck.maxID {
		return ErrKeyID
	}
	ck.keys[keyID] = bytes.Clone(key)
	ck.maxID = keyID
	if ck.active == "" {
		ck.active = keyID
	}
	return nil
}

// Active returns the key_id that Wrap uses for the cluster, and "" when the cluster has no KEK.
func (k KeyRing) Active(cluster string) string {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	if ck := k.s.clusters[cluster]; ck != nil {
		return ck.active
	}
	return ""
}

// Newest returns the highest key_id that the cluster holds and has not retired, and "" for none.
func (k KeyRing) Newest(cluster string) string {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	ck := k.s.clusters[cluster]
	if ck == nil {
		return ""
	}
	newest := ""
	for id := range ck.keys {
		if id > newest {
			newest = id
		}
	}
	return newest
}

// MaxKeyID returns the highest key_id that the cluster has seen, retired ones included, and "" for none.
func (k KeyRing) MaxKeyID(cluster string) string {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	if ck := k.s.clusters[cluster]; ck != nil {
		return ck.maxID
	}
	return ""
}

// Promote makes keyID the active key of the cluster. It must hold a key, and rise above the active key_id.
func (k KeyRing) Promote(cluster, keyID string) error {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	ck := k.s.clusters[cluster]
	if ck == nil {
		return ErrNoKEK
	}
	if ck.retired[keyID] {
		return ErrRetired
	}
	if _, ok := ck.keys[keyID]; !ok {
		return ErrUnknownKey
	}
	if keyID <= ck.active {
		return ErrKeyID
	}
	ck.active = keyID
	return nil
}

// Restore makes keyID the active key again after a failed promote. It is not a rotation: it takes any held key.
func (k KeyRing) Restore(cluster, keyID string) error {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	ck := k.s.clusters[cluster]
	if ck == nil {
		return ErrNoKEK
	}
	if _, ok := ck.keys[keyID]; !ok {
		return ErrUnknownKey
	}
	ck.active = keyID
	return nil
}

// Retire zeroes the key with keyID. The active key cannot retire. A retired key_id stays refused until the process ends.
func (k KeyRing) Retire(cluster, keyID string) error {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	ck := k.s.clusters[cluster]
	if ck == nil {
		return ErrNoKEK
	}
	if ck.retired[keyID] {
		return ErrRetired
	}
	key, ok := ck.keys[keyID]
	if !ok {
		return ErrUnknownKey
	}
	if keyID == ck.active {
		return errors.New("the active key cannot retire")
	}
	clear(key)
	delete(ck.keys, keyID)
	ck.retired[keyID] = true
	return nil
}

func aead(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func aad(cluster, keyID string) []byte { return []byte(cluster + "\x00" + keyID) }

// Wrap seals dek under the active KEK of the cluster with AES-256-GCM. The cluster and key_id are authenticated data. The
// answer holds the nonce, then the sealed bytes.
func (k KeyRing) Wrap(cluster string, dek []byte) (keyID string, wrapped []byte, err error) {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	ck := k.s.clusters[cluster]
	if ck == nil || ck.active == "" {
		return "", nil, ErrNoKEK
	}
	g, err := aead(ck.keys[ck.active])
	if err != nil {
		return "", nil, errors.New("cipher failed")
	}
	nonce := make([]byte, g.NonceSize(), g.NonceSize()+len(dek)+g.Overhead())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", nil, errors.New("random failed")
	}
	return ck.active, g.Seal(nonce, nonce, dek, aad(cluster, ck.active)), nil
}

// Unwrap opens wrapped under the key with keyID. A retired key_id gives ErrRetired, an unknown one ErrUnknownKey, and any
// failure to open ErrUnwrap.
func (k KeyRing) Unwrap(cluster, keyID string, wrapped []byte) ([]byte, error) {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	ck := k.s.clusters[cluster]
	if ck == nil {
		return nil, ErrNoKEK
	}
	if ck.retired[keyID] {
		return nil, ErrRetired
	}
	key, ok := ck.keys[keyID]
	if !ok {
		return nil, ErrUnknownKey
	}
	g, err := aead(key)
	if err != nil || len(wrapped) < g.NonceSize()+g.Overhead() {
		return nil, ErrUnwrap
	}
	out, err := g.Open(nil, wrapped[:g.NonceSize()], wrapped[g.NonceSize():], aad(cluster, keyID))
	if err != nil {
		return nil, ErrUnwrap
	}
	return out, nil
}

// KeyCounts is the key count of one cluster: Held keys in memory, Active (1 when Wrap has a key, else 0) and Retired since start.
type KeyCounts struct{ Held, Active, Retired int }

// Counts returns the key counts of each cluster.
func (k KeyRing) Counts() map[string]KeyCounts {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	out := make(map[string]KeyCounts, len(k.s.clusters))
	for name, ck := range k.s.clusters {
		c := KeyCounts{Held: len(k.s.clusters[name].keys), Retired: len(ck.retired)}
		if ck.active != "" {
			c.Active = 1
		}
		out[name] = c
	}
	return out
}

// Holds reports whether the ring holds the KEK with keyID for cluster.
func (k KeyRing) Holds(cluster, keyID string) bool {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	if ck := k.s.clusters[cluster]; ck != nil {
		_, ok := ck.keys[keyID]
		return ok
	}
	return false
}

// Clusters returns the names of the clusters that hold or held a KEK, sorted.
func (k KeyRing) Clusters() []string {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	out := make([]string, 0, len(k.s.clusters))
	for name := range k.s.clusters {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// AddTLS adds a TLS key. The first key becomes active, and a later one waits for the next start. The key_id must rise above
// every TLS key_id that the ring has seen.
func (k KeyRing) AddTLS(keyID string, key *ecdsa.PrivateKey) error {
	if !ValidKeyID(keyID) {
		return errors.New("invalid key_id")
	}
	if key == nil || key.Curve != elliptic.P256() {
		return errors.New("a TLS key is an ECDSA P-256 key")
	}
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if keyID <= k.s.tlsMax {
		return ErrKeyID
	}
	k.s.tls = append(k.s.tls, tlsKey{id: keyID, key: key})
	k.s.tlsMax = keyID
	if k.s.tlsActive == "" {
		k.s.tlsActive = keyID
	}
	return nil
}

// TLS returns the active TLS key. ok is false before the first TLS key.
func (k KeyRing) TLS() (keyID string, key crypto.Signer, ok bool) {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	for _, t := range k.s.tls {
		if t.id == k.s.tlsActive {
			return t.id, t.key, true
		}
	}
	return "", nil, false
}

// MaxTLSKeyID returns the highest TLS key_id that the ring has seen, and "" for none.
func (k KeyRing) MaxTLSKeyID() string {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	return k.s.tlsMax
}

// TLSKeys returns the key_ids of the TLS keys that the ring holds, sorted, and the active one.
func (k KeyRing) TLSKeys() (ids []string, active string) {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	for _, t := range k.s.tls {
		ids = append(ids, t.id)
	}
	sort.Strings(ids)
	return ids, k.s.tlsActive
}

// TLSKey returns the TLS key with keyID.
func (k KeyRing) TLSKey(keyID string) (*ecdsa.PrivateKey, bool) {
	k.s.mu.RLock()
	defer k.s.mu.RUnlock()
	for _, t := range k.s.tls {
		if t.id == keyID {
			return t.key, true
		}
	}
	return nil, false
}

// RetireTLS drops a TLS key that is not active.
func (k KeyRing) RetireTLS(keyID string) error {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	if keyID == k.s.tlsActive {
		return errors.New("the active TLS key cannot retire")
	}
	for i, t := range k.s.tls {
		if t.id == keyID {
			k.s.tls = append(k.s.tls[:i], k.s.tls[i+1:]...)
			return nil
		}
	}
	return ErrUnknownKey
}

// Zero wipes every KEK. A TLS private key stays in the memory of the process, because the standard library keeps its big integers.
func (k KeyRing) Zero() {
	k.s.mu.Lock()
	defer k.s.mu.Unlock()
	for _, ck := range k.s.clusters {
		for _, key := range ck.keys {
			clear(key)
		}
		ck.keys = map[string][]byte{}
	}
}

// GenerateKEK returns 32 random bytes.
func GenerateKEK() ([]byte, error) {
	b := make([]byte, KEKSize)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, errors.New("random failed")
	}
	return b, nil
}

// GenerateTLS returns a new ECDSA P-256 key.
func GenerateTLS() (*ecdsa.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, errors.New("random failed")
	}
	return key, nil
}

// FormatKEKLine returns the key line of a KEK, with no newline. The caller zeroes it.
func FormatKEKLine(cluster, keyID string, key []byte) []byte {
	line := []byte(KEKPrefix + ":" + cluster + ":" + keyID + ":")
	return base64.StdEncoding.AppendEncode(line, key)
}

// FormatTLSLine returns the key line of a TLS key, with no newline. The caller zeroes it.
func FormatTLSLine(keyID string, key *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, errors.New("marshal failed")
	}
	defer clear(der)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(pemBytes)
	line := []byte(TLSPrefix + ":" + keyID + ":")
	return base64.StdEncoding.AppendEncode(line, pemBytes), nil
}

// readLine reads one line into buf, one byte at a time, so that no reader buffer keeps a copy of a key. It returns the line
// without the newline, and ok false at the end of the stream with no bytes.
func readLine(r io.Reader, buf []byte) (line []byte, ok bool, err error) {
	var one [1]byte
	n := 0
	for {
		c, err := r.Read(one[:])
		if c == 1 {
			if one[0] == '\n' {
				return buf[:n], true, nil
			}
			if n == len(buf) {
				return nil, false, errors.New("key line is too long")
			}
			buf[n] = one[0]
			n++
		}
		if err == io.EOF {
			return buf[:n], n > 0, nil
		}
		if err != nil {
			return nil, false, errors.New("key stream read failed")
		}
	}
}

type pendingKEK struct {
	cluster, id string
	key         []byte
}

type pendingTLS struct {
	id  string
	key *ecdsa.PrivateKey
}

// ReadKeys reads key lines until the end of r: one line for each key, in the forms KMS-KEK:<cluster>:<key_id>:<base64> and
// KMS-TLS:<key_id>:<base64 of PEM>. Blank lines are skipped, and an EndMarker line ends the stream. The newest KEK of each
// cluster becomes active. An error names a line number and never a key byte.
func ReadKeys(r io.Reader) (KeyRing, error) {
	ring, _, err := readKeys(r)
	return ring, err
}

// ReadKeysComplete is ReadKeys for a start: the stream must end with an EndMarker line, so that a failed read command
// never leaves a partial ring.
func ReadKeysComplete(r io.Reader) (KeyRing, error) {
	ring, end, err := readKeys(r)
	if err != nil {
		return KeyRing{}, err
	}
	if !end {
		ring.Zero()
		return KeyRing{}, ErrTruncated
	}
	return ring, nil
}

func readKeys(r io.Reader) (KeyRing, bool, error) {
	buf := make([]byte, maxLine)
	defer clear(buf)
	var keks []pendingKEK
	var tlss []pendingTLS
	wipe := func() {
		for _, p := range keks {
			clear(p.key)
		}
	}
	end := false
	for lineNo := 1; ; lineNo++ {
		line, ok, err := readLine(r, buf)
		if err != nil {
			wipe()
			return KeyRing{}, false, fmt.Errorf("line %d: %w", lineNo, err)
		}
		if !ok {
			break
		}
		clear(buf[len(line):])
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if bytes.Equal(bytes.TrimSpace(line), []byte(EndMarker)) {
			end = true
			clear(line)
			break
		}
		parts := bytes.Split(line, []byte(":"))
		switch {
		case string(parts[0]) == KEKPrefix && len(parts) == 4:
			dst := make([]byte, base64.StdEncoding.DecodedLen(len(parts[3])))
			n, err := base64.StdEncoding.Decode(dst, parts[3])
			key := dst[:n]
			if err != nil || len(key) != KEKSize {
				wipe()
				clear(dst)
				clear(line)
				return KeyRing{}, false, fmt.Errorf("line %d: invalid KEK encoding", lineNo)
			}
			if !ValidCluster(string(parts[1])) || !ValidKeyID(string(parts[2])) {
				wipe()
				clear(dst)
				clear(line)
				return KeyRing{}, false, fmt.Errorf("line %d: invalid cluster or key_id", lineNo)
			}
			keks = append(keks, pendingKEK{cluster: string(parts[1]), id: string(parts[2]), key: key})
		case string(parts[0]) == TLSPrefix && len(parts) == 3:
			key, err := parseTLSKey(parts[2])
			if err != nil || !ValidKeyID(string(parts[1])) {
				wipe()
				clear(line)
				return KeyRing{}, false, fmt.Errorf("line %d: invalid TLS key", lineNo)
			}
			tlss = append(tlss, pendingTLS{id: string(parts[1]), key: key})
		default:
			wipe()
			clear(line)
			return KeyRing{}, false, fmt.Errorf("line %d: not a key line", lineNo)
		}
		clear(line)
	}
	sort.Slice(keks, func(i, j int) bool {
		if keks[i].cluster != keks[j].cluster {
			return keks[i].cluster < keks[j].cluster
		}
		return keks[i].id < keks[j].id
	})
	sort.Slice(tlss, func(i, j int) bool { return tlss[i].id < tlss[j].id })
	ring := NewKeyRing()
	defer wipe()
	for _, p := range keks {
		if err := ring.AddKEK(p.cluster, p.id, p.key); err != nil {
			ring.Zero()
			return KeyRing{}, false, fmt.Errorf("cluster %s key_id %s: %w", p.cluster, p.id, duplicateOr(err))
		}
	}
	for _, p := range tlss {
		if err := ring.AddTLS(p.id, p.key); err != nil {
			ring.Zero()
			return KeyRing{}, false, fmt.Errorf("TLS key_id %s: %w", p.id, duplicateOr(err))
		}
	}
	// The newest TLS key serves, as the newest KEK is active.
	if ids, _ := ring.TLSKeys(); len(ids) > 0 {
		ring.s.tlsActive = ids[len(ids)-1]
	}
	for _, name := range ring.Clusters() {
		ring.s.clusters[name].active = ring.Newest(name)
	}
	return ring, end, nil
}

func duplicateOr(err error) error {
	if errors.Is(err, ErrKeyID) {
		return errors.New("duplicate key_id")
	}
	return err
}

func parseTLSKey(b64 []byte) (*ecdsa.PrivateKey, error) {
	dst := make([]byte, base64.StdEncoding.DecodedLen(len(b64)))
	defer clear(dst)
	n, err := base64.StdEncoding.Decode(dst, b64)
	if err != nil {
		return nil, errors.New("encoding")
	}
	pemBytes := dst[:n]
	block, rest := pem.Decode(pemBytes)
	if block == nil || block.Type != "PRIVATE KEY" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("pem")
	}
	defer clear(block.Bytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, errors.New("pkcs8")
	}
	ec, ok := key.(*ecdsa.PrivateKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("type")
	}
	return ec, nil
}
